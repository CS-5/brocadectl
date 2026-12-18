package inform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/CS-5/brocadectl/internal/model"
)

// AdoptionState is the device-side adoption state persisted across restarts.
type AdoptionState string

const (
	AdoptionPending AdoptionState = "pending" // factory-default key; awaiting controller adoption
	AdoptionAdopted AdoptionState = "adopted" // controller-issued authkey persisted
)

// ControllerEvent classifies the `_type` of a reply from the UniFi Network controller.
type ControllerEvent string

const (
	EventNoop       ControllerEvent = "noop"
	EventSetParam   ControllerEvent = "setparam"
	EventSetDefault ControllerEvent = "setdefault"
	EventIgnored    ControllerEvent = "ignored"
)

// ClassifyEvent maps a raw controller reply `_type` to a typed ControllerEvent.
func ClassifyEvent(msg map[string]any) (ControllerEvent, string) {
	typ, _ := msg["_type"].(string)
	switch typ {
	case "noop":
		return EventNoop, typ
	case "setparam":
		return EventSetParam, typ
	case "setdefault":
		return EventSetDefault, typ
	default:
		return EventIgnored, typ
	}
}

// State is what the device must remember across restarts once adopted.
type State struct {
	Adopted    bool   `json:"adopted"`
	AuthKey    string `json:"authkey,omitempty"`
	UseGCM     bool   `json:"use_aes_gcm"`
	CfgVersion string `json:"cfgversion,omitempty"`
}

// Adoption returns the explicit adoption state of this device.
func (s State) Adoption() AdoptionState {
	if s.Adopted {
		return AdoptionAdopted
	}
	return AdoptionPending
}

// UseGCMForEncode reports whether outbound inform packets should use AES-GCM.
// Unadopted devices always encode with GCM; adopted devices follow the controller's setting.
func (s State) UseGCMForEncode() bool {
	return s.Adoption() == AdoptionPending || s.UseGCM
}

// Apply transitions persisted device state in response to a decoded controller message.
// It is pure so callers can persist and log transitions explicitly.
func (s State) Apply(msg map[string]any) (next State, event ControllerEvent, changed bool) {
	next = s
	event, _ = ClassifyEvent(msg)
	switch event {
	case EventSetParam:
		if mc, ok := msg["mgmt_cfg"].(string); ok {
			kv := parseKV(mc)
			if k := kv["authkey"]; k != "" {
				next.AuthKey = k
			}
			if v, ok := kv["cfgversion"]; ok {
				next.CfgVersion = v
			}
			next.UseGCM = kv["use_aes_gcm"] == "true"
			next.Adopted = true
			changed = true
		}
		if v, ok := msg["cfgversion"].(string); ok && v != "" {
			next.CfgVersion = v
			changed = true
		}
	case EventSetDefault:
		next = State{}
		changed = true
	case EventNoop, EventIgnored:
	}
	return next, event, changed
}

func (s State) cfgVersion() string {
	if s.CfgVersion == "" {
		return "0000000000000000"
	}
	return s.CfgVersion
}

func (s State) key() string {
	if s.AuthKey == "" {
		return DefaultKey
	}
	return s.AuthKey
}

// Options configure a Reporter.
type Options struct {
	URL        string
	StateDir   string
	MAC        string // overrides the chassis MAC from the snapshot
	IP         string
	Model      string
	UplinkPort *model.PortID
}

// Reporter periodically sends inform packets built from the latest snapshot.
type Reporter struct {
	opts     Options
	snapshot func() *model.Snapshot
	client   *http.Client
	started  time.Time

	mu       sync.Mutex
	state    State
	stateMAC string
	status   Status
	ignored  map[string]bool
}

func NewReporter(o Options, snapshot func() *model.Snapshot) *Reporter {
	return &Reporter{
		opts:     o,
		snapshot: snapshot,
		client:   &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		started:  time.Now(),
		status:   Status{Enabled: true, Phase: PhaseWaiting, URL: o.URL, Interval: 10 * time.Second},
		ignored:  map[string]bool{},
	}
}

func (r *Reporter) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

func (r *Reporter) Run(ctx context.Context) {
	for {
		r.once(ctx)
		r.mu.Lock()
		wait := r.status.Interval
		r.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (r *Reporter) once(ctx context.Context) {
	snap := r.snapshot()
	if snap == nil {
		r.setWaiting("waiting for first SNMP poll")
		return
	}
	mac := r.opts.MAC
	if mac == "" {
		mac = snap.System.ChassisMAC
	}
	norm, ok := model.NormalizeMAC(mac)
	if !ok {
		r.setErr(fmt.Errorf("no usable device MAC (chassis MAC %q); set INFORM_MAC", mac))
		return
	}
	mac = norm
	if err := r.loadState(mac); err != nil {
		r.setErr(err)
		return
	}

	r.mu.Lock()
	st := r.state
	r.mu.Unlock()
	modelCode := r.opts.Model
	if modelCode == "" {
		modelCode, _ = PickModel(len(snap.Ports))
	}
	payload := BuildPayload(snap, Identity{MAC: mac, IP: r.opts.IP, InformURL: r.opts.URL, Model: r.opts.Model, UplinkPort: r.opts.UplinkPort}, &st, r.started)
	pkt, err := Encode(mac, st.key(), payload, st.UseGCMForEncode())
	if err != nil {
		r.setErr(err)
		return
	}
	resp, err := r.post(ctx, pkt)
	if err != nil {
		r.setErr(err)
		return
	}
	msg, err := Decode(resp, st.key())
	if err != nil && st.AuthKey != "" {
		// A controller that forgot the device answers with the factory key.
		if m, derr := Decode(resp, DefaultKey); derr == nil {
			msg, err = m, nil
		}
	}
	if err != nil {
		r.setErr(fmt.Errorf("decode reply: %w", err))
		return
	}
	r.handle(mac, msg)

	r.mu.Lock()
	r.status.MAC, r.status.Model = mac, modelCode
	r.status.Adopted, r.status.CfgVersion = r.state.Adopted, r.state.CfgVersion
	if r.state.Adoption() == AdoptionAdopted {
		r.status.Phase = PhaseAdopted
	} else {
		r.status.Phase = PhasePending
	}
	r.status.LastInform = time.Now()
	r.status.LastError = ""
	r.status.Informs++
	r.mu.Unlock()
}

func (r *Reporter) post(ctx context.Context, pkt []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.opts.URL, bytes.NewReader(pkt))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-binary")
	req.Header.Set("User-Agent", "AirControl Agent v1.0")
	res, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("controller answered HTTP %d", res.StatusCode)
	}
	return body, nil
}

func (r *Reporter) handle(mac string, msg map[string]any) {
	event, typ := ClassifyEvent(msg)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status.LastResponse = typ
	prev := r.state.Adoption()
	next, _, changed := r.state.Apply(msg)
	switch event {
	case EventNoop:
		if n, ok := msg["interval"].(float64); ok {
			r.status.Interval = min(max(time.Duration(n)*time.Second, 5*time.Second), 60*time.Second)
		}
	case EventSetParam:
		if prev == AdoptionPending && next.Adoption() == AdoptionAdopted {
			slog.Info("inform: adopted by controller", "mac", mac)
		}
		if changed {
			r.state = next
			r.saveStateLocked()
		}
	case EventSetDefault:
		slog.Warn("inform: controller reset the device to defaults (forgotten); state cleared", "mac", mac)
		r.state = next
		r.saveStateLocked()
	case EventIgnored:
		// upgrade, reboot, cmd, locate etc. do not map onto the Brocade and are ignored.
		if !r.ignored[typ] {
			slog.Info("inform: ignoring controller request", "type", typ)
			r.ignored[typ] = true
		}
	}
}

func parseKV(s string) map[string]string {
	out := map[string]string{}
	for line := range strings.SplitSeq(s, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func (r *Reporter) statePath(mac string) string {
	return filepath.Join(r.opts.StateDir, "inform-"+strings.ReplaceAll(mac, ":", "")+".json")
}

func (r *Reporter) loadState(mac string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stateMAC == mac {
		return nil
	}
	r.state, r.stateMAC = State{}, mac
	b, err := os.ReadFile(r.statePath(mac))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read inform state: %w", err)
	}
	if err := json.Unmarshal(b, &r.state); err != nil {
		return fmt.Errorf("parse inform state %s: %w", r.statePath(mac), err)
	}
	return nil
}

func (r *Reporter) saveStateLocked() {
	if err := os.MkdirAll(r.opts.StateDir, 0o700); err != nil {
		slog.Error("inform: cannot create state dir", "err", err)
		return
	}
	b, err := json.MarshalIndent(r.state, "", "  ")
	if err != nil {
		slog.Error("inform: cannot marshal state", "err", err)
		return
	}
	p := r.statePath(r.stateMAC)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		slog.Error("inform: cannot write state", "err", err)
		return
	}
	if err := os.Rename(tmp, p); err != nil {
		slog.Error("inform: cannot write state", "err", err)
	}
}

func (r *Reporter) setWaiting(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status.Phase = PhaseWaiting
	r.status.LastError = reason
}

func (r *Reporter) setErr(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status.LastError != err.Error() {
		slog.Warn("inform failed", "err", err)
	}
	r.status.Phase = PhaseError
	r.status.LastError = err.Error()
}
