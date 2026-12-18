package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CS-5/brocadectl/internal/brocade/plan"
	"github.com/CS-5/brocadectl/internal/model"
)

const (
	cliHistoryCap  = 20
	refreshTimeout = 30 * time.Second
)

// secretRe masks the value after keywords that carry credentials, including an optional
// encryption-type digit ("password 7 <hash>").
var secretRe = regexp.MustCompile(`(?i)\b(password|community|secret|key)\s+(?:\d\s+)?\S+`)

func redact(cmds []string) []string {
	out := make([]string, len(cmds))
	for i, c := range cmds {
		out[i] = secretRe.ReplaceAllString(c, "$1 ****")
	}
	return out
}

var errNoChange = errors.New("no changes: the switch already matches")

// result is the outcome shared by every preview/apply view.
type result struct {
	Cmds   []string
	Err    string
	Output string
}

func (r *result) res() *result { return r }

// finish records the planned commands; a plan with nothing to do is an error.
func (r *result) finish(cmds []string, err error) error {
	if err == nil && len(cmds) == 0 {
		err = errNoChange
	}
	r.Cmds = cmds
	return err
}

type planned interface{ res() *result }

// planFn parses the posted form and plans the commands. It always returns a non-nil view,
// even alongside an error, so the error can be rendered in place.
type planFn func(r *http.Request) (planned, error)

func (s *server) preview(w http.ResponseWriter, r *http.Request, tmpl string, fn planFn) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	v, err := fn(r)
	if err != nil {
		v.res().Err = err.Error()
	}
	s.frag(w, tmpl, v)
}

// apply re-plans from the posted form, so the commands that run are never ones the client
// sent, then writes them and reports through a toast that fires trigger.
func (s *server) apply(w http.ResponseWriter, r *http.Request, tmpl, label string, fn planFn, trigger string) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	v, err := fn(r)
	res := v.res()
	if err != nil {
		res.Err = err.Error()
		s.frag(w, tmpl, v)
		return
	}
	out, err := s.configure(r.Context(), label, res.Cmds, true)
	s.refresh(r.Context())
	if err != nil {
		res.Err, res.Output = err.Error(), out
		s.frag(w, tmpl, v)
		return
	}
	// Not every FastIron rejection carries a recognizable error prefix, so re-plan the same
	// intent against the freshly read running-config: anything left over did not take effect.
	if _, cfgErr := s.Store.Config(); cfgErr == nil {
		if again, err := fn(r); err == nil && len(again.res().Cmds) > 0 {
			res.Err = "the switch did not apply everything; these commands are still pending:\n" + strings.Join(again.res().Cmds, "\n")
			res.Output = out
			s.frag(w, tmpl, v)
			return
		}
	}
	s.toast(w, "Applied "+label+":\n"+out, trigger)
}

func (s *server) previewHandler(tmpl string, fn planFn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.preview(w, r, tmpl, fn) }
}

// applyHandler labels the write with noun and the value of the form field verb.
func (s *server) applyHandler(tmpl, noun, verb string, fn planFn, trigger string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.apply(w, r, tmpl, noun+" "+r.PostFormValue(verb), fn, trigger)
	}
}

// formInt reads an optional integer field. present is false when the field is empty.
func formInt(r *http.Request, key string) (n int, present bool, err error) {
	raw := strings.TrimSpace(r.Form.Get(key))
	if raw == "" {
		return 0, false, nil
	}
	if n, err = strconv.Atoi(raw); err != nil {
		return 0, false, fmt.Errorf("invalid %s %q", key, raw)
	}
	return n, true, nil
}

// formInts reads every non-empty value of a repeated integer field.
func formInts(r *http.Request, key string) ([]int, error) {
	var out []int
	for _, raw := range r.Form[key] {
		if raw = strings.TrimSpace(raw); raw == "" {
			continue
		}
		n, err := strconv.Atoi(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid %s %q", key, raw)
		}
		out = append(out, n)
	}
	return out, nil
}

func parseSlug(snap *model.Snapshot, slug string) (model.PortID, error) {
	p, ok := parsePortSlug(slug)
	if !ok || !hasPort(snap, p) {
		return model.PortID{}, fmt.Errorf("unknown port %q", slug)
	}
	return p, nil
}

// formPorts reads a repeated port-slug field as a sorted set of ports on the switch.
func formPorts(r *http.Request, key string, snap *model.Snapshot) ([]model.PortID, error) {
	var out []model.PortID
	for _, slug := range r.Form[key] {
		p, err := parseSlug(snap, slug)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	model.SortPortIDs(out)
	return slices.Compact(out), nil
}

func (s *server) portFromPath(w http.ResponseWriter, r *http.Request) (model.PortID, bool) {
	id, ok := parsePortSlug(r.PathValue("port"))
	if ok {
		snap, _ := s.state()
		ok = snap != nil && hasPort(snap, id)
	}
	if !ok {
		http.NotFound(w, r)
	}
	return id, ok
}

func (s *server) portRowOne(w http.ResponseWriter, r *http.Request) {
	id, ok := s.portFromPath(w, r)
	if !ok {
		return
	}
	for _, row := range s.portRows() {
		if row.P.ID == id {
			s.frag(w, "portrow", row)
			return
		}
	}
}

func (s *server) portEdit(w http.ResponseWriter, r *http.Request) {
	id, ok := s.portFromPath(w, r)
	if !ok {
		return
	}
	if _, cfg := s.state(); cfg != nil {
		if err := plan.CheckPortTarget(cfg, id); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	s.frag(w, "portedit", s.editData(id))
}

type portView struct {
	result
	Slug string
}

func parseIntent(r *http.Request, id model.PortID) (model.PortIntent, error) {
	want := model.PortIntent{
		Port:        id,
		Enabled:     r.Form.Get("enabled") != "",
		Description: strings.TrimSpace(r.Form.Get("description")),
	}
	var err error
	if want.Native, _, err = formInt(r, "native"); err != nil {
		return want, err
	}
	want.Tagged, err = formInts(r, "tagged")
	return want, err
}

func (s *server) planPort(id model.PortID) planFn {
	return func(r *http.Request) (planned, error) {
		v := &portView{Slug: portSlug(id)}
		e, err := s.env()
		if err != nil {
			return v, err
		}
		want, err := parseIntent(r, id)
		if err != nil {
			return v, err
		}
		return v, v.finish(plan.Port(e.Cfg, want, e.Opts))
	}
}

func (s *server) portPreview(w http.ResponseWriter, r *http.Request) {
	if id, ok := s.portFromPath(w, r); ok {
		s.preview(w, r, "portpreview", s.planPort(id))
	}
}

func (s *server) portApply(w http.ResponseWriter, r *http.Request) {
	if id, ok := s.portFromPath(w, r); ok {
		s.apply(w, r, "portpreview", "port "+id.String(), s.planPort(id), "refreshPorts")
	}
}

type vlanView struct {
	result
	Action string
	ID     int
	Name   string
}

func (s *server) planVLAN(r *http.Request) (planned, error) {
	v := &vlanView{Action: r.Form.Get("action"), Name: strings.TrimSpace(r.Form.Get("name"))}
	id, ok, err := formInt(r, "id")
	if err != nil {
		return v, err
	}
	if !ok {
		return v, errors.New("VLAN id is required")
	}
	v.ID = id
	e, err := s.env()
	if err != nil {
		return v, err
	}
	switch v.Action {
	case "create":
		return v, v.finish(plan.VLANCreate(e.Cfg, id, v.Name, e.Opts))
	case "rename":
		return v, v.finish(plan.VLANRename(e.Cfg, id, v.Name, e.Opts))
	case "delete":
		return v, v.finish(plan.VLANDelete(e.Cfg, id, e.Opts))
	}
	return v, fmt.Errorf("unknown action %q", v.Action)
}

func (s *server) lldpData() []model.LLDPNeighbor {
	snap, _ := s.state()
	if snap == nil {
		return nil
	}
	rows := slices.Clone(snap.LLDP)
	slices.SortStableFunc(rows, func(a, b model.LLDPNeighbor) int { return a.LocalPort.Compare(b.LocalPort) })
	return rows
}

type cliRun struct {
	When   time.Time
	Config bool
	Cmds   []string
	Err    string
}

type cliView struct {
	Output  string
	Err     string
	History []cliRun
}

func (s *server) cliView() cliView {
	s.histMu.Lock()
	defer s.histMu.Unlock()
	return cliView{History: slices.Clone(s.history)}
}

func (s *server) record(run cliRun) {
	s.histMu.Lock()
	defer s.histMu.Unlock()
	s.history = slices.Insert(s.history, 0, run)
	s.history = s.history[:min(len(s.history), cliHistoryCap)]
}

// runCLI executes cmds, as one config session or as exec-mode commands, and records the
// run with secrets masked. Either mode can change the switch, so the running-config is
// re-read afterwards.
func (s *server) runCLI(ctx context.Context, cmds []string, config bool) (out, errMsg string) {
	var err error
	if config {
		out, err = s.configure(ctx, "cli", cmds, false)
	} else {
		out, err = s.execCLI(ctx, cmds)
	}
	if err != nil {
		errMsg = err.Error()
	}
	s.record(cliRun{When: time.Now(), Config: config, Cmds: redact(cmds), Err: errMsg})
	s.refresh(ctx)
	return out, errMsg
}

// execCLI runs exec-mode commands under the same lock as config writes.
func (s *server) execCLI(ctx context.Context, cmds []string) (string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cliTimeout)
	defer cancel()
	slog.Info("switch write", "source", "cli", "commands", len(cmds))
	out, err := s.CLI.Exec(ctx, cmds...)
	if err != nil {
		slog.Error("switch write failed", "source", "cli", "err", err)
	}
	return out, err
}

func (s *server) cliRun(w http.ResponseWriter, r *http.Request) {
	var cmds []string
	for _, l := range strings.Split(r.PostFormValue("commands"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			cmds = append(cmds, l)
		}
	}
	var out, errMsg string
	if len(cmds) == 0 {
		errMsg = "enter at least one command"
	} else {
		out, errMsg = s.runCLI(r.Context(), cmds, r.PostFormValue("config") != "")
	}
	v := s.cliView()
	v.Output, v.Err = out, errMsg
	s.frag(w, "cliresult", v)
}

func (s *server) save(w http.ResponseWriter, r *http.Request) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), cliTimeout)
	defer cancel()
	slog.Info("switch write", "source", "save", "cmds", []string{"write memory"})
	out, err := s.CLI.Exec(ctx, "write memory")
	if err != nil {
		slog.Error("write memory failed", "err", err)
		out = "write memory failed: " + err.Error() + "\n" + out
	}
	s.toast(w, out)
}

func (s *server) refreshReq(w http.ResponseWriter, _ *http.Request) {
	s.Store.RequestRefresh()
	s.toast(w, "Refresh requested; data updates in a few seconds.")
}

// configure runs cmds in one config session. Free-form CLI input can carry secrets
// (passwords, SNMP communities), so callers pass logCmds=false to log only the count.
func (s *server) configure(ctx context.Context, label string, cmds []string, logCmds bool) (string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cliTimeout)
	defer cancel()
	if logCmds {
		slog.Info("switch write", "source", label, "cmds", cmds)
	} else {
		slog.Info("switch write", "source", label, "commands", len(cmds))
	}
	out, err := s.CLI.Configure(ctx, cmds...)
	if err != nil {
		slog.Error("switch write failed", "source", label, "err", err)
	}
	return out, err
}

// refresh re-reads the running-config before returning so the re-rendered rows show the
// change; the SNMP snapshot catches up in the background.
func (s *server) refresh(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refreshTimeout)
	defer cancel()
	s.Store.RefreshConfig(ctx)
	s.Store.PollAsync()
}
