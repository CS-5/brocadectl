// Package web serves the htmx-driven management UI.
package web

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CS-5/brocadectl/internal/brocade"
	"github.com/CS-5/brocadectl/internal/brocade/plan"
	"github.com/CS-5/brocadectl/internal/inform"
	"github.com/CS-5/brocadectl/internal/model"
	"github.com/CS-5/brocadectl/internal/store"
	"github.com/CS-5/brocadectl/internal/update"
)

//go:embed templates static
var assets embed.FS

const cliTimeout = 60 * time.Second

type Deps struct {
	Store        *store.Store
	CLI          brocade.CLI
	Terminal     brocade.Terminal     // nil disables the browser terminal
	Inform       func() inform.Status // nil when inform is disabled
	Version      string
	Update       func() update.Status // nil when update checks are disabled
	DefaultVLAN  int
	AuthUser     string
	AuthPassword string
	AuthDisabled bool
	Fake         bool
}

// saveState tracks whether running-config has changes not yet written to startup-config.
type saveState int32

const (
	saveUnknown saveState = iota // startup: pre-existing switch dirty state is unknown
	saveClean                    // write memory succeeded with no later config writes
	saveDirty                    // a config write, CLI config batch, or terminal session ran since last save
)

func (s saveState) String() string {
	switch s {
	case saveClean:
		return "clean"
	case saveDirty:
		return "dirty"
	default:
		return "unknown"
	}
}

func (s saveState) Dirty() bool { return s == saveDirty }
func (s saveState) Clean() bool { return s == saveClean }

type server struct {
	Deps
	pages map[string]*template.Template
	frags *template.Template

	writeMu sync.Mutex // serializes switch writes so command batches never interleave

	saveStatus atomic.Int32 // saveState

	histMu  sync.Mutex
	history []cliRun
}

func (s *server) saveState() saveState { return saveState(s.saveStatus.Load()) }
func (s *server) markConfigDirty()     { s.saveStatus.Store(int32(saveDirty)) }
func (s *server) markConfigSaved()     { s.saveStatus.Store(int32(saveClean)) }

func New(d Deps) http.Handler {
	s := &server{Deps: d, pages: map[string]*template.Template{}}
	tfs, err := fs.Sub(assets, "templates")
	if err != nil {
		panic(err)
	}
	parse := func(files ...string) *template.Template {
		return template.Must(template.New(files[len(files)-1]).Funcs(funcs).ParseFS(tfs, files...))
	}
	s.frags = parse("partials.html")
	for _, p := range []string{"dashboard", "ports", "vlans", "lags", "lldp", "macs", "cli"} {
		s.pages[p] = parse("layout.html", "partials.html", p+".html")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.view("dashboard", "Dashboard", "", func(*http.Request) any { return s.dashData() }))
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) { s.frag(w, "status", s.dashData()) })
	mux.HandleFunc("GET /ports", s.view("ports", "Ports", "portrows", func(*http.Request) any { return s.portsPage() }))
	mux.HandleFunc("GET /ports/{port}/row", s.portRowOne)
	mux.HandleFunc("GET /ports/{port}/edit", s.portEdit)
	mux.HandleFunc("POST /ports/{port}/preview", s.portPreview)
	mux.HandleFunc("POST /ports/{port}/apply", s.portApply)
	mux.HandleFunc("GET /vlans", s.view("vlans", "VLANs", "vlanrows", func(*http.Request) any { return s.vlanRows() }))
	mux.HandleFunc("POST /vlans/preview", s.previewHandler("vlanpreview", s.planVLAN))
	mux.HandleFunc("POST /vlans/apply", s.applyHandler("vlanpreview", "vlan", "action", s.planVLAN, "refreshVlans"))
	mux.HandleFunc("POST /bulk/preview", s.previewHandler("bulkpreview", s.planBulk))
	mux.HandleFunc("POST /bulk/apply", s.applyHandler("bulkpreview", "bulk", "kind", s.planBulk, "refreshPorts"))
	mux.HandleFunc("GET /lags", s.view("lags", "LAGs", "lagcontent", func(*http.Request) any { return s.lagsData() }))
	mux.HandleFunc("POST /lags/preview", s.previewHandler("lagpreview", s.planLAG))
	mux.HandleFunc("POST /lags/apply", s.applyHandler("lagpreview", "lag", "action", s.planLAG, "refreshLags"))
	mux.HandleFunc("GET /lldp", s.view("lldp", "LLDP neighbors", "", func(*http.Request) any { return s.lldpData() }))
	mux.HandleFunc("GET /macs", s.view("macs", "MAC table", "macrows", func(r *http.Request) any { return s.macData(r) }))
	mux.HandleFunc("GET /cli", s.view("cli", "CLI", "", func(*http.Request) any { return s.cliView() }))
	mux.HandleFunc("POST /cli", s.cliRun)
	s.registerTerminal(mux)
	mux.HandleFunc("POST /save", s.save)
	mux.HandleFunc("POST /refresh", s.refreshReq)
	mux.Handle("GET /static/", http.FileServerFS(assets))

	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "ok") })
	root.Handle("/", s.basicAuth(http.NewCrossOriginProtection().Handler(mux)))
	return root
}

func (s *server) basicAuth(next http.Handler) http.Handler {
	if s.AuthDisabled {
		return next
	}
	wantU, wantP := sha256.Sum256([]byte(s.AuthUser)), sha256.Sum256([]byte(s.AuthPassword))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		gotU, gotP := sha256.Sum256([]byte(u)), sha256.Sum256([]byte(p))
		if !ok || subtle.ConstantTimeCompare(gotU[:], wantU[:])&subtle.ConstantTimeCompare(gotP[:], wantP[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="brocadectl", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) updateStatus() *update.Status {
	if s.Update == nil {
		return nil
	}
	st := s.Update()
	return &st
}

type pageData struct {
	Title, Nav string
	Banners    []string
	SaveState  saveState
	Update     *update.Status
	Data       any
}

type toastData struct {
	Msg       string
	SaveState saveState
}

func (s *server) banners() []string {
	var b []string
	if s.Fake {
		b = append(b, "FAKE SWITCH — fixtures, no device")
	}
	if _, err := s.Store.Snapshot(); err != nil {
		b = append(b, "Last SNMP poll failed: "+err.Error())
	}
	if _, err := s.Store.Config(); err != nil {
		b = append(b, "Last running-config read failed: "+err.Error())
	}
	return b
}

func (s *server) page(w http.ResponseWriter, name, title string, data any) {
	s.exec(w, s.pages[name], "layout", pageData{Title: title, Nav: name, Banners: s.banners(), SaveState: s.saveState(), Update: s.updateStatus(), Data: data})
}

func (s *server) frag(w http.ResponseWriter, name string, data any) {
	s.exec(w, s.frags, name, data)
}

// view serves a full page, or the frag template to htmx requests when frag is set. Both
// render the same data. Malformed query strings are ignored: absent filters mean "all".
func (s *server) view(name, title, frag string, data func(*http.Request) any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if frag != "" && isHX(r) {
			s.frag(w, frag, data(r))
			return
		}
		s.page(w, name, title, data(r))
	}
}

// toast replaces the toast area with msg, updates the Save config button out-of-band,
// and fires the given htmx events.
func (s *server) toast(w http.ResponseWriter, msg string, triggers ...string) {
	h := w.Header()
	h.Set("HX-Retarget", "#toast")
	h.Set("HX-Reswap", "innerHTML")
	if len(triggers) > 0 {
		h.Set("HX-Trigger", strings.Join(triggers, ","))
	}
	s.frag(w, "toast", toastData{Msg: msg, SaveState: s.saveState()})
}

func (s *server) exec(w http.ResponseWriter, t *template.Template, name string, data any) {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		slog.Error("render failed", "template", name, "err", err)
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Add("Vary", "HX-Request")
	_, _ = buf.WriteTo(w)
}

func (s *server) state() (*model.Snapshot, *model.SwitchConfig) {
	snap, _ := s.Store.Snapshot()
	cfg, _ := s.Store.Config()
	return snap, cfg
}

type planEnv struct {
	Snap *model.Snapshot
	Cfg  *model.SwitchConfig
	Opts plan.Options
}

func (s *server) env() (planEnv, error) {
	snap, cfg := s.state()
	if snap == nil || cfg == nil {
		st := s.Store.Status()
		switch {
		case snap == nil && st.Snapshot.State == store.SyncError:
			return planEnv{}, fmt.Errorf("switch snapshot unavailable: %w", st.Snapshot.Err)
		case cfg == nil && st.Config.State == store.SyncError:
			return planEnv{}, fmt.Errorf("running-config unavailable: %w", st.Config.Err)
		default:
			return planEnv{}, errors.New("switch state not loaded yet")
		}
	}
	return planEnv{snap, cfg, plan.OptionsFor(snap.System.Version, s.DefaultVLAN)}, nil
}

func isHX(r *http.Request) bool { return r.Header.Get("HX-Request") == "true" }

func portSlug(p model.PortID) string { return strings.ReplaceAll(p.String(), "/", "-") }

func hasPort(snap *model.Snapshot, p model.PortID) bool {
	return slices.ContainsFunc(snap.Ports, func(x model.Port) bool { return x.ID == p })
}

func parsePortSlug(v string) (model.PortID, bool) {
	p, ok := model.ParsePortID(strings.ReplaceAll(v, "-", "/"))
	return p, ok && portSlug(p) == v
}
