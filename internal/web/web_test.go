package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CS-5/brocadectl/internal/brocade"
	"github.com/CS-5/brocadectl/internal/brocade/fake"
	"github.com/CS-5/brocadectl/internal/inform"
	"github.com/CS-5/brocadectl/internal/model"
	"github.com/CS-5/brocadectl/internal/store"
	"github.com/CS-5/brocadectl/internal/update"
)

type stubCollector struct{ snap *model.Snapshot }

func (c stubCollector) Collect(context.Context) (*model.Snapshot, error) { return c.snap, nil }

type stubCLI struct {
	mu        sync.Mutex
	execs     [][]string
	configs   [][]string
	configErr error
}

func (c *stubCLI) Exec(_ context.Context, cmds ...string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.execs = append(c.execs, cmds)
	return "exec-out", nil
}

func (c *stubCLI) Configure(_ context.Context, cmds ...string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.configs = append(c.configs, cmds)
	return "config-out", c.configErr
}

var (
	p15  = model.PortID{Unit: 1, Module: 1, Port: 5}
	p131 = model.PortID{Unit: 1, Module: 1, Port: 31}
	p132 = model.PortID{Unit: 1, Module: 1, Port: 32}
)

func fixture() (*model.Snapshot, *model.SwitchConfig) {
	snap := &model.Snapshot{
		CollectedAt: time.Now(),
		System:      model.System{Name: "icx", Version: "08.0.30u", Uptime: 90 * time.Minute},
		Ports: []model.Port{
			{ID: model.PortID{Unit: 1, Module: 1, Port: 1}, AdminUp: true, OperUp: true, SpeedMbps: 1000},
			{ID: p15, Description: "desk", AdminUp: true, InOctets: 5 << 20},
			{ID: model.PortID{Unit: 1, Module: 1, Port: 6}, AdminUp: true},
			{ID: p131, AdminUp: true, OperUp: true},
			{ID: p132, AdminUp: true},
		},
		LLDP: []model.LLDPNeighbor{{LocalPort: p15, SysName: "ap-hall", PortID: "eth0"}},
		MACs: []model.MACEntry{{MAC: "aa:bb:cc:00:00:01", VLAN: 10, Port: p15}, {MAC: "aa:bb:cc:00:00:02", VLAN: 20, Port: p15}},
	}
	cfg := &model.SwitchConfig{
		VLANs: []model.VLAN{
			{ID: 1, Name: "DEFAULT-VLAN"},
			{ID: 10, Name: "lan", Untagged: []model.PortID{p15, {Unit: 1, Module: 1, Port: 6}, {Unit: 1, Module: 1, Port: 7}}},
			{ID: 20, Name: "iot", Tagged: []model.PortID{p15}},
		},
		Interfaces: map[model.PortID]model.InterfaceConfig{p15: {Port: p15, Name: "desk"}},
		LAGs:       []model.LAG{{Name: "Proxmox", ID: 1, Dynamic: true, Ports: []model.PortID{p131, p132}, Primary: p131, Deployed: true}},
	}
	return snap, cfg
}

func newTestServer(t *testing.T, mut func(*Deps)) (http.Handler, *stubCLI) {
	t.Helper()
	snap, cfg := fixture()
	st := store.New(stubCollector{snap}, func(context.Context) (*model.SwitchConfig, error) { return cfg, nil })
	st.PollNow(t.Context())
	st.RefreshConfig(t.Context())
	cli := &stubCLI{}
	d := Deps{
		Store: st, CLI: cli, DefaultVLAN: 1, AuthUser: "admin", AuthPassword: "pw",
		Inform: func() inform.Status { return inform.Status{Enabled: true, URL: "http://ctl/inform", Informs: 7} },
	}
	if mut != nil {
		mut(&d)
	}
	return New(d), cli
}

func do(h http.Handler, method, path string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	r := httptest.NewRequest(method, path, body)
	r.SetBasicAuth("admin", "pw")
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAuth(t *testing.T) {
	h, _ := newTestServer(t, nil)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 || !strings.Contains(w.Header().Get("WWW-Authenticate"), "brocadectl") {
		t.Fatalf("no creds: %d %v", w.Code, w.Header())
	}
	r = httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetBasicAuth("admin", "wrong")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("bad creds: %d", w.Code)
	}
	if w := do(h, "GET", "/", nil, nil); w.Code != 200 {
		t.Fatalf("good creds: %d", w.Code)
	}
}

func TestAuthDisabled(t *testing.T) {
	h, _ := newTestServer(t, func(d *Deps) { d.AuthDisabled = true })
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/ports", nil))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func TestHealthzUnauthenticated(t *testing.T) {
	h, _ := newTestServer(t, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != 200 || w.Body.String() != "ok" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
}

func TestDashboardAndFakeBanner(t *testing.T) {
	h, _ := newTestServer(t, func(d *Deps) { d.Fake = true })
	b := do(h, "GET", "/", nil, nil).Body.String()
	for _, want := range []string{"FAKE SWITCH", "icx", "1h 30m", "http://ctl/inform", `hx-trigger="every 10s"`} {
		if !strings.Contains(b, want) {
			t.Errorf("dashboard missing %q", want)
		}
	}
}

func TestPortsPage(t *testing.T) {
	h, _ := newTestServer(t, nil)
	w := do(h, "GET", "/ports", nil, nil)
	b := w.Body.String()
	for _, want := range []string{`id="port-1-1-5"`, "desk", "ap-hall", "5.0 MB", "10", "20", "/macs?port=1-1-5", `hx-get="/ports/1-1-5/edit"`} {
		if !strings.Contains(b, want) {
			t.Errorf("ports page missing %q", want)
		}
	}
}

func TestPortEditForm(t *testing.T) {
	h, _ := newTestServer(t, nil)
	b := do(h, "GET", "/ports/1-1-5/edit", nil, nil).Body.String()
	if !strings.Contains(b, `name="tagged" value="20" checked`) || !strings.Contains(b, `<option value="10" selected>`) {
		t.Errorf("edit form wrong:\n%s", b)
	}
	if w := do(h, "GET", "/ports/9-9-9/edit", nil, nil); w.Code != 404 {
		t.Errorf("unknown port: %d", w.Code)
	}
	if w := do(h, "GET", "/ports/1-1-05/edit", nil, nil); w.Code != 404 {
		t.Errorf("non-canonical port: %d", w.Code)
	}
}

var portForm = url.Values{"enabled": {"on"}, "description": {"new<desc>"}, "native": {"10"}, "tagged": {"20"}}

func TestPortPreview(t *testing.T) {
	h, cli := newTestServer(t, nil)
	b := do(h, "POST", "/ports/1-1-5/preview", portForm, nil).Body.String()
	if !strings.Contains(b, "interface ethernet 1/1/5") || !strings.Contains(b, "port-name new&lt;desc&gt;") || !strings.Contains(b, "/ports/1-1-5/apply") {
		t.Errorf("preview:\n%s", b)
	}
	if len(cli.configs) != 0 {
		t.Error("preview must not write")
	}
	bad := url.Values{"native": {"5000"}}
	if b := do(h, "POST", "/ports/1-1-5/preview", bad, nil).Body.String(); !strings.Contains(b, "out of range") || strings.Contains(b, "Apply") {
		t.Errorf("validation error not shown:\n%s", b)
	}
	if b := do(h, "POST", "/ports/1-1-5/preview", url.Values{"native": {"77"}}, nil).Body.String(); !strings.Contains(b, "VLAN 77 is not configured") {
		t.Errorf("unknown vlan:\n%s", b)
	}
}

func TestPortApplyReplans(t *testing.T) {
	h, cli := newTestServer(t, nil)
	f := url.Values{"enabled": {"on"}, "description": {"x"}, "native": {"10"}, "commands": {"reload"}}
	w := do(h, "POST", "/ports/1-1-5/apply", f, nil)
	if w.Code != 200 || len(cli.configs) != 1 {
		t.Fatalf("code=%d configs=%v", w.Code, cli.configs)
	}
	if got := strings.Join(cli.configs[0], "|"); got != "vlan 20|no tagged ethernet 1/1/5|exit|interface ethernet 1/1/5|port-name x|exit" {
		t.Errorf("configured %q", got)
	}
	if !strings.Contains(w.Body.String(), "still pending") || !strings.Contains(w.Body.String(), "config-out") {
		t.Errorf("stub CLI leaves config unchanged, so the apply must report pending commands: %s", w.Body)
	}
}

func TestPortApplyCLIError(t *testing.T) {
	h, cli := newTestServer(t, nil)
	cli.configErr = context.Canceled
	w := do(h, "POST", "/ports/1-1-5/apply", portForm, nil)
	if w.Header().Get("HX-Retarget") != "" || !strings.Contains(w.Body.String(), "context canceled") {
		t.Errorf("error response wrong: %v %s", w.Header(), w.Body)
	}
}

func TestVLANPreviewApply(t *testing.T) {
	h, cli := newTestServer(t, nil)
	b := do(h, "GET", "/vlans", nil, nil).Body.String()
	if !strings.Contains(b, "1/1/5-7") {
		t.Errorf("vlans page missing compressed ports:\n%s", b)
	}
	f := url.Values{"action": {"create"}, "id": {"30"}, "name": {"new"}}
	if b := do(h, "POST", "/vlans/preview", f, nil).Body.String(); !strings.Contains(b, "vlan 30 name new by port") {
		t.Errorf("preview:\n%s", b)
	}
	do(h, "POST", "/vlans/apply", f, nil)
	if len(cli.configs) != 1 || cli.configs[0][0] != "vlan 30 name new by port" {
		t.Errorf("configs=%v", cli.configs)
	}
	for _, bad := range []url.Values{
		{"action": {"create"}, "id": {"10"}, "name": {"dup"}},
		{"action": {"delete"}, "id": {"1"}},
		{"action": {"delete"}, "id": {"55"}},
		{"action": {"create"}, "id": {"5000"}, "name": {"x"}},
	} {
		before := len(cli.configs)
		if b := do(h, "POST", "/vlans/apply", bad, nil).Body.String(); !strings.Contains(b, `class="err"`) || len(cli.configs) != before {
			t.Errorf("%v should be rejected:\n%s", bad, b)
		}
	}
}

func pid(n int) model.PortID { return model.PortID{Unit: 1, Module: 1, Port: n} }

func TestCompressPorts(t *testing.T) {
	ps := []model.PortID{pid(3), pid(1), pid(2), pid(9), {Unit: 1, Module: 2, Port: 1}, {Unit: 1, Module: 2, Port: 2}}
	if got, want := compressPorts(ps), "1/1/1-3, 1/1/9, 1/2/1-2"; got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if compressPorts(nil) != "" {
		t.Error("nil")
	}
}

func TestMACFilter(t *testing.T) {
	h, _ := newTestServer(t, nil)
	hx := map[string]string{"HX-Request": "true"}
	b := do(h, "GET", "/macs?mac=BB-CC&vlan=20", nil, hx).Body.String()
	if !strings.Contains(b, "aa:bb:cc:00:00:02") || strings.Contains(b, "aa:bb:cc:00:00:01") || strings.Contains(b, "<html") {
		t.Errorf("filter result:\n%s", b)
	}
	b = do(h, "GET", "/macs?port=1-1-5", nil, nil).Body.String()
	if !strings.Contains(b, "<html") || !strings.Contains(b, "aa:bb:cc:00:00:01") || !strings.Contains(b, `value="1-1-5"`) {
		t.Errorf("full page:\n%s", b)
	}
}

func TestLLDP(t *testing.T) {
	h, _ := newTestServer(t, nil)
	if b := do(h, "GET", "/lldp", nil, nil).Body.String(); !strings.Contains(b, "ap-hall") {
		t.Error(b)
	}
}

func TestCLIExecVsConfigure(t *testing.T) {
	h, cli := newTestServer(t, nil)
	b := do(h, "POST", "/cli", url.Values{"commands": {"show version\n\n show vlan "}}, nil).Body.String()
	if len(cli.execs) != 1 || strings.Join(cli.execs[0], "|") != "show version|show vlan" || len(cli.configs) != 0 {
		t.Fatalf("execs=%v configs=%v", cli.execs, cli.configs)
	}
	if !strings.Contains(b, "exec-out") {
		t.Error(b)
	}
	b = do(h, "POST", "/cli", url.Values{"commands": {"vlan 5"}, "config": {"on"}}, nil).Body.String()
	if len(cli.configs) != 1 || cli.configs[0][0] != "vlan 5" || !strings.Contains(b, "config-out") || !strings.Contains(b, "<details>") {
		t.Errorf("configs=%v\n%s", cli.configs, b)
	}
	if page := do(h, "GET", "/cli", nil, nil).Body.String(); !strings.Contains(page, "change the live switch") || !strings.Contains(page, "vlan 5") {
		t.Error("cli page missing warning or history")
	}
}

func TestCLIHistoryCap(t *testing.T) {
	h, _ := newTestServer(t, nil)
	for range 25 {
		do(h, "POST", "/cli", url.Values{"commands": {"show clock"}}, nil)
	}
	if n := strings.Count(do(h, "GET", "/cli", nil, nil).Body.String(), "<details>"); n != 20 {
		t.Errorf("history entries: %d", n)
	}
}

func TestSaveAndRefresh(t *testing.T) {
	h, cli := newTestServer(t, nil)
	if w := do(h, "POST", "/save", nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "exec-out") || cli.execs[0][0] != "write memory" {
		t.Errorf("save: %d %v", w.Code, cli.execs)
	}
	if w := do(h, "POST", "/refresh", nil, nil); w.Code != 200 {
		t.Error(w.Code)
	}
}

func TestCrossOriginPostRejected(t *testing.T) {
	h, cli := newTestServer(t, nil)
	w := do(h, "POST", "/save", nil, map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"})
	if w.Code != http.StatusForbidden || len(cli.execs) != 0 {
		t.Errorf("code=%d execs=%v", w.Code, cli.execs)
	}
	w = do(h, "POST", "/save", nil, map[string]string{"Sec-Fetch-Site": "same-origin"})
	if w.Code != 200 {
		t.Errorf("same-origin: %d", w.Code)
	}
}

func TestStaticAndErrorBanner(t *testing.T) {
	h, _ := newTestServer(t, nil)
	if w := do(h, "GET", "/static/htmx.min.js", nil, nil); w.Code != 200 || w.Body.Len() < 1000 {
		t.Errorf("htmx: %d", w.Code)
	}
	if w := do(h, "GET", "/templates/layout.html", nil, nil); w.Code != 404 {
		t.Errorf("templates exposed: %d", w.Code)
	}
}

func TestDashboardLAGCount(t *testing.T) {
	h, _ := newTestServer(t, nil)
	if b := do(h, "GET", "/status", nil, nil).Body.String(); !strings.Contains(b, "<dt>LAGs</dt><dd>1</dd>") {
		t.Error(b)
	}
}

func TestPortsPageLAG(t *testing.T) {
	h, _ := newTestServer(t, nil)
	b := do(h, "GET", "/ports", nil, nil).Body.String()
	for _, want := range []string{"LAG Proxmox (primary)", "LAG Proxmox → 1/1/31", `hx-get="/ports/1-1-31/edit"`, `href="#port-1-1-31"`, `name="port" value="1-1-31"`, `id="bulk"`} {
		if !strings.Contains(b, want) {
			t.Errorf("ports page missing %q", want)
		}
	}
	if strings.Contains(b, `/ports/1-1-32/edit`) || strings.Contains(b, `name="port" value="1-1-32"`) {
		t.Error("secondary member must have neither Edit nor a bulk checkbox")
	}
}

func TestSecondaryPortRejected(t *testing.T) {
	h, cli := newTestServer(t, nil)
	if w := do(h, "GET", "/ports/1-1-32/edit", nil, nil); w.Code != http.StatusConflict {
		t.Errorf("edit: %d", w.Code)
	}
	b := do(h, "POST", "/ports/1-1-32/preview", portForm, nil).Body.String()
	if !strings.Contains(b, "member of LAG Proxmox") || strings.Contains(b, "Apply") {
		t.Errorf("preview:\n%s", b)
	}
	b = do(h, "POST", "/ports/1-1-32/apply", portForm, nil).Body.String()
	if !strings.Contains(b, "member of LAG Proxmox") || len(cli.configs) != 0 {
		t.Errorf("apply: configs=%v\n%s", cli.configs, b)
	}
}

func TestBulkPreviewAndApply(t *testing.T) {
	h, cli := newTestServer(t, nil)
	f := url.Values{"kind": {"add-tagged"}, "port": {"1-1-31", "1-1-5", "1-1-5"}, "vlan": {"20", "10"}, "native": {"10"}}
	b := do(h, "POST", "/bulk/preview", f, nil).Body.String()
	const want = "vlan 10|no untagged ethernet 1/1/5|exit|vlan 10|tagged ethernet 1/1/5|exit|interface ethernet 1/1/5|dual-mode 10|exit|vlan 10|tagged ethernet 1/1/31|exit|vlan 20|tagged ethernet 1/1/31|exit|interface ethernet 1/1/31|dual-mode|exit"
	if !strings.Contains(b, strings.ReplaceAll(want, "|", "\n")) || !strings.Contains(b, "2 port(s): 1/1/5, 1/1/31") || !strings.Contains(b, "/bulk/apply") || len(cli.configs) != 0 {
		t.Errorf("preview:\n%s", b)
	}

	f.Set("commands", "reload")
	w := do(h, "POST", "/bulk/apply", f, nil)
	if len(cli.configs) != 1 || strings.Join(cli.configs[0], "|") != want {
		t.Fatalf("configs=%v", cli.configs)
	}
	if !strings.Contains(w.Body.String(), "still pending") {
		t.Errorf("apply: %v %s", w.Header(), w.Body)
	}

	for name, f := range map[string]url.Values{
		"set-native 0": {"kind": {"set-native"}, "port": {"1-1-5"}, "vlan": {"20"}, "native": {"0"}},
		"replace":      {"kind": {"replace"}, "port": {"1-1-5"}, "vlan": {"10"}, "native": {"20"}},
	} {
		if b := do(h, "POST", "/bulk/preview", f, nil).Body.String(); !strings.Contains(b, "/bulk/apply") || strings.Contains(b, `class="err"`) {
			t.Errorf("%s:\n%s", name, b)
		}
	}
	same := url.Values{"kind": {"remove"}, "port": {"1-1-6"}, "vlan": {"20"}}
	if b := do(h, "POST", "/bulk/preview", same, nil).Body.String(); !strings.Contains(b, "no changes") {
		t.Errorf("no-op remove:\n%s", b)
	}
}

func TestBulkRejects(t *testing.T) {
	h, cli := newTestServer(t, nil)
	for name, f := range map[string]url.Values{
		"unknown vlan":   {"kind": {"add-tagged"}, "port": {"1-1-5"}, "vlan": {"77"}},
		"unknown native": {"kind": {"set-native"}, "port": {"1-1-5"}, "native": {"77"}},
		"no ports":       {"kind": {"add-tagged"}, "vlan": {"10"}},
		"no vlans":       {"kind": {"remove"}, "port": {"1-1-5"}},
		"secondary":      {"kind": {"add-tagged"}, "port": {"1-1-32"}, "vlan": {"10"}},
		"unknown port":   {"kind": {"add-tagged"}, "port": {"9-9-9"}, "vlan": {"10"}},
		"bad kind":       {"kind": {"nuke"}, "port": {"1-1-5"}, "vlan": {"10"}},
		"native+tag":     {"kind": {"replace"}, "port": {"1-1-5"}, "vlan": {"10"}, "native": {"10"}},
	} {
		for _, path := range []string{"/bulk/preview", "/bulk/apply"} {
			if b := do(h, "POST", path, f, nil).Body.String(); !strings.Contains(b, `class="err"`) || strings.Contains(b, "Apply to switch") {
				t.Errorf("%s %s should be rejected:\n%s", name, path, b)
			}
		}
	}
	if len(cli.configs) != 0 {
		t.Errorf("rejected requests wrote: %v", cli.configs)
	}
}

func TestLAGsPage(t *testing.T) {
	h, _ := newTestServer(t, nil)
	b := do(h, "GET", "/lags", nil, nil).Body.String()
	for _, want := range []string{"Proxmox", "LACP", "1/1/31 up", "1/1/32 down", `value="1-1-5"`, `hx-post="/lags/preview"`, "Delete LAG 1?"} {
		if !strings.Contains(b, want) {
			t.Errorf("lags page missing %q", want)
		}
	}
	if strings.Contains(b, `<option value="1-1-31">`) {
		t.Error("LAG members offered as primary in create form")
	}
}

func TestBulkSecondaryErrorNamesPortOnce(t *testing.T) {
	h, _ := newTestServer(t, nil)
	f := url.Values{"kind": {"add-tagged"}, "port": {"1-1-32"}, "vlan": {"10"}}
	b := do(h, "POST", "/bulk/preview", f, nil).Body.String()
	if !strings.Contains(b, "1/1/32: port is a member of LAG Proxmox") || strings.Count(b, "1/1/32") != 1 {
		t.Errorf("error:\n%s", b)
	}
}

func TestLAGCreateUpdateDelete(t *testing.T) {
	h, cli := newTestServer(t, nil)

	cf := url.Values{"action": {"create"}, "name": {"uplink"}, "type": {"static"}, "port": {"1-1-6", "1-1-5"}, "primary": {"1-1-6"}}
	b := do(h, "POST", "/lags/preview", cf, nil).Body.String()
	for _, want := range []string{`lag &#34;uplink&#34; static id 2`, "primary-port 1/1/6", "/lags/apply", "1/1/5-6"} {
		if !strings.Contains(b, want) {
			t.Errorf("create preview missing %q:\n%s", want, b)
		}
	}
	if len(cli.configs) != 0 {
		t.Fatal("preview must not write")
	}
	if strings.Contains(do(h, "POST", "/lags/preview", url.Values{"action": {"create"}, "name": {"x"}, "type": {"lacp"}, "port": {"1-1-6", "1-1-5"}}, nil).Body.String(), `name="primary" value="0-0-0"`) {
		t.Error("unset primary must render empty")
	}
	w := do(h, "POST", "/lags/apply", cf, nil)
	if len(cli.configs) != 1 || !slices.Contains(cli.configs[0], `lag "uplink" static id 2`) || !slices.Contains(cli.configs[0], "primary-port 1/1/6") || !strings.Contains(w.Body.String(), "still pending") {
		t.Errorf("create apply configs=%v hdr=%v", cli.configs, w.Header())
	}
	cf.Set("type", "lacp")
	cf.Del("primary")
	if b := do(h, "POST", "/lags/preview", cf, nil).Body.String(); !strings.Contains(b, `lag &#34;uplink&#34; dynamic id 2`) || !strings.Contains(b, "primary-port 1/1/5") {
		t.Errorf("lacp / default primary:\n%s", b)
	}

	uf := url.Values{"action": {"update"}, "id": {"1"}, "name": {"Proxmox"}, "type": {"lacp"}, "primary": {"1-1-31"}, "port": {"1-1-31", "1-1-32", "1-1-6"}}
	if b := do(h, "POST", "/lags/preview", uf, nil).Body.String(); !strings.Contains(b, "ports ethernet 1/1/6") || !strings.Contains(b, "/lags/apply") {
		t.Errorf("update:\n%s", b)
	}
	do(h, "POST", "/lags/apply", uf, nil)
	if len(cli.configs) != 2 {
		t.Errorf("update apply %v", cli.configs)
	}
	uf.Set("port", "1-1-31")
	if b := do(h, "POST", "/lags/preview", uf, nil).Body.String(); !strings.Contains(b, "needs at least 2 ports") {
		t.Errorf("member removal:\n%s", b)
	}

	df := url.Values{"action": {"delete"}, "id": {"1"}, "name": {"Proxmox"}}
	if b := do(h, "POST", "/lags/preview", df, nil).Body.String(); !strings.Contains(b, "no lag &#34;Proxmox&#34; dynamic id 1") || !strings.Contains(b, "delete LAG Proxmox") {
		t.Errorf("delete preview\n%s", b)
	}
	do(h, "POST", "/lags/apply", df, nil)
	if len(cli.configs) != 3 || cli.configs[2][len(cli.configs[2])-1] != `no lag "Proxmox" dynamic id 1` {
		t.Errorf("delete apply %v", cli.configs)
	}

	for name, f := range map[string]url.Values{
		"member of other lag":  {"action": {"create"}, "name": {"x"}, "type": {"lacp"}, "port": {"1-1-32", "1-1-6"}},
		"no ports":             {"action": {"create"}, "name": {"x"}, "type": {"lacp"}},
		"dup id":               {"action": {"create"}, "name": {"x"}, "id": {"1"}, "type": {"lacp"}, "port": {"1-1-6", "1-1-5"}},
		"primary not member":   {"action": {"create"}, "name": {"x"}, "type": {"lacp"}, "port": {"1-1-6", "1-1-5"}, "primary": {"1-1-7"}},
		"bad type":             {"action": {"create"}, "name": {"x"}, "type": {"zap"}, "port": {"1-1-6", "1-1-5"}},
		"update drops primary": {"action": {"update"}, "id": {"1"}, "name": {"Proxmox"}, "type": {"lacp"}, "port": {"1-1-6", "1-1-32"}},
		"update missing":       {"action": {"update"}, "id": {"9"}, "type": {"lacp"}, "port": {"1-1-6", "1-1-5"}},
		"delete missing":       {"action": {"delete"}, "id": {"9"}},
		"bad action":           {"action": {"zap"}, "id": {"1"}},
		"bad id":               {"action": {"delete"}, "id": {"x"}},
	} {
		before := len(cli.configs)
		if b := do(h, "POST", "/lags/apply", f, nil).Body.String(); !strings.Contains(b, `class="err"`) || len(cli.configs) != before {
			t.Errorf("%s should be rejected:\n%s", name, b)
		}
	}
}

func TestCrossOriginBulkAndLAGRejected(t *testing.T) {
	h, cli := newTestServer(t, nil)
	hdr := map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}
	for _, path := range []string{"/bulk/apply", "/lags/apply", "/ports/1-1-5/apply"} {
		f := url.Values{"kind": {"add-tagged"}, "port": {"1-1-5"}, "vlan": {"10"}, "action": {"delete"}, "id": {"1"}}
		if w := do(h, "POST", path, f, hdr); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if len(cli.configs) != 0 {
		t.Errorf("configs=%v", cli.configs)
	}
}

func TestViewServesFragmentToHTMX(t *testing.T) {
	h, _ := newTestServer(t, nil)
	hx := map[string]string{"HX-Request": "true"}
	for path, want := range map[string]string{"/ports": `id="port-1-1-5"`, "/vlans": "DEFAULT-VLAN", "/lags": "Proxmox"} {
		full := do(h, "GET", path, nil, nil).Body.String()
		frag := do(h, "GET", path, nil, hx).Body.String()
		if !strings.Contains(full, "<html") || strings.Contains(frag, "<html") || !strings.Contains(frag, want) {
			t.Errorf("%s: full=%v fragment:\n%s", path, strings.Contains(full, "<html"), frag)
		}
	}
}

// countingServer reports how many times the running-config was re-read after startup.
func countingServer(t *testing.T) (http.Handler, *stubCLI, *atomic.Int32) {
	t.Helper()
	var loads atomic.Int32
	snap, cfg := fixture()
	st := store.New(stubCollector{snap}, func(context.Context) (*model.SwitchConfig, error) {
		loads.Add(1)
		return cfg, nil
	})
	st.PollNow(t.Context())
	st.RefreshConfig(t.Context())
	loads.Store(0)
	cli := &stubCLI{}
	return New(Deps{Store: st, CLI: cli, DefaultVLAN: 1, AuthUser: "admin", AuthPassword: "pw"}), cli, &loads
}

func TestCLIRunsRefreshRunningConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		form url.Values
	}{
		{"exec", url.Values{"commands": {"clear mac-address"}}},
		{"config", url.Values{"commands": {"vlan 5"}, "config": {"on"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, loads := countingServer(t)
			do(h, "POST", "/cli", tc.form, nil)
			if loads.Load() != 1 {
				t.Errorf("running-config reloads: %d, want 1", loads.Load())
			}
		})
	}
}

func TestFailedApplyStillRefreshes(t *testing.T) {
	h, cli, loads := countingServer(t)
	cli.configErr = errors.New("switch rejected")
	w := do(h, "POST", "/ports/1-1-5/apply", portForm, nil)
	if w.Header().Get("HX-Trigger") != "" || !strings.Contains(w.Body.String(), "switch rejected") || !strings.Contains(w.Body.String(), "config-out") {
		t.Errorf("failed apply: %v %s", w.Header(), w.Body)
	}
	if loads.Load() != 1 {
		t.Errorf("running-config reloads: %d, want 1", loads.Load())
	}
}

type overlapCLI struct {
	stubCLI
	active, overlap atomic.Int32
}

func (c *overlapCLI) enter() {
	if c.active.Add(1) > 1 {
		c.overlap.Add(1)
	}
	time.Sleep(20 * time.Millisecond)
	c.active.Add(-1)
}

func (c *overlapCLI) Exec(ctx context.Context, cmds ...string) (string, error) {
	c.enter()
	return c.stubCLI.Exec(ctx, cmds...)
}

func (c *overlapCLI) Configure(ctx context.Context, cmds ...string) (string, error) {
	c.enter()
	return c.stubCLI.Configure(ctx, cmds...)
}

func TestExecAndConfigureShareWriteLock(t *testing.T) {
	cli := &overlapCLI{}
	h, _ := newTestServer(t, func(d *Deps) { d.CLI = cli })
	var wg sync.WaitGroup
	for _, f := range []url.Values{
		{"commands": {"show version"}},
		{"commands": {"vlan 5"}, "config": {"on"}},
		{"commands": {"show vlan"}},
	} {
		wg.Go(func() {
			do(h, "POST", "/cli", f, nil)
		})
	}
	wg.Wait()
	if cli.overlap.Load() != 0 {
		t.Errorf("%d overlapping switch sessions", cli.overlap.Load())
	}
}

func TestCLIHistoryRedactsSecrets(t *testing.T) {
	h, cli := newTestServer(t, nil)
	cmds := "enable super-user-password hunter2\nsnmp-server community s3cret ro\nusername bob password 7 abcdef\nvlan 5"
	b := do(h, "POST", "/cli", url.Values{"commands": {cmds}, "config": {"on"}}, nil).Body.String()
	if len(cli.configs) != 1 || !strings.Contains(strings.Join(cli.configs[0], "\n"), "hunter2") {
		t.Fatalf("switch must receive the real commands: %v", cli.configs)
	}
	page := do(h, "GET", "/cli", nil, nil).Body.String()
	for _, body := range []string{b, page} {
		for _, secret := range []string{"hunter2", "s3cret", "abcdef"} {
			if strings.Contains(body, secret) {
				t.Errorf("history leaks %q:\n%s", secret, body)
			}
		}
	}
	if !strings.Contains(page, "community ****") || !strings.Contains(page, "vlan 5") {
		t.Errorf("history:\n%s", page)
	}
}

// dropCLI forwards to the fake switch but silently skips one command, the way FastIron
// sometimes rejects a line without a recognizable error prefix.
type dropCLI struct {
	*fake.CLI
	drop string
}

func (c dropCLI) Configure(ctx context.Context, cmds ...string) (string, error) {
	return c.CLI.Configure(ctx, slices.DeleteFunc(slices.Clone(cmds), func(s string) bool { return s == c.drop })...)
}

func fakeServer(t *testing.T, wrap func(*fake.CLI) brocade.CLI) http.Handler {
	t.Helper()
	col, fc := fake.New()
	st := store.New(col, fc.ReadConfig)
	st.PollNow(t.Context())
	st.RefreshConfig(t.Context())
	return New(Deps{Store: st, CLI: wrap(fc), DefaultVLAN: 1, AuthDisabled: true})
}

func TestApplyVerifiesAgainstRunningConfig(t *testing.T) {
	form := url.Values{"enabled": {"on"}, "description": {"Office desk"}, "native": {"50"}}

	h := fakeServer(t, func(c *fake.CLI) brocade.CLI { return c })
	w := do(h, "POST", "/ports/1-1-5/apply", form, nil)
	if w.Header().Get("HX-Trigger") != "refreshPorts" || strings.Contains(w.Body.String(), "pending") {
		t.Fatalf("converged apply should toast success: %v %s", w.Header(), w.Body)
	}

	h = fakeServer(t, func(c *fake.CLI) brocade.CLI { return dropCLI{c, "untagged ethernet 1/1/5"} })
	w = do(h, "POST", "/ports/1-1-5/apply", form, nil)
	if w.Header().Get("HX-Trigger") != "" || !strings.Contains(w.Body.String(), "still pending") || !strings.Contains(w.Body.String(), "untagged ethernet 1/1/5") {
		t.Fatalf("silently dropped command must be reported: %v %s", w.Header(), w.Body)
	}
	if !strings.Contains(w.Body.String(), "Remaining commands:") {
		t.Errorf("partial apply should show remaining commands heading:\n%s", w.Body.String())
	}
}

func TestConfigSaveStateLifecycle(t *testing.T) {
	h := fakeServer(t, func(c *fake.CLI) brocade.CLI { return c })

	// Startup: unknown (not dirty).
	if b := do(h, "GET", "/", nil, nil).Body.String(); strings.Contains(b, "dirty") {
		t.Fatalf("startup save button should not be dirty:\n%s", b)
	}

	// Applying a config change marks running-config dirty and updates save button OOB.
	form := url.Values{"enabled": {"on"}, "description": {"Office desk"}, "native": {"50"}}
	w := do(h, "POST", "/ports/1-1-5/apply", form, nil)
	if !strings.Contains(w.Body.String(), `id="save-btn" hx-swap-oob="outerHTML" class="warn dirty"`) {
		t.Fatalf("apply should mark save button dirty OOB:\n%s", w.Body.String())
	}
	if b := do(h, "GET", "/", nil, nil).Body.String(); !strings.Contains(b, `class="warn dirty"`) {
		t.Fatalf("subsequent page loads should reflect dirty save state:\n%s", b)
	}

	// Saving config clears dirty state back to clean.
	w = do(h, "POST", "/save", nil, nil)
	if strings.Contains(w.Body.String(), "dirty") || !strings.Contains(w.Body.String(), "Startup-config matches running-config") {
		t.Fatalf("save should mark save button clean:\n%s", w.Body.String())
	}

	// Config-mode CLI run marks dirty again.
	w = do(h, "POST", "/cli", url.Values{"commands": {"vlan 55"}, "config": {"on"}}, nil)
	if !strings.Contains(w.Body.String(), `class="warn dirty"`) {
		t.Fatalf("config-mode CLI should mark save button dirty:\n%s", w.Body.String())
	}
}

func TestUndeployedLAGSecondaryPortEditable(t *testing.T) {
	snap, cfg := fixture()
	p6 := model.PortID{Unit: 1, Module: 1, Port: 6}
	p1 := model.PortID{Unit: 1, Module: 1, Port: 1}
	cfg.LAGs = append(cfg.LAGs, model.LAG{Name: "Staging", ID: 2, Ports: []model.PortID{p1, p6}, Primary: p1, Deployed: false})
	st := store.New(stubCollector{snap}, func(context.Context) (*model.SwitchConfig, error) { return cfg, nil })
	st.PollNow(t.Context())
	st.RefreshConfig(t.Context())
	h := New(Deps{Store: st, CLI: &stubCLI{}, DefaultVLAN: 1, AuthDisabled: true})

	b := do(h, "GET", "/ports", nil, nil).Body.String()
	if !strings.Contains(b, `hx-get="/ports/1-1-6/edit"`) {
		t.Fatalf("undeployed LAG secondary port must remain editable:\n%s", b)
	}
	if w := do(h, "GET", "/ports/1-1-6/edit", nil, nil); w.Code != http.StatusOK {
		t.Fatalf("undeployed LAG secondary edit returned %d, want 200", w.Code)
	}
}

func TestVersionAndUpdateIndicator(t *testing.T) {
	t.Run("available", func(t *testing.T) {
		const releaseURL = "https://github.com/CS-5/brocadectl/releases/tag/2026.12.02"
		h, _ := newTestServer(t, func(d *Deps) {
			d.Version = "2026.12.01"
			d.Update = func() update.Status {
				return update.Status{
					State:          update.StateAvailable,
					CurrentVersion: "2026.12.01",
					LatestVersion:  "2026.12.02",
					ReleaseURL:     releaseURL,
				}
			}
		})
		b := do(h, "GET", "/", nil, nil).Body.String()
		for _, want := range []string{
			`<a class="badge update" href="` + releaseURL + `" target="_blank" rel="noopener" title="Run: sudo brocadectl update">Update 2026.12.02</a>`,
			"<dt>Version</dt><dd>2026.12.01</dd>",
			"2026.12.02 available",
			"sudo brocadectl update",
		} {
			if !strings.Contains(b, want) {
				t.Errorf("dashboard missing %q:\n%s", want, b)
			}
		}
		if ports := do(h, "GET", "/ports", nil, nil).Body.String(); !strings.Contains(ports, "Update 2026.12.02") {
			t.Errorf("nav update badge missing on /ports:\n%s", ports)
		}
	})

	t.Run("up-to-date", func(t *testing.T) {
		h, _ := newTestServer(t, func(d *Deps) {
			d.Version = "2026.12.01"
			d.Update = func() update.Status {
				return update.Status{
					State:          update.StateUpToDate,
					CurrentVersion: "2026.12.01",
					LatestVersion:  "2026.12.01",
				}
			}
		})
		b := do(h, "GET", "/", nil, nil).Body.String()
		if strings.Contains(b, "badge update") {
			t.Errorf("up-to-date must not render nav update badge:\n%s", b)
		}
		for _, want := range []string{"<dt>Version</dt><dd>2026.12.01</dd>", "Up to date"} {
			if !strings.Contains(b, want) {
				t.Errorf("dashboard missing %q:\n%s", want, b)
			}
		}
	})

	t.Run("idle and error", func(t *testing.T) {
		h, _ := newTestServer(t, func(d *Deps) {
			d.Version = "2026.12.01"
			d.Update = func() update.Status { return update.Status{State: update.StateIdle} }
		})
		if b := do(h, "GET", "/status", nil, nil).Body.String(); !strings.Contains(b, "Checking…") {
			t.Errorf("idle status missing Checking…:\n%s", b)
		}

		h, _ = newTestServer(t, func(d *Deps) {
			d.Version = "2026.12.01"
			d.Update = func() update.Status { return update.Status{State: update.StateError, LastError: "network down"} }
		})
		if b := do(h, "GET", "/status", nil, nil).Body.String(); !strings.Contains(b, `title="network down">Check failed</span>`) {
			t.Errorf("error status missing Check failed with title:\n%s", b)
		}
	})

	t.Run("empty version and nil update", func(t *testing.T) {
		h, _ := newTestServer(t, nil)
		b := do(h, "GET", "/", nil, nil).Body.String()
		if strings.Contains(b, "badge update") || strings.Contains(b, "<h2>brocadectl</h2>") {
			t.Errorf("empty version and nil update should omit badge and card:\n%s", b)
		}
	})
}
