package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/CS-5/brocadectl/internal/brocade"
	"github.com/CS-5/brocadectl/internal/model"
	"github.com/CS-5/brocadectl/internal/store"
)

type pipeShell struct {
	in  *io.PipeReader // bytes the client typed, echoed back
	inW *io.PipeWriter
	mu  sync.Mutex
	rs  [][2]int
	rsc chan struct{}
}

func newPipeShell() *pipeShell {
	r, w := io.Pipe()
	return &pipeShell{in: r, inW: w, rsc: make(chan struct{}, 4)}
}

func (p *pipeShell) Read(b []byte) (int, error)  { return p.in.Read(b) }
func (p *pipeShell) Write(b []byte) (int, error) { return p.inW.Write(b) }
func (p *pipeShell) Close() error                { return p.inW.Close() }
func (p *pipeShell) Resize(c, r int) error {
	p.mu.Lock()
	p.rs = append(p.rs, [2]int{c, r})
	p.mu.Unlock()
	p.rsc <- struct{}{}
	return nil
}

type stubTerminal struct {
	sh    *pipeShell
	size  chan [2]int
	opens atomic.Int32
}

func (s *stubTerminal) OpenShell(_ context.Context, cols, rows int) (brocade.Shell, error) {
	s.opens.Add(1)
	s.size <- [2]int{cols, rows}
	return s.sh, nil
}

func termServer(t *testing.T) (*httptest.Server, *stubTerminal) {
	t.Helper()
	st := &stubTerminal{sh: newPipeShell(), size: make(chan [2]int, 1)}
	h, _ := newTestServer(t, func(d *Deps) { d.Terminal = st })
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, st
}

func wsURL(srv *httptest.Server) string {
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/terminal/ws"
}

func authHeader() http.Header {
	h := http.Header{}
	h.Set("Authorization", "Basic YWRtaW46cHc=") // admin:pw
	return h
}

func TestTerminalEchoAndResize(t *testing.T) {
	srv, st := termServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, wsURL(srv), &websocket.DialOptions{HTTPHeader: authHeader()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseNow() }()

	if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":100,"rows":30}`)); err != nil {
		t.Fatal(err)
	}
	if got := <-st.size; got != [2]int{100, 30} {
		t.Errorf("initial size = %v", got)
	}

	if err := c.Write(ctx, websocket.MessageBinary, []byte("show version\r")); err != nil {
		t.Fatal(err)
	}
	typ, b, err := c.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || string(b) != "show version\r" {
		t.Fatalf("echo = %v %q %v", typ, b, err)
	}

	if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":90,"rows":20}`)); err != nil {
		t.Fatal(err)
	}
	<-st.sh.rsc
	st.sh.mu.Lock()
	if len(st.sh.rs) != 1 || st.sh.rs[0] != [2]int{90, 20} {
		t.Errorf("shell resizes = %v", st.sh.rs)
	}
	st.sh.mu.Unlock()

	_ = st.sh.inW.Close()
	if _, _, err := c.Read(ctx); websocket.CloseStatus(err) != websocket.StatusNormalClosure {
		t.Errorf("close status = %v (%v)", websocket.CloseStatus(err), err)
	}
}

func TestTerminalDefaultSize(t *testing.T) {
	srv, st := termServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, wsURL(srv), &websocket.DialOptions{HTTPHeader: authHeader()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseNow() }()
	if got := <-st.size; got != [2]int{defaultCols, defaultRows} {
		t.Errorf("default size = %v", got)
	}
}

func TestTerminalRejectsCrossOrigin(t *testing.T) {
	srv, _ := termServer(t)
	h := authHeader()
	h.Set("Origin", "https://evil.example")
	_, resp, err := websocket.Dial(t.Context(), wsURL(srv), &websocket.DialOptions{HTTPHeader: h})
	if err == nil {
		t.Fatal("cross-origin upgrade accepted")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("response = %v, want 403", resp)
	}
}

func TestTerminalRequiresAuth(t *testing.T) {
	srv, _ := termServer(t)
	_, resp, err := websocket.Dial(t.Context(), wsURL(srv), nil)
	if err == nil {
		t.Fatal("unauthenticated upgrade accepted")
	}
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("response = %v, want 401", resp)
	}
}

func TestTerminalPage(t *testing.T) {
	for _, tc := range []struct {
		name string
		term brocade.Terminal
		want string
	}{
		{"available", &stubTerminal{}, "/static/xterm/xterm.js"},
		{"unavailable", nil, "terminal is unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newTestServer(t, func(d *Deps) { d.Terminal = tc.term })
			req := httptest.NewRequest(http.MethodGet, "/terminal", nil)
			req.SetBasicAuth("admin", "pw")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			body := rec.Body.String()
			if rec.Code != 200 || !strings.Contains(body, tc.want) || !strings.Contains(body, `href="/terminal"`) {
				t.Errorf("status %d, body missing %q", rec.Code, tc.want)
			}
		})
	}
}

func TestTerminalDeadConnectionOpensNoShell(t *testing.T) {
	srv, st := termServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, wsURL(srv), &websocket.DialOptions{HTTPHeader: authHeader()})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.CloseNow()
	time.Sleep(500 * time.Millisecond)
	if n := st.opens.Load(); n != 0 {
		t.Errorf("OpenShell called %d times for a closed connection", n)
	}
}

func TestTerminalCloseRequestsRefresh(t *testing.T) {
	var loads atomic.Int32
	snap, cfg := fixture()
	st := store.New(stubCollector{snap}, func(context.Context) (*model.SwitchConfig, error) {
		loads.Add(1)
		return cfg, nil
	})
	rctx, stop := context.WithCancel(t.Context())
	defer stop()
	go st.Run(rctx, time.Hour, time.Hour)
	deadline := time.Now().Add(5 * time.Second)
	for loads.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	base := loads.Load()

	term := &stubTerminal{sh: newPipeShell(), size: make(chan [2]int, 1)}
	h, _ := newTestServer(t, func(d *Deps) { d.Store, d.Terminal = st, term })
	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, wsURL(srv), &websocket.DialOptions{HTTPHeader: authHeader()})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":80,"rows":24}`)); err != nil {
		t.Fatal(err)
	}
	<-term.size
	if loads.Load() != base {
		t.Fatal("refresh happened before the session closed")
	}
	_ = term.sh.inW.Close()
	_, _, _ = c.Read(ctx)
	for loads.Load() == base && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if loads.Load() == base {
		t.Error("closing the terminal did not refresh the running-config")
	}
}
