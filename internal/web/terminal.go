package web

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/CS-5/brocadectl/internal/brocade"
)

const (
	terminalIdleTimeout = 15 * time.Minute
	terminalPingEvery   = 30 * time.Second
	terminalFirstResize = 3 * time.Second
	terminalMaxMessage  = 64 << 10
	defaultCols         = 120
	defaultRows         = 40
)

func (s *server) registerTerminal(mux *http.ServeMux) {
	s.pages["terminal"] = template.Must(template.New("terminal.html").Funcs(funcs).
		ParseFS(assets, "templates/layout.html", "templates/partials.html", "templates/terminal.html"))
	mux.HandleFunc("GET /terminal", s.terminalPage)
	mux.HandleFunc("GET /terminal/ws", s.terminalWS)
}

func (s *server) terminalPage(w http.ResponseWriter, _ *http.Request) {
	s.page(w, "terminal", "Terminal", s.Terminal != nil)
}

type termControl struct {
	Type string `json:"type"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

// parseResize returns the size from a resize control message, clamped to a sane range.
func parseResize(b []byte) (cols, rows int, ok bool) {
	var m termControl
	if json.Unmarshal(b, &m) != nil || m.Type != "resize" || m.Cols < 1 || m.Rows < 1 {
		return 0, 0, false
	}
	return min(m.Cols, 500), min(m.Rows, 200), true
}

// termState tracks the lifecycle phase of a browser WebSocket terminal session.
type termState uint8

const (
	termAwaitFirst termState = iota // waiting briefly for initial resize message before opening PTY
	termOpening                     // dialing and requesting PTY from the switch
	termBridging                    // forwarding bytes, resizes, and pings until close or idle timeout
	termClosed                      // session ended and resources released
)

// firstReadState tracks whether the deadline-free initial WebSocket read has already been
// consumed during the initial-size handshake.
type firstReadState uint8

const (
	firstReadPending firstReadState = iota
	firstReadConsumed
)

type wsMsg struct {
	typ websocket.MessageType
	b   []byte
	err error
}

type termSession struct {
	s         *server
	conn      *websocket.Conn
	remote    string
	user      string
	ctx       context.Context
	cancel    context.CancelFunc
	state     termState
	firstCh   chan wsMsg
	firstRead firstReadState
	cols      int
	rows      int
	pending   []byte
}

func newTermSession(s *server, conn *websocket.Conn, r *http.Request) *termSession {
	ctx, cancel := context.WithCancel(r.Context())
	user, _, _ := r.BasicAuth()
	return &termSession{
		s:       s,
		conn:    conn,
		remote:  r.RemoteAddr,
		user:    user,
		ctx:     ctx,
		cancel:  cancel,
		state:   termAwaitFirst,
		firstCh: make(chan wsMsg, 1),
		cols:    defaultCols,
		rows:    defaultRows,
	}
}

// awaitInitialSize waits up to terminalFirstResize for the browser's first frame so the
// switch PTY opens at the real viewport size. coder/websocket closes the connection when a
// read's context expires, so the read runs without a deadline and a timer bounds the wait.
func (ts *termSession) awaitInitialSize() bool {
	go func() {
		typ, b, err := ts.conn.Read(ts.ctx)
		ts.firstCh <- wsMsg{typ, b, err}
	}()

	timer := time.NewTimer(terminalFirstResize)
	defer timer.Stop()
	select {
	case m := <-ts.firstCh:
		ts.firstRead = firstReadConsumed
		if m.err != nil {
			ts.state = termClosed
			return false
		}
		if m.typ == websocket.MessageText {
			if cc, rr, ok := parseResize(m.b); ok {
				ts.cols, ts.rows = cc, rr
			}
		} else {
			ts.pending = m.b
		}
	case <-timer.C:
	case <-ts.ctx.Done():
		ts.state = termClosed
		return false
	}
	ts.state = termOpening
	return true
}

func (ts *termSession) nextMessage() (websocket.MessageType, []byte, error) {
	if ts.firstRead == firstReadConsumed {
		return ts.conn.Read(ts.ctx)
	}
	// The deadline-free first read is still pending; it is the next client message.
	select {
	case m := <-ts.firstCh:
		ts.firstRead = firstReadConsumed
		return m.typ, m.b, m.err
	case <-ts.ctx.Done():
		return 0, nil, ts.ctx.Err()
	}
}

func (ts *termSession) bridge(sh brocade.Shell) {
	ts.state = termBridging
	idle := time.AfterFunc(terminalIdleTimeout, func() {
		_ = ts.conn.Write(ts.ctx, websocket.MessageBinary, []byte("\r\nSession closed: idle for "+terminalIdleTimeout.String()+".\r\n"))
		_ = ts.conn.Close(websocket.StatusPolicyViolation, "idle timeout")
		ts.cancel()
	})
	defer idle.Stop()

	go func() {
		defer ts.cancel()
		buf := make([]byte, 4096)
		for {
			n, err := sh.Read(buf)
			if n > 0 && ts.conn.Write(ts.ctx, websocket.MessageBinary, buf[:n]) != nil {
				return
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					_ = ts.conn.Close(websocket.StatusNormalClosure, "session ended")
				}
				return
			}
		}
	}()
	go func() {
		t := time.NewTicker(terminalPingEvery)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				pctx, pcancel := context.WithTimeout(ts.ctx, terminalPingEvery)
				err := ts.conn.Ping(pctx)
				pcancel()
				if err != nil {
					ts.cancel()
					return
				}
			case <-ts.ctx.Done():
				return
			}
		}
	}()

	if len(ts.pending) > 0 {
		if _, err := sh.Write(ts.pending); err != nil {
			return
		}
		idle.Reset(terminalIdleTimeout)
	}
	for {
		typ, b, err := ts.nextMessage()
		if err != nil {
			return
		}
		if typ == websocket.MessageText {
			if cc, rr, ok := parseResize(b); ok {
				_ = sh.Resize(cc, rr)
			}
			continue
		}
		idle.Reset(terminalIdleTimeout)
		if _, err := sh.Write(b); err != nil {
			return
		}
	}
}

// terminalWS bridges a browser websocket to a switch shell. Binary messages carry terminal
// bytes both ways; text messages from the browser are JSON control messages. Cross-origin
// upgrades are refused by websocket.Accept, which is the CSRF defense for this GET.
func (s *server) terminalWS(w http.ResponseWriter, r *http.Request) {
	if s.Terminal == nil {
		http.Error(w, "terminal unavailable", http.StatusNotFound)
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	c.SetReadLimit(terminalMaxMessage)

	ts := newTermSession(s, c, r)
	defer ts.cancel()

	if !ts.awaitInitialSize() {
		return
	}
	sh, err := s.Terminal.OpenShell(ts.ctx, ts.cols, ts.rows)
	if err != nil {
		ts.state = termClosed
		slog.Warn("terminal open failed", "remote", ts.remote, "err", err)
		_ = c.Write(ts.ctx, websocket.MessageBinary, []byte("\r\nCould not open switch session: "+err.Error()+"\r\n"))
		_ = c.Close(websocket.StatusInternalError, "open failed")
		return
	}
	// The session can change the switch, so the planner's cached state may be stale afterwards.
	defer func() {
		ts.state = termClosed
		s.markConfigDirty()
		s.Store.RequestRefresh()
	}()
	defer sh.Close()

	started := time.Now()
	slog.Info("terminal opened", "remote", ts.remote, "user", ts.user)
	defer func() {
		slog.Info("terminal closed", "remote", ts.remote, "user", ts.user, "duration", time.Since(started).Round(time.Second))
	}()

	ts.bridge(sh)
}
