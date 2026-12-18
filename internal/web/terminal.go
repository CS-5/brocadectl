package web

import (
	"context"
	"encoding/json"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/coder/websocket"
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
	Type       string `json:"type"`
	Cols, Rows int
}

// parseResize returns the size from a resize control message, clamped to a sane range.
func parseResize(b []byte) (cols, rows int, ok bool) {
	var m termControl
	if json.Unmarshal(b, &m) != nil || m.Type != "resize" || m.Cols < 1 || m.Rows < 1 {
		return 0, 0, false
	}
	return min(m.Cols, 500), min(m.Rows, 200), true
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
	defer c.CloseNow()
	c.SetReadLimit(terminalMaxMessage)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// The first message may carry the initial size. coder/websocket closes the connection
	// when a read's context expires, so the read runs without a deadline and a timer
	// decides when to stop waiting for it.
	type wsMsg struct {
		typ websocket.MessageType
		b   []byte
		err error
	}
	firstCh := make(chan wsMsg, 1)
	go func() {
		typ, b, err := c.Read(ctx)
		firstCh <- wsMsg{typ, b, err}
	}()

	cols, rows := defaultCols, defaultRows
	var pending []byte
	first := func(m wsMsg) {
		if m.typ == websocket.MessageText {
			if cc, rr, ok := parseResize(m.b); ok {
				cols, rows = cc, rr
			}
		} else {
			pending = m.b
		}
	}
	timer := time.NewTimer(terminalFirstResize)
	defer timer.Stop()
	gotFirst := false
	select {
	case m := <-firstCh:
		if m.err != nil {
			return
		}
		gotFirst = true
		first(m)
	case <-timer.C:
	case <-ctx.Done():
		return
	}

	sh, err := s.Terminal.OpenShell(ctx, cols, rows)
	if err != nil {
		slog.Warn("terminal open failed", "remote", r.RemoteAddr, "err", err)
		c.Write(ctx, websocket.MessageBinary, []byte("\r\nCould not open switch session: "+err.Error()+"\r\n"))
		c.Close(websocket.StatusInternalError, "open failed")
		return
	}
	// The session can change the switch, so the planner's cached state is stale afterwards.
	defer s.Store.RequestRefresh()
	defer sh.Close()

	user, _, _ := r.BasicAuth()
	started := time.Now()
	slog.Info("terminal opened", "remote", r.RemoteAddr, "user", user)
	defer func() {
		slog.Info("terminal closed", "remote", r.RemoteAddr, "user", user, "duration", time.Since(started).Round(time.Second))
	}()

	idle := time.AfterFunc(terminalIdleTimeout, func() {
		c.Write(ctx, websocket.MessageBinary, []byte("\r\nSession closed: idle for "+terminalIdleTimeout.String()+".\r\n"))
		c.Close(websocket.StatusPolicyViolation, "idle timeout")
		cancel()
	})
	defer idle.Stop()

	go func() {
		defer cancel()
		buf := make([]byte, 4096)
		for {
			n, err := sh.Read(buf)
			if n > 0 && c.Write(ctx, websocket.MessageBinary, buf[:n]) != nil {
				return
			}
			if err != nil {
				if err == io.EOF {
					c.Close(websocket.StatusNormalClosure, "session ended")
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
				pctx, pcancel := context.WithTimeout(ctx, terminalPingEvery)
				err := c.Ping(pctx)
				pcancel()
				if err != nil {
					cancel()
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()

	if len(pending) > 0 {
		sh.Write(pending)
		idle.Reset(terminalIdleTimeout)
	}
	for {
		var typ websocket.MessageType
		var b []byte
		if gotFirst {
			var err error
			if typ, b, err = c.Read(ctx); err != nil {
				return
			}
		} else {
			// The deadline-free first read is still pending; it is the next message.
			select {
			case m := <-firstCh:
				if m.err != nil {
					return
				}
				typ, b, gotFirst = m.typ, m.b, true
			case <-ctx.Done():
				return
			}
		}
		if typ == websocket.MessageText {
			if cc, rr, ok := parseResize(b); ok {
				sh.Resize(cc, rr)
			}
			continue
		}
		idle.Reset(terminalIdleTimeout)
		if _, err := sh.Write(b); err != nil {
			return
		}
	}
}
