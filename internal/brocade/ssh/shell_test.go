package ssh

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/CS-5/brocadectl/internal/config"
)

type ptySwitch struct {
	ln net.Listener

	mu      sync.Mutex
	term    string
	cols    uint32
	rows    uint32
	resizes [][2]uint32
	lines   []string
	changed chan struct{}
}

func newPTYSwitch(t *testing.T) *ptySwitch {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &ptySwitch{ln: ln, changed: make(chan struct{}, 16)}
	t.Cleanup(func() { _ = ln.Close() })
	sc := &gossh.ServerConfig{PasswordCallback: func(gossh.ConnMetadata, []byte) (*gossh.Permissions, error) { return nil, nil }}
	sc.AddHostKey(signer)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(conn, sc)
		}
	}()
	return s
}

func (s *ptySwitch) notify() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

func (s *ptySwitch) handle(conn net.Conn, sc *gossh.ServerConfig) {
	_, chans, reqs, err := gossh.NewServerConn(conn, sc)
	if err != nil {
		return
	}
	go gossh.DiscardRequests(reqs)
	for nc := range chans {
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			for r := range creqs {
				switch r.Type {
				case "pty-req":
					var p struct {
						Term       string
						Cols, Rows uint32
						W, H       uint32
						Modes      string
					}
					_ = gossh.Unmarshal(r.Payload, &p)
					s.mu.Lock()
					s.term, s.cols, s.rows = p.Term, p.Cols, p.Rows
					s.mu.Unlock()
					_ = r.Reply(true, nil)
				case "window-change":
					var p struct{ Cols, Rows, W, H uint32 }
					_ = gossh.Unmarshal(r.Payload, &p)
					s.mu.Lock()
					s.resizes = append(s.resizes, [2]uint32{p.Cols, p.Rows})
					s.mu.Unlock()
					s.notify()
				case "shell":
					_ = r.Reply(true, nil)
					go s.serve(ch)
				default:
					_ = r.Reply(false, nil)
				}
			}
		}()
	}
}

func (s *ptySwitch) serve(ch gossh.Channel) {
	defer func() { _ = ch.Close() }()
	_, _ = io.WriteString(ch, "\r\nICX6450>")
	r := bufio.NewReader(ch)
	for {
		line, err := r.ReadString('\r')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		s.mu.Lock()
		s.lines = append(s.lines, line)
		s.mu.Unlock()
		s.notify()
		switch line {
		case "enable":
			_, _ = io.WriteString(ch, "enable\r\nPassword:")
			pw, _ := r.ReadString('\r')
			s.mu.Lock()
			s.lines = append(s.lines, "pw="+strings.TrimSpace(pw))
			s.mu.Unlock()
			s.notify()
			_, _ = io.WriteString(ch, "\r\nICX6450#")
		default:
			_, _ = io.WriteString(ch, line+"\r\nICX6450#")
		}
	}
}

func (s *ptySwitch) waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		s.mu.Lock()
		ok := cond()
		s.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-s.changed:
		case <-deadline:
			t.Fatal("timed out waiting for switch state")
		}
	}
}

func (s *ptySwitch) client() *Client {
	port := s.ln.Addr().(*net.TCPAddr).Port
	return New(config.Brocade{Host: "127.0.0.1", SSHPort: port, SSHUser: "admin", SSHPassword: "pw", EnablePassword: "en"})
}

func readUntil(t *testing.T, r io.Reader, want string) string {
	t.Helper()
	var got strings.Builder
	buf := make([]byte, 256)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !strings.Contains(got.String(), want) {
			n, err := r.Read(buf)
			got.Write(buf[:n])
			if err != nil {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %q; got %q", want, got.String())
	}
	return got.String()
}

func TestOpenShell(t *testing.T) {
	sw := newPTYSwitch(t)
	sh, err := sw.client().OpenShell(t.Context(), 132, 43)
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()

	out := readUntil(t, sh, "ICX6450#")
	if !strings.Contains(out, "ICX6450>") || !strings.Contains(out, "Password:") {
		t.Errorf("output not passed through: %q", out)
	}
	sw.waitFor(t, func() bool { return len(sw.lines) >= 2 })
	sw.mu.Lock()
	if sw.term != "xterm" || sw.cols != 132 || sw.rows != 43 {
		t.Errorf("pty = %q %dx%d", sw.term, sw.cols, sw.rows)
	}
	if sw.lines[0] != "enable" || sw.lines[1] != "pw=en" {
		t.Errorf("auto-enable lines = %v", sw.lines)
	}
	sw.mu.Unlock()
	if strings.Contains(out, "en\r") {
		t.Errorf("password leaked to output: %q", out)
	}

	if _, err := sh.Write([]byte("show version\r")); err != nil {
		t.Fatal(err)
	}
	readUntil(t, sh, "show version")
	if err := sh.Resize(80, 24); err != nil {
		t.Fatal(err)
	}
	sw.waitFor(t, func() bool { return len(sw.resizes) == 1 })
	if sw.resizes[0] != [2]uint32{80, 24} {
		t.Errorf("resize = %v", sw.resizes)
	}
}

func TestOpenShellCap(t *testing.T) {
	sw := newPTYSwitch(t)
	c := sw.client()
	open := make([]io.Closer, 0, MaxShells)
	for range MaxShells {
		sh, err := c.OpenShell(t.Context(), 80, 24)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, sh)
	}
	if _, err := c.OpenShell(t.Context(), 80, 24); !errors.Is(err, ErrTooManyShells) {
		t.Fatalf("err = %v, want ErrTooManyShells", err)
	}
	_ = open[0].Close()
	_ = open[0].Close()
	sh, err := c.OpenShell(t.Context(), 80, 24)
	if err != nil {
		t.Fatalf("slot not released: %v", err)
	}
	_ = sh.Close()
	_ = open[1].Close()
}

func TestOpenShellDialFailureReleasesSlot(t *testing.T) {
	c := New(config.Brocade{Host: "127.0.0.1", SSHPort: 1})
	for range MaxShells + 1 {
		if _, err := c.OpenShell(t.Context(), 80, 24); err == nil || errors.Is(err, ErrTooManyShells) {
			t.Fatalf("err = %v, want dial error", err)
		}
	}
}

func TestEnableWriterPrivilegedLoginStopsInspecting(t *testing.T) {
	w := &enableWriter{password: "secret"}
	if got := w.advance([]byte("\r\nICX6450#")); got != "" || w.state != enableDone {
		t.Fatalf("priv login: reply=%q state=%v, want done", got, w.state)
	}
	// A later line resembling a user prompt must never spuriously send "enable".
	if got := w.advance([]byte("\r\nICX6450>")); got != "" || w.state != enableDone {
		t.Fatalf("post-done prompt: reply=%q state=%v, want empty", got, w.state)
	}
}

func TestClassifyPrompt(t *testing.T) {
	for line, want := range map[string]promptKind{
		"":                         promptNone,
		"normal output line":       promptNone,
		"ICX6450>":                 promptUser,
		"ICX6450#":                 promptPriv,
		"ICX6450(config)#":         promptConfig,
		"ICX6450(config-vlan-10)#": promptConfig,
		"Password:":                promptPassword,
		"--More--, next page":      promptMore,
	} {
		if got := classifyPrompt(line); got != want {
			t.Errorf("classifyPrompt(%q) = %v, want %v", line, got, want)
		}
	}
}
