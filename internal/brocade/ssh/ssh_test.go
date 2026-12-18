package ssh

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/CS-5/brocadectl/internal/config"
)

type fakeSwitch struct {
	ln      net.Listener
	hostKey gossh.Signer
	mu      sync.Mutex
	cmds    []string
	hang    bool
}

func newFakeSwitch(t *testing.T) *fakeSwitch {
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
	f := &fakeSwitch{ln: ln, hostKey: signer}
	t.Cleanup(func() { _ = ln.Close() })
	go f.accept()
	return f
}

func (f *fakeSwitch) cfg() config.Brocade {
	addr := f.ln.Addr().(*net.TCPAddr)
	return config.Brocade{Host: "127.0.0.1", SSHPort: addr.Port, SSHUser: "admin", SSHPassword: "pw", EnablePassword: "en"}
}

func (f *fakeSwitch) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...)
}

func (f *fakeSwitch) accept() {
	sc := &gossh.ServerConfig{PasswordCallback: func(c gossh.ConnMetadata, p []byte) (*gossh.Permissions, error) {
		if c.User() == "admin" && string(p) == "pw" {
			return nil, nil
		}
		return nil, io.EOF
	}}
	sc.AddHostKey(f.hostKey)
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go func() {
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
						_ = r.Reply(r.Type == "pty-req" || r.Type == "shell", nil)
						if r.Type == "shell" {
							go f.serve(ch)
						}
					}
				}()
			}
		}()
	}
}

func (f *fakeSwitch) serve(ch gossh.Channel) {
	defer func() { _ = ch.Close() }()
	if f.hang {
		_, _ = io.WriteString(ch, "ICX6450>")
		select {}
	}
	_, _ = io.WriteString(ch, "\r\nUser Access Verification\r\nICX6450>")
	r := bufio.NewReader(ch)
	mode := ">"
	prompt := func() {
		switch mode {
		case ">":
			_, _ = io.WriteString(ch, "ICX6450>")
		case "#":
			_, _ = io.WriteString(ch, "ICX6450#")
		default:
			_, _ = io.WriteString(ch, "ICX6450(config"+mode+")#")
		}
	}
	for {
		line, err := r.ReadString('\r')
		if err != nil {
			return
		}
		cmd := strings.TrimSpace(line)
		_, _ = io.WriteString(ch, cmd+"\r\n")
		f.mu.Lock()
		f.cmds = append(f.cmds, cmd)
		f.mu.Unlock()
		switch {
		case cmd == "enable":
			_, _ = io.WriteString(ch, "Password:")
			pw, _ := r.ReadString('\r')
			_, _ = io.WriteString(ch, "\r\n")
			if strings.TrimSpace(pw) == "en" {
				mode = "#"
			} else {
				_, _ = io.WriteString(ch, "Error - Incorrect password.\r\n")
			}
		case cmd == "configure terminal":
			mode = ""
		case cmd == "end":
			mode = "#"
		case strings.HasPrefix(cmd, "vlan "):
			mode = "-vlan"
		case cmd == "exit":
			mode = ""
		case cmd == "show version":
			_, _ = io.WriteString(ch, "  IronWare Version 08.0.30uT313\r\n  Uptime 1 day\r\n--More--, next page: Space, next line: Return key, quit: Control-c")
			sp := make([]byte, 1)
			_, _ = io.ReadFull(r, sp)
			_, _ = io.WriteString(ch, "\r                                                              \r  Last line\r\n")
		case cmd == "skip-page-display":
		default:
			_, _ = io.WriteString(ch, "Invalid input -> "+cmd+"\r\nType ? for a list\r\n")
		}
		prompt()
	}
}

func TestExecAndConfigure(t *testing.T) {
	f := newFakeSwitch(t)
	c := New(f.cfg())
	ctx := t.Context()

	out, err := c.Exec(ctx, "show version")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"IronWare Version 08.0.30uT313", "Last line"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"\r", "ICX6450#", "--More--", "show version"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q:\n%q", bad, out)
		}
	}

	_, err = c.Configure(ctx, "vlan 10 name Lab by port", "exit")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(f.commands(), "|")
	want := "enable|skip-page-display|show version|enable|skip-page-display|configure terminal|vlan 10 name Lab by port|exit|end"
	if got != want {
		t.Errorf("commands\n got %s\nwant %s", got, want)
	}
}

func TestBadPasswordsAndPinning(t *testing.T) {
	f := newFakeSwitch(t)

	cfg := f.cfg()
	cfg.SSHPassword = "wrong"
	if _, err := New(cfg).Exec(t.Context(), "show version"); err == nil {
		t.Error("want auth failure")
	}

	cfg = f.cfg()
	cfg.EnablePassword = "nope"
	if _, err := New(cfg).Exec(t.Context(), "show version"); err == nil || !strings.Contains(err.Error(), "enable failed") {
		t.Errorf("want enable failure, got %v", err)
	}

	cfg = f.cfg()
	cfg.SSHHostKey = string(gossh.MarshalAuthorizedKey(f.hostKey.PublicKey()))
	if _, err := New(cfg).Exec(t.Context(), "show version"); err != nil {
		t.Errorf("pinned good key: %v", err)
	}

	_, other, _ := ed25519.GenerateKey(rand.Reader)
	os, _ := gossh.NewSignerFromKey(other)
	cfg.SSHHostKey = string(gossh.MarshalAuthorizedKey(os.PublicKey()))
	if _, err := New(cfg).Exec(t.Context(), "show version"); err == nil {
		t.Error("want host key mismatch")
	}

	cfg.SSHHostKey = "garbage"
	if _, err := New(cfg).Exec(t.Context(), "x"); err == nil {
		t.Error("want parse error")
	}
}

func TestTimeout(t *testing.T) {
	f := newFakeSwitch(t)
	f.hang = true
	c := New(f.cfg())
	c.Timeout = 300 * time.Millisecond
	start := time.Now()
	_, err := c.Exec(t.Context(), "show version")
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err=%v after %v", err, time.Since(start))
	}
}

func TestConnectRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	c := New(config.Brocade{Host: "127.0.0.1", SSHPort: port})
	if _, err := c.Exec(t.Context(), "x"); err == nil || !strings.Contains(err.Error(), strconv.Itoa(port)) {
		t.Fatalf("got %v", err)
	}
}

func TestClean(t *testing.T) {
	got := clean("show x\r\nline1\r\nline2\r\n\r\n", "show x")
	if got != "line1\nline2" {
		t.Errorf("%q", got)
	}
}

type endlessReader struct{}

func (endlessReader) Read(b []byte) (int, error) { b[0] = 'x'; return 1, nil }

func TestShellReaderExitsWhenStopped(t *testing.T) {
	base := runtime.NumGoroutine()
	s := newShell(io.Discard, endlessReader{})
	for deadline := time.Now().Add(2 * time.Second); len(s.rx) < cap(s.rx) && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if len(s.rx) < cap(s.rx) {
		t.Fatal("reader never filled the buffer")
	}
	s.stop()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if runtime.NumGoroutine() <= base {
			return
		}
	}
	t.Fatal("reader goroutine still blocked after stop")
}

func TestErrorLine(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", ""},
		{"Invalid input -> bogus", "Invalid input -> bogus"},
		{"  ^\nInvalid input -> x\nType ? for a list", "Invalid input -> x"},
		{"ok\n   Error - port 1/1/1 is already a tagged member", "Error - port 1/1/1 is already a tagged member"},
		{"Error: VLAN does not exist", "Error: VLAN does not exist"},
		{"Incomplete command.", "Incomplete command."},
		{"Ambiguous input -> sh", "Ambiguous input -> sh"},
		{"Unrecognized command", "Unrecognized command"},
		{"port-name Error - not an error", ""},
		{"invalid input -> lowercase", ""},
		{"Write startup-config done.", ""},
	}
	for _, tc := range tests {
		if got := errorLine(tc.in); got != tc.want {
			t.Errorf("errorLine(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRejectedCommandStopsBatch(t *testing.T) {
	f := newFakeSwitch(t)
	c := New(f.cfg())
	ctx := t.Context()

	out, err := c.Configure(ctx, "vlan 10 name Lab by port", "exit", "nonsense", "vlan 20", "exit")
	if err == nil || !strings.Contains(err.Error(), `switch rejected "nonsense": Invalid input -> nonsense`) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(out, "Invalid input -> nonsense") {
		t.Errorf("output: %q", out)
	}
	got := strings.Join(f.commands(), "|")
	if !strings.HasSuffix(got, "configure terminal|vlan 10 name Lab by port|exit|nonsense|end") {
		t.Errorf("commands: %s", got)
	}

	out, err = c.Exec(ctx, "show version", "bogus", "show version")
	if err == nil || !strings.Contains(err.Error(), `switch rejected "bogus"`) {
		t.Fatalf("exec err = %v", err)
	}
	if !strings.Contains(out, "IronWare Version") || !strings.Contains(out, "Invalid input -> bogus") {
		t.Errorf("exec output: %q", out)
	}
	if got := f.commands(); strings.Count(strings.Join(got, "|"), "show version") != 1 {
		t.Errorf("exec continued past error: %v", got)
	}
}

func TestUnpinnedHostKeyLoggedOnce(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	f := newFakeSwitch(t)
	c := New(f.cfg())
	for range 2 {
		if _, err := c.Exec(t.Context(), "show version"); err != nil {
			t.Fatal(err)
		}
	}
	log := buf.String()
	if n := strings.Count(log, "set BROCADE_SSH_HOST_KEY to pin it"); n != 1 {
		t.Errorf("host key logged %d times:\n%s", n, log)
	}
	if !strings.Contains(log, "not set") || !strings.Contains(log, strings.TrimSpace(string(gossh.MarshalAuthorizedKey(f.hostKey.PublicKey())))) {
		t.Errorf("log missing startup warning or key:\n%s", log)
	}
	if strings.Contains(log, "pw") && strings.Contains(log, "password") {
		t.Errorf("credentials logged:\n%s", log)
	}
}
