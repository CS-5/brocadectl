package fake

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

type term struct {
	t  *testing.T
	sh interface {
		io.ReadWriteCloser
	}
	buf strings.Builder
}

func (tm *term) send(s string) { tm.t.Helper(); _, _ = tm.sh.Write([]byte(s)) }

func (tm *term) expect(want string) string {
	tm.t.Helper()
	ch := make(chan struct{})
	go func() {
		b := make([]byte, 512)
		for !strings.Contains(tm.buf.String(), want) {
			n, err := tm.sh.Read(b)
			tm.buf.Write(b[:n])
			if err != nil {
				break
			}
		}
		close(ch)
	}()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		tm.t.Fatalf("timed out waiting for %q; got %q", want, tm.buf.String())
	}
	got := tm.buf.String()
	if !strings.Contains(got, want) {
		tm.t.Fatalf("missing %q in %q", want, got)
	}
	tm.buf.Reset()
	return got
}

func TestShell(t *testing.T) {
	_, cli := New()
	sh, err := cli.OpenShell(t.Context(), 120, 40)
	if err != nil {
		t.Fatal(err)
	}
	tm := &term{t: t, sh: sh}
	tm.expect("ICX6450-48P#")

	tm.send("show versionx\x7f\r")
	out := tm.expect("ICX6450-48P#")
	if !strings.Contains(out, "show versionx\b \b") || !strings.Contains(out, "IronWare Version") {
		t.Errorf("echo/backspace/exec: %q", out)
	}

	tm.send("show\x03")
	tm.expect("^C\r\nICX6450-48P#")

	tm.send("?")
	tm.expect("configure terminal")

	tm.send("configure terminal\r")
	tm.expect("ICX6450-48P(config)#")
	tm.send("vlan 77 name test\r")
	tm.expect("(config-vlan-77)#")
	tm.send("exit\r")
	tm.expect("ICX6450-48P(config)#")
	tm.send("interface ethernet 1/1/5\r")
	tm.expect("(config-if-e1000-1/1/5)#")
	tm.send("port-name desk\r")
	tm.expect("(config-if-e1000-1/1/5)#")
	tm.send("end\r")
	tm.expect("ICX6450-48P#")

	tm.send("show running-config\r")
	out = tm.expect("ICX6450-48P#")
	if !strings.Contains(out, "vlan 77") || !strings.Contains(out, "port-name desk") {
		t.Errorf("config not applied: %q", out)
	}

	tm.send("exit\r")
	tm.expect("Connection closed.")
	if _, err := sh.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
		t.Errorf("read after exit = %v, want EOF", err)
	}
	if _, err := sh.Write([]byte("x")); err == nil {
		t.Error("write after exit succeeded")
	}
}

func TestShellClose(t *testing.T) {
	_, cli := New()
	sh, _ := cli.OpenShell(t.Context(), 80, 24)
	sh.Close()
	b := make([]byte, 4096)
	for {
		if _, err := sh.Read(b); err != nil {
			if !errors.Is(err, io.EOF) {
				t.Fatal(err)
			}
			return
		}
	}
}
