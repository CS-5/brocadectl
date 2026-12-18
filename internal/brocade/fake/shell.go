package fake

import (
	"context"
	"io"
	"strings"
	"sync"

	"github.com/CS-5/brocadectl/internal/brocade"
)

const hostname = "ICX6450-48P"

// OpenShell returns an in-memory terminal session with just enough line discipline
// (echo, backspace, ?, config contexts) to exercise the browser console without a switch.
func (c *CLI) OpenShell(ctx context.Context, _, _ int) (brocade.Shell, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := &fakeShell{cli: c, out: make(chan []byte, 256), done: make(chan struct{})}
	s.emit("\r\nUser Access Verification\r\n\r\n(fake switch: ICX6450-48P)\r\n" + s.prompt())
	return s, nil
}

// ansiState tracks ANSI escape sequence parsing for incoming keystrokes.
type ansiState uint8

const (
	ansiNormal ansiState = iota // regular terminal byte stream
	ansiEsc                     // saw ESC (0x1b)
	ansiCSI                     // inside CSI / SS3 sequence until final byte (0x40..0x7e)
)

// shellMode represents the interactive CLI mode of the simulated switch shell.
type shellMode uint8

const (
	shellExec      shellMode = iota // privileged exec prompt ("#")
	shellConfig                     // global config prompt ("(config)#")
	shellSubConfig                  // nested config stanza ("(config-vlan-10)#", etc.)
	shellClosed                     // session terminated
)

type fakeShell struct {
	cli  *CLI
	out  chan []byte
	done chan struct{}

	mu    sync.Mutex
	rest  []byte
	mode  shellMode
	line  []byte
	esc   ansiState
	sawCR bool
	stack []string // config context lines, outermost first (non-empty iff mode == shellSubConfig)
}

func (s *fakeShell) Read(p []byte) (int, error) {
	s.mu.Lock()
	if len(s.rest) > 0 {
		n := copy(p, s.rest)
		s.rest = s.rest[n:]
		s.mu.Unlock()
		return n, nil
	}
	s.mu.Unlock()
	select {
	case b := <-s.out:
		n := copy(p, b)
		if n < len(b) {
			s.mu.Lock()
			s.rest = b[n:]
			s.mu.Unlock()
		}
		return n, nil
	case <-s.done:
		select {
		case b := <-s.out:
			n := copy(p, b)
			s.mu.Lock()
			s.rest = b[n:]
			s.mu.Unlock()
			return n, nil
		default:
			return 0, io.EOF
		}
	}
}

func (s *fakeShell) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mode == shellClosed {
		return 0, io.ErrClosedPipe
	}
	for _, b := range p {
		s.input(b)
		if s.mode == shellClosed {
			break
		}
	}
	return len(p), nil
}

func (s *fakeShell) Resize(int, int) error { return nil }

func (s *fakeShell) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shutdown()
	return nil
}

func (s *fakeShell) shutdown() {
	if s.mode != shellClosed {
		s.mode, s.stack = shellClosed, nil
		close(s.done)
	}
}

func (s *fakeShell) emit(text string) {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")
	select {
	case s.out <- []byte(text):
	case <-s.done:
	}
}

func (s *fakeShell) prompt() string {
	switch s.mode {
	case shellExec:
		return hostname + "#"
	case shellConfig:
		return hostname + "(config)#"
	case shellSubConfig:
		return hostname + "(config-" + contextTag(s.stack[len(s.stack)-1]) + ")#"
	default:
		return ""
	}
}

func contextTag(ctxLine string) string {
	f := strings.Fields(ctxLine)
	switch {
	case f[0] == "interface" && len(f) >= 3:
		return "if-e1000-" + f[2]
	case len(f) >= 2:
		return f[0] + "-" + f[1]
	}
	return f[0]
}

func (s *fakeShell) input(b byte) {
	switch s.esc {
	case ansiEsc:
		if b == '[' || b == 'O' {
			s.esc = ansiCSI
		} else {
			s.esc = ansiNormal
		}
		return
	case ansiCSI:
		if b >= 0x40 && b <= 0x7e {
			s.esc = ansiNormal
		}
		return
	case ansiNormal:
	}
	cr := s.sawCR
	s.sawCR = b == '\r'
	switch {
	case b == 0x1b:
		s.esc = ansiEsc
	case b == '\r' || (b == '\n' && !cr):
		s.emit("\r\n")
		line := strings.TrimSpace(string(s.line))
		s.line = nil
		s.runLine(line)
		if s.mode != shellClosed {
			s.emit(s.prompt())
		}
	case b == 0x7f || b == 0x08:
		if len(s.line) > 0 {
			s.line = s.line[:len(s.line)-1]
			s.emit("\b \b")
		}
	case b == 0x03:
		s.line = nil
		s.emit("^C\r\n" + s.prompt())
	case b == '?':
		s.emit("?\r\n" + s.help() + s.prompt() + string(s.line))
	case b >= 0x20 && b < 0x7f:
		s.line = append(s.line, b)
		s.emit(string(b))
	}
}

func (s *fakeShell) help() string {
	var cmds []string
	switch s.mode {
	case shellExec:
		cmds = []string{"configure terminal", "exit", "show running-config", "show version", "write memory"}
	case shellConfig:
		cmds = []string{"end", "exit", "interface ethernet", "lag", "vlan"}
	case shellSubConfig:
		cmds = []string{"end", "exit"}
	case shellClosed:
	}
	return "  " + strings.Join(cmds, "\r\n  ") + "\r\n"
}

var contextOpeners = map[string]bool{"vlan": true, "interface": true, "lag": true}

func (s *fakeShell) runLine(line string) {
	if line == "" {
		return
	}
	f := strings.Fields(line)
	switch s.mode {
	case shellExec:
		s.runExec(line, f)
	case shellConfig, shellSubConfig:
		switch line {
		case "end":
			s.mode, s.stack = shellExec, nil
		case "exit":
			if s.mode == shellSubConfig && len(s.stack) > 1 {
				s.stack = s.stack[:len(s.stack)-1]
			} else if s.mode == shellSubConfig {
				s.mode, s.stack = shellConfig, nil
			} else {
				s.mode = shellExec
			}
		default:
			s.runConfig(line, f)
		}
	case shellClosed:
	}
}

func (s *fakeShell) runExec(line string, f []string) {
	switch {
	case line == "exit" || line == "logout" || line == "quit":
		s.emit("Connection closed.\r\n")
		s.shutdown()
	case f[0] == "configure" || f[0] == "conf":
		s.mode = shellConfig
	case line == "enable" || line == "skip-page-display" || strings.HasPrefix(line, "terminal length"):
	default:
		out, _ := s.cli.Exec(context.Background(), line)
		s.emit(out + "\n")
	}
}

func (s *fakeShell) runConfig(line string, f []string) {
	out, _ := s.cli.Configure(context.Background(), append(append([]string(nil), s.stack...), line)...)
	if out != "" {
		s.emit(out + "\n")
		return
	}
	if s.mode == shellConfig && contextOpeners[f[0]] {
		s.mode, s.stack = shellSubConfig, []string{line}
	}
}
