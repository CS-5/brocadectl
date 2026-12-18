package ssh

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	gossh "golang.org/x/crypto/ssh"

	"github.com/CS-5/brocadectl/internal/brocade"
)

// MaxShells caps concurrent interactive sessions; FastIron allows few SSH sessions and
// the app's own CLI calls need one.
const MaxShells = 2

var ErrTooManyShells = fmt.Errorf("too many open terminal sessions (max %d)", MaxShells)

var _ brocade.Terminal = (*Client)(nil)

// OpenShell starts a dedicated SSH session with a PTY. If the switch greets with a user
// prompt (">"), it runs "enable" and answers the password prompt, passing all output
// through so the user still sees it. The session lives until Close; ctx only bounds dialing.
func (c *Client) OpenShell(ctx context.Context, cols, rows int) (brocade.Shell, error) {
	if c.shells.Add(1) > MaxShells {
		c.shells.Add(-1)
		return nil, ErrTooManyShells
	}
	sh, err := c.openShell(ctx, cols, rows)
	if err != nil {
		c.shells.Add(-1)
		return nil, err
	}
	return sh, nil
}

func (c *Client) openShell(ctx context.Context, cols, rows int) (*termShell, error) {
	cc, err := c.clientConfig()
	if err != nil {
		return nil, err
	}
	addr := c.address()
	conn, err := (&net.Dialer{Timeout: cc.Timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", addr, err)
	}
	// The handshake and auth are bounded by ctx; the established session is not.
	hsDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-hsDone:
		}
	}()
	sc, chans, reqs, err := gossh.NewClientConn(conn, addr, cc)
	close(hsDone)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ssh handshake with %s: %w", addr, ctxErr(ctx, err))
	}
	client := gossh.NewClient(sc, chans, reqs)
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	pr, pw := io.Pipe()
	t := &termShell{client: client, sess: sess, pr: pr, release: func() { c.shells.Add(-1) }}
	t.stdin, err = sess.StdinPipe()
	if err == nil {
		out := &enableWriter{pw: pw, send: t.write, password: c.cfg.EnablePassword}
		sess.Stdout, sess.Stderr = out, out
		err = sess.RequestPty("xterm", rows, cols, gossh.TerminalModes{gossh.ECHO: 1})
		if err != nil {
			err = fmt.Errorf("request pty: %w", err)
		} else if err = sess.Shell(); err != nil {
			err = fmt.Errorf("start shell: %w", err)
		}
	}
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, err
	}
	go func() {
		_ = sess.Wait()
		_ = pw.Close()
	}()
	return t, nil
}

type termShell struct {
	client  *gossh.Client
	sess    *gossh.Session
	stdin   io.WriteCloser
	pr      *io.PipeReader
	release func()

	wmu  sync.Mutex
	once sync.Once
}

func (t *termShell) Read(p []byte) (int, error) { return t.pr.Read(p) }

func (t *termShell) Write(p []byte) (int, error) { return t.write(p) }

func (t *termShell) write(p []byte) (int, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	return t.stdin.Write(p)
}

func (t *termShell) Resize(cols, rows int) error { return t.sess.WindowChange(rows, cols) }

func (t *termShell) Close() error {
	t.once.Do(func() {
		_ = t.sess.Close()
		_ = t.client.Close()
		_ = t.pr.Close()
		t.release()
	})
	return nil
}

// enableState tracks the auto-enable handshake at the start of an interactive PTY shell.
type enableState uint8

const (
	enableAwaitPrompt   enableState = iota // waiting for initial switch greeting prompt
	enableAwaitPassword                    // "enable" sent; waiting for Password: or privileged prompt
	enableDone                             // privileged prompt reached (or password sent); pass-through only
)

// enableWriter forwards session output and, until the first privileged prompt, drives the
// login: at ">" it sends "enable", at "Password:" it sends the enable password.
type enableWriter struct {
	pw       *io.PipeWriter
	send     func([]byte) (int, error)
	password string

	mu    sync.Mutex
	state enableState
	tail  string
}

func (w *enableWriter) Write(p []byte) (int, error) {
	if n, err := w.pw.Write(p); err != nil {
		return n, err
	}
	w.mu.Lock()
	reply := w.advance(p)
	w.mu.Unlock()
	if reply != "" {
		_, _ = w.send([]byte(reply))
	}
	return len(p), nil
}

func (w *enableWriter) advance(p []byte) string {
	if w.state == enableDone {
		return ""
	}
	w.tail += string(p)
	if len(w.tail) > 256 {
		w.tail = w.tail[len(w.tail)-256:]
	}
	last := w.tail[strings.LastIndexByte(w.tail, '\n')+1:]
	last = strings.TrimRight(ansiRe.ReplaceAllString(last, ""), "\r ")
	last = strings.TrimLeft(last, "\r")
	kind := classifyPrompt(last)
	switch w.state {
	case enableAwaitPrompt:
		switch kind {
		case promptUser:
			w.state, w.tail = enableAwaitPassword, ""
			return "enable\r"
		case promptPriv, promptConfig:
			// Already privileged on login; stop inspecting subsequent terminal output.
			w.state, w.tail = enableDone, ""
		}
	case enableAwaitPassword:
		switch kind {
		case promptPassword:
			w.state, w.tail = enableDone, ""
			return w.password + "\r"
		case promptPriv, promptConfig:
			w.state, w.tail = enableDone, ""
		}
	case enableDone:
	}
	return ""
}
