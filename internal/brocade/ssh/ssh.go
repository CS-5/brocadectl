// Package ssh drives the ICX6450 CLI over an interactive SSH shell.
package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/CS-5/brocadectl/internal/config"
)

const defaultTimeout = 30 * time.Second

var (
	promptRe   = regexp.MustCompile(`^[\w.\-@()/]+(\(config[^)]*\))?[>#]\s*$`)
	passwordRe = regexp.MustCompile(`(?i)password:\s*$`)
	ansiRe     = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
	moreRe     = regexp.MustCompile(`--More--[^\n]*`)
)

// promptKind classifies the trailing line of FastIron CLI output.
type promptKind uint8

const (
	promptNone     promptKind = iota
	promptUser                // unprivileged exec prompt, e.g. "ICX6450>"
	promptPriv                // privileged exec prompt, e.g. "ICX6450#"
	promptConfig              // configuration mode prompt, e.g. "ICX6450(config)#"
	promptPassword            // interactive password prompt, e.g. "Password:"
	promptMore                // pager prompt, e.g. "--More--..."
)

func classifyPrompt(line string) promptKind {
	switch {
	case line == "":
		return promptNone
	case strings.Contains(line, "--More--"):
		return promptMore
	case passwordRe.MatchString(line):
		return promptPassword
	case !promptRe.MatchString(line):
		return promptNone
	case strings.HasSuffix(line, ">"):
		return promptUser
	case strings.HasSuffix(line, "#") && strings.Contains(line, "(config"):
		return promptConfig
	case strings.HasSuffix(line, "#"):
		return promptPriv
	default:
		return promptNone
	}
}

// Client implements brocade.CLI. Each call opens its own connection, so there is no
// session state to go stale, and calls are serialized because the switch allows few
// concurrent management sessions.
type Client struct {
	cfg     config.Brocade
	Timeout time.Duration // per call, unless the context deadline is sooner

	mu sync.Mutex

	shells atomic.Int32 // open OpenShell sessions

	hostKeyOnce sync.Once
}

func New(cfg config.Brocade) *Client {
	if cfg.SSHHostKey == "" {
		slog.Warn("BROCADE_SSH_HOST_KEY is not set: the switch's SSH host key is NOT verified, so the connection can be intercepted")
	}
	return &Client{cfg: cfg, Timeout: defaultTimeout}
}

// trustOnFirstUse accepts any host key but logs the first one seen, in authorized_keys
// format, so the operator can pin it.
func (c *Client) trustOnFirstUse(_ string, _ net.Addr, key gossh.PublicKey) error {
	c.hostKeyOnce.Do(func() {
		slog.Warn("accepted unverified switch SSH host key; set BROCADE_SSH_HOST_KEY to pin it",
			"host_key", strings.TrimSpace(string(gossh.MarshalAuthorizedKey(key))),
			"fingerprint", gossh.FingerprintSHA256(key))
	})
	return nil
}

// FastIron 08.0.x only offers SHA-1 key exchange and RSA/CBC-era algorithms, so the
// legacy ones are listed explicitly next to the modern ones. x/crypto no longer
// implements ssh-dss; it is listed to document intent and is dropped by the library.
func (c *Client) clientConfig() (*gossh.ClientConfig, error) {
	cc := &gossh.ClientConfig{
		User: c.cfg.SSHUser,
		Auth: []gossh.AuthMethod{
			gossh.Password(c.cfg.SSHPassword),
			gossh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
				ans := make([]string, len(qs))
				for i := range ans {
					ans[i] = c.cfg.SSHPassword
				}
				return ans, nil
			}),
		},
		Timeout: 10 * time.Second,
	}
	cc.KeyExchanges = []string{
		"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
		"diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1",
		"diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1",
	}
	cc.Ciphers = []string{"aes128-ctr", "aes256-ctr", "aes128-cbc", "3des-cbc"}
	cc.MACs = []string{"hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"}
	cc.HostKeyAlgorithms = []string{
		"rsa-sha2-256", "rsa-sha2-512", "ecdsa-sha2-nistp256", "ssh-ed25519", "ssh-rsa", "ssh-dss",
	}
	if c.cfg.SSHHostKey != "" {
		key, _, _, _, err := gossh.ParseAuthorizedKey([]byte(c.cfg.SSHHostKey))
		if err != nil {
			return nil, fmt.Errorf("parse BROCADE_SSH_HOST_KEY: %w", err)
		}
		cc.HostKeyCallback = gossh.FixedHostKey(key)
		cc.HostKeyAlgorithms = algorithmsFor(key, cc.HostKeyAlgorithms)
	} else {
		cc.HostKeyCallback = c.trustOnFirstUse
	}
	return cc, nil
}

// algorithmsFor narrows the offered host key algorithms to those that can verify a pinned key.
func algorithmsFor(key gossh.PublicKey, all []string) []string {
	var out []string
	for _, a := range all {
		if a == key.Type() || (key.Type() == gossh.KeyAlgoRSA && strings.HasPrefix(a, "rsa-sha2-")) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return all
	}
	return out
}

var errorPrefixes = []string{
	"Invalid input ->", "Error -", "Error:", "Incomplete command", "Ambiguous input", "Unrecognized command",
}

// errorLine returns the first line of a command's output that FastIron reports as an error.
// The CLI marks the offending token with a caret line, so leading spaces and carets are
// ignored before matching the case-sensitive prefixes.
func errorLine(out string) string {
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimLeft(line, " \t^")
		for _, p := range errorPrefixes {
			if strings.HasPrefix(line, p) {
				return line
			}
		}
	}
	return ""
}

func rejected(cmd, out string) error {
	if line := errorLine(out); line != "" {
		return fmt.Errorf("switch rejected %q: %s", cmd, line)
	}
	return nil
}

func (c *Client) Exec(ctx context.Context, cmds ...string) (string, error) {
	if len(cmds) == 0 {
		return "", nil
	}
	return c.run(ctx, func(s *shell) (string, error) {
		var outs []string
		for _, cmd := range cmds {
			out, _, _, err := s.send(cmd)
			if err != nil {
				return strings.Join(outs, "\n"), err
			}
			outs = append(outs, out)
			if err := rejected(cmd, out); err != nil {
				return join(outs), err
			}
		}
		return join(outs), nil
	})
}

func (c *Client) Configure(ctx context.Context, cmds ...string) (string, error) {
	if len(cmds) == 0 {
		return "", nil
	}
	return c.run(ctx, func(s *shell) (string, error) {
		if _, prompt, kind, err := s.send("configure terminal"); err != nil {
			return "", err
		} else if kind != promptConfig {
			return "", fmt.Errorf("could not enter configuration mode (prompt %q)", prompt)
		}
		var outs []string
		var runErr error
		for _, cmd := range cmds {
			out, _, _, err := s.send(cmd)
			outs = append(outs, out)
			if err == nil {
				err = rejected(cmd, out)
			}
			if err != nil {
				runErr = err
				break
			}
		}
		if _, _, _, err := s.send("end"); err != nil && runErr == nil {
			runErr = err
		}
		return join(outs), runErr
	})
}

func join(outs []string) string {
	var keep []string
	for _, o := range outs {
		if o != "" {
			keep = append(keep, o)
		}
	}
	return strings.Join(keep, "\n")
}

func (c *Client) run(ctx context.Context, fn func(*shell) (string, error)) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	cc, err := c.clientConfig()
	if err != nil {
		return "", err
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	addr := c.address()
	conn, err := (&net.Dialer{Deadline: deadline}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("connect %s: %w", addr, err)
	}
	// The connection deadline bounds the whole call, including blocked reads.
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return "", fmt.Errorf("set deadline %s: %w", addr, err)
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	sc, chans, reqs, err := gossh.NewClientConn(conn, addr, cc)
	if err != nil {
		_ = conn.Close()
		return "", fmt.Errorf("ssh handshake with %s: %w", addr, err)
	}
	client := gossh.NewClient(sc, chans, reqs)
	defer func() { _ = client.Close() }()

	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = sess.Close() }()
	if err := sess.RequestPty("vt100", 50, 511, gossh.TerminalModes{gossh.ECHO: 0}); err != nil {
		return "", fmt.Errorf("request pty: %w", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		return "", err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := sess.Shell(); err != nil {
		return "", fmt.Errorf("start shell: %w", err)
	}

	s := newShell(stdin, stdout)
	defer s.stop()
	if err := s.login(c.cfg.EnablePassword); err != nil {
		return "", ctxErr(ctx, err)
	}
	out, err := fn(s)
	return out, ctxErr(ctx, err)
}

func (c *Client) address() string {
	port := c.cfg.SSHPort
	if port == 0 {
		port = 22
	}
	return net.JoinHostPort(c.cfg.Host, strconv.Itoa(port))
}

func ctxErr(ctx context.Context, err error) error {
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("%w: %w", ctx.Err(), err)
	}
	return err
}

type chunk struct {
	b   []byte
	err error
}

type shell struct {
	in   io.Writer
	rx   chan chunk
	done chan struct{}
	buf  string
	once sync.Once
}

func newShell(in io.Writer, out io.Reader) *shell {
	s := &shell{in: in, rx: make(chan chunk, 16), done: make(chan struct{})}
	deliver := func(c chunk) bool {
		select {
		case s.rx <- c:
			return true
		case <-s.done:
			return false
		}
	}
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := out.Read(b)
			if n > 0 && !deliver(chunk{b: append([]byte(nil), b[:n]...)}) {
				return
			}
			if err != nil {
				deliver(chunk{err: err})
				return
			}
		}
	}()
	return s
}

// stop releases the reader goroutine once nobody is consuming output any more.
func (s *shell) stop() { s.once.Do(func() { close(s.done) }) }

func (s *shell) login(enablePassword string) error {
	_, _, kind, err := s.read(false)
	if err != nil {
		return fmt.Errorf("waiting for prompt: %w", err)
	}
	if kind == promptUser {
		if err := s.enable(enablePassword); err != nil {
			return err
		}
	}
	_, _, _, err = s.send("skip-page-display")
	return err
}

func (s *shell) enable(password string) error {
	if _, err := io.WriteString(s.in, "enable\r"); err != nil {
		return err
	}
	_, _, kind, err := s.read(true)
	if err != nil {
		return fmt.Errorf("enable: %w", err)
	}
	if kind == promptPassword {
		if _, err := io.WriteString(s.in, password+"\r"); err != nil {
			return err
		}
		if _, _, kind, err = s.read(false); err != nil {
			return fmt.Errorf("enable: %w", err)
		}
	}
	if kind != promptPriv && kind != promptConfig {
		return errors.New("enable failed: still at user prompt (check BROCADE_ENABLE_PASSWORD)")
	}
	return nil
}

// send runs one command and returns its output (without the echoed command or the
// trailing prompt), the prompt text, and its classified prompt kind.
func (s *shell) send(cmd string) (out, prompt string, kind promptKind, err error) {
	if _, err = io.WriteString(s.in, cmd+"\r"); err != nil {
		return "", "", promptNone, err
	}
	raw, prompt, kind, err := s.read(false)
	if err != nil {
		return "", "", promptNone, fmt.Errorf("%q: %w", cmd, err)
	}
	return clean(raw, cmd), prompt, kind, nil
}

// read accumulates output until the last line matches a recognized prompt (or, with
// allowPassword, a "Password:" prompt). It pages through any --More-- it sees.
func (s *shell) read(allowPassword bool) (text, prompt string, kind promptKind, err error) {
	for {
		lastNL := strings.LastIndexByte(s.buf, '\n')
		last := strings.TrimRight(ansiRe.ReplaceAllString(s.buf[lastNL+1:], ""), "\r ")
		last = strings.TrimLeft(last, "\r")
		switch k := classifyPrompt(last); k {
		case promptUser, promptPriv, promptConfig:
			text, s.buf = s.buf[:lastNL+1], ""
			return text, last, k, nil
		case promptPassword:
			if allowPassword {
				text, s.buf = s.buf[:lastNL+1], ""
				return text, last, k, nil
			}
		case promptMore:
			s.buf = s.buf[:lastNL+1] + "\n"
			if _, err := io.WriteString(s.in, " "); err != nil {
				return "", "", promptNone, err
			}
		case promptNone:
		}
		c := <-s.rx
		if c.err != nil {
			if errors.Is(c.err, io.EOF) {
				return "", "", promptNone, errors.New("connection closed by switch")
			}
			return "", "", promptNone, c.err
		}
		s.buf += string(c.b)
	}
}

func clean(raw, cmd string) string {
	raw = ansiRe.ReplaceAllString(raw, "")
	raw = moreRe.ReplaceAllString(raw, "")
	raw = strings.ReplaceAll(raw, "\r", "")
	lines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	if len(lines) > 0 && strings.Contains(lines[0], cmd) {
		lines = lines[1:]
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n ")
}
