package update

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultRepo     = "CS-5/brocadectl"
	DefaultUnitPath = "/etc/systemd/system/brocadectl.service"
	ServiceName     = "brocadectl"
	DefaultInterval = 6 * time.Hour

	defaultAPIBase      = "https://api.github.com"
	defaultDownloadBase = "https://github.com"
	defaultUserAgent    = "brocadectl"
	defaultHTTPTimeout  = 30 * time.Second

	maxAPIResponseBytes = 1 << 20
	maxChecksumsBytes   = 1 << 20
	maxUnitBytes        = 1 << 20
	maxBinaryBytes      = 128 << 20

	unitFileName = ServiceName + ".service"
)

// Release describes a GitHub release entry.
type Release struct {
	Version string // tag_name, e.g. "2026.12.01"
	URL     string // html_url
}

// ParseCalVer parses "YYYY.MM.NN" (tolerating an optional leading "v").
func ParseCalVer(s string) (year, month, num int, ok bool) {
	s = strings.TrimSpace(s)
	s, _ = strings.CutPrefix(s, "v")

	yStr, rest, found := strings.Cut(s, ".")
	if !found {
		return 0, 0, 0, false
	}
	mStr, nStr, found := strings.Cut(rest, ".")
	if !found {
		return 0, 0, 0, false
	}

	if len(yStr) != 4 || len(mStr) != 2 || len(nStr) != 2 {
		return 0, 0, 0, false
	}
	if !isASCIIDigits(yStr) || !isASCIIDigits(mStr) || !isASCIIDigits(nStr) {
		return 0, 0, 0, false
	}

	year, err := strconv.Atoi(yStr)
	if err != nil {
		return 0, 0, 0, false
	}
	month, err = strconv.Atoi(mStr)
	if err != nil || month < 1 || month > 12 {
		return 0, 0, 0, false
	}
	num, err = strconv.Atoi(nStr)
	if err != nil || num < 0 {
		return 0, 0, 0, false
	}
	return year, month, num, true
}

func isASCIIDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// CompareCalVer compares two CalVer strings; ok is false if either is not valid YYYY.MM.NN.
func CompareCalVer(a, b string) (int, bool) {
	ya, ma, na, okA := ParseCalVer(a)
	if !okA {
		return 0, false
	}
	yb, mb, nb, okB := ParseCalVer(b)
	if !okB {
		return 0, false
	}
	return cmp.Or(cmp.Compare(ya, yb), cmp.Compare(ma, mb), cmp.Compare(na, nb)), true
}

// IsNewer reports whether candidate is strictly newer than current.
// Returns false if current is empty/"dev" or either string is not valid CalVer.
func IsNewer(candidate, current string) bool {
	if current == "" || current == "dev" {
		return false
	}
	c, ok := CompareCalVer(candidate, current)
	return ok && c > 0
}

// AssetName returns the expected release asset filename.
// If embedded is non-empty (set at release build time via -ldflags), it is returned verbatim.
// Otherwise maps linux/amd64 -> brocadectl-linux-amd64, linux/arm64 -> brocadectl-linux-arm64,
// linux/arm -> brocadectl-linux-armv7, darwin/arm64 -> brocadectl-darwin-arm64.
func AssetName(embedded, goos, goarch string) (string, error) {
	if embedded != "" {
		return embedded, nil
	}
	switch goos + "/" + goarch {
	case "linux/amd64":
		return "brocadectl-linux-amd64", nil
	case "linux/arm64":
		return "brocadectl-linux-arm64", nil
	case "linux/arm":
		return "brocadectl-linux-armv7", nil
	case "darwin/arm64":
		return "brocadectl-darwin-arm64", nil
	default:
		return "", fmt.Errorf("unsupported platform %s/%s", goos, goarch)
	}
}

// Client fetches release metadata and assets from GitHub Releases.
type Client struct {
	HTTP         *http.Client // optional; defaults to 30s timeout client
	Repo         string       // defaults to DefaultRepo
	APIBase      string       // defaults to "https://api.github.com"
	DownloadBase string       // defaults to "https://github.com"
	UserAgent    string       // defaults to "brocadectl"
}

func (c *Client) httpClient() *http.Client {
	if c != nil && c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: defaultHTTPTimeout}
}

func (c *Client) repo() string {
	if c != nil && c.Repo != "" {
		return c.Repo
	}
	return DefaultRepo
}

func (c *Client) apiBase() string {
	if c != nil && c.APIBase != "" {
		return strings.TrimRight(c.APIBase, "/")
	}
	return defaultAPIBase
}

func (c *Client) downloadBase() string {
	if c != nil && c.DownloadBase != "" {
		return strings.TrimRight(c.DownloadBase, "/")
	}
	return defaultDownloadBase
}

func (c *Client) userAgent() string {
	if c != nil && c.UserAgent != "" {
		return c.UserAgent
	}
	return defaultUserAgent
}

func (c *Client) assetURL(version, name string) string {
	return c.downloadBase() + "/" + c.repo() + "/releases/download/" + url.PathEscape(version) + "/" + url.PathEscape(name)
}

func (c *Client) tagURL(version string) string {
	return c.downloadBase() + "/" + c.repo() + "/releases/tag/" + url.PathEscape(version)
}

// Latest returns the latest GitHub release for the configured repository.
func (c *Client) Latest(ctx context.Context) (Release, error) {
	endpoint := c.apiBase() + "/repos/" + c.repo() + "/releases/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Release{}, fmt.Errorf("build latest release request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", c.userAgent())

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return Release{}, fmt.Errorf("fetch latest release: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Release{}, fmt.Errorf("fetch latest release: unexpected HTTP status %s", resp.Status)
	}

	var payload struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAPIResponseBytes)).Decode(&payload); err != nil {
		return Release{}, fmt.Errorf("decode latest release response: %w", err)
	}
	if payload.TagName == "" {
		return Release{}, errors.New("fetch latest release: empty tag_name")
	}

	releaseURL := payload.HTMLURL
	if releaseURL == "" {
		releaseURL = c.tagURL(payload.TagName)
	}
	return Release{
		Version: payload.TagName,
		URL:     releaseURL,
	}, nil
}

// ParseChecksums parses sha256sum-formatted content into a map of filename to lowercase hex digest.
func ParseChecksums(r io.Reader) (map[string]string, error) {
	out := make(map[string]string)
	scanner := bufio.NewScanner(r)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		idx := strings.IndexAny(line, " \t")
		if idx < 0 {
			return nil, fmt.Errorf("malformed checksum line %d: %q", lineNum, line)
		}
		sum := strings.ToLower(line[:idx])
		if !isSHA256Hex(sum) {
			return nil, fmt.Errorf("invalid sha256 digest on line %d: %q", lineNum, line[:idx])
		}
		name := strings.TrimSpace(line[idx:])
		name, _ = strings.CutPrefix(name, "*")
		if name == "" {
			return nil, fmt.Errorf("missing filename on checksum line %d", lineNum)
		}
		if _, exists := out[name]; exists {
			return nil, fmt.Errorf("duplicate checksum entry for %q on line %d", name, lineNum)
		}
		out[name] = sum
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read checksums: %w", err)
	}
	return out, nil
}

func isSHA256Hex(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := range len(s) {
		b := s[i]
		isDigit := b >= '0' && b <= '9'
		isHex := b >= 'a' && b <= 'f'
		if !isDigit && !isHex {
			return false
		}
	}
	return true
}

// ApplyOptions configures Client.Apply.
type ApplyOptions struct {
	CurrentVersion string
	TargetVersion  string // empty means latest release
	Asset          string // e.g. "brocadectl-linux-amd64"
	ExecPath       string // empty resolves os.Executable() + filepath.EvalSymlinks
	UnitPath       string // defaults to DefaultUnitPath on linux; empty disables unit updates
	CheckOnly      bool
	NoRestart      bool
	// RestartService optionally overrides systemd daemon-reload/restart (for tests).
	// unitUpdated is true if the systemd unit file on disk was modified.
	RestartService func(ctx context.Context, unitUpdated bool) error
}

// Result reports the outcome of Client.Apply.
type Result struct {
	CurrentVersion  string
	LatestVersion   string
	ReleaseURL      string
	AlreadyCurrent  bool
	UpdateAvailable bool
	Updated         bool
	UnitUpdated     bool
	Restarted       bool
}

// Apply checks for, downloads, verifies, and atomically installs an update.
func (c *Client) Apply(ctx context.Context, opts ApplyOptions) (Result, error) {
	var rel Release
	var err error
	if opts.TargetVersion == "" {
		rel, err = c.Latest(ctx)
		if err != nil {
			return Result{CurrentVersion: opts.CurrentVersion}, err
		}
	} else {
		rel = Release{
			Version: opts.TargetVersion,
			URL:     c.tagURL(opts.TargetVersion),
		}
	}

	res := Result{
		CurrentVersion: opts.CurrentVersion,
		LatestVersion:  rel.Version,
		ReleaseURL:     rel.URL,
	}

	if opts.CurrentVersion != "" && opts.CurrentVersion == rel.Version {
		res.AlreadyCurrent = true
		return res, nil
	}
	if opts.TargetVersion == "" {
		if cmpVal, ok := CompareCalVer(rel.Version, opts.CurrentVersion); ok && cmpVal <= 0 {
			res.AlreadyCurrent = true
			return res, nil
		}
	}
	if opts.CheckOnly {
		res.UpdateAvailable = true
		return res, nil
	}
	if opts.Asset == "" {
		return res, errors.New("asset name is required")
	}

	checksumsData, err := c.fetchBytes(ctx, c.assetURL(rel.Version, "checksums.txt"), maxChecksumsBytes)
	if err != nil {
		return res, fmt.Errorf("download checksums.txt: %w", err)
	}
	checksums, err := ParseChecksums(bytes.NewReader(checksumsData))
	if err != nil {
		return res, fmt.Errorf("parse checksums.txt: %w", err)
	}
	expectedSum, ok := checksums[opts.Asset]
	if !ok {
		return res, fmt.Errorf("asset %q not found in checksums.txt", opts.Asset)
	}

	execPath := opts.ExecPath
	if execPath == "" {
		rawPath, err := os.Executable()
		if err != nil {
			return res, fmt.Errorf("resolve executable path: %w", err)
		}
		execPath, err = filepath.EvalSymlinks(rawPath)
		if err != nil {
			return res, fmt.Errorf("resolve executable symlinks: %w", err)
		}
	}

	tmpPath, err := c.downloadVerifiedBinary(ctx, c.assetURL(rel.Version, opts.Asset), filepath.Dir(execPath), expectedSum)
	if err != nil {
		return res, err
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return res, wrapPermErr("chmod updated binary", err)
	}
	if err := os.Rename(tmpPath, execPath); err != nil {
		return res, wrapPermErr("replace binary", err)
	}
	renamed = true
	res.UpdateAvailable = true
	res.Updated = true

	if opts.UnitPath != "" {
		if _, statErr := os.Stat(opts.UnitPath); statErr == nil {
			if unitSum, hasUnit := checksums[unitFileName]; hasUnit {
				updated, err := c.updateUnitFile(ctx, rel.Version, opts.UnitPath, unitSum)
				if err != nil {
					return res, err
				}
				res.UnitUpdated = updated
			}
		}
	}

	if !opts.NoRestart {
		restarted, err := restartIfNeeded(ctx, opts, res.UnitUpdated)
		if err != nil {
			return res, err
		}
		res.Restarted = restarted
	}

	return res, nil
}

func (c *Client) fetchBytes(ctx context.Context, targetURL string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent())

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response exceeds maximum size of %d bytes", maxBytes)
	}
	return data, nil
}

func (c *Client) downloadVerifiedBinary(ctx context.Context, targetURL, dir, expectedSum string) (string, error) {
	tmp, err := os.CreateTemp(dir, ".brocadectl-update-*")
	if err != nil {
		return "", wrapPermErr("create temp file for update", err)
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("build binary download request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent())

	resp, err := c.httpClient().Do(req)
	if err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("download binary: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_ = tmp.Close()
		return "", fmt.Errorf("download binary: unexpected HTTP status %s", resp.Status)
	}

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(resp.Body, maxBinaryBytes+1))
	if err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("write updated binary: %w", err)
	}
	if n > maxBinaryBytes {
		_ = tmp.Close()
		return "", fmt.Errorf("binary exceeds maximum size of %d bytes", maxBinaryBytes)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close temp binary: %w", err)
	}

	actualSum := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actualSum, expectedSum) {
		return "", fmt.Errorf("binary checksum mismatch: got %s, want %s", actualSum, expectedSum)
	}

	keep = true
	return tmpPath, nil
}

func (c *Client) updateUnitFile(ctx context.Context, version, unitPath, expectedSum string) (bool, error) {
	data, err := c.fetchBytes(ctx, c.assetURL(version, unitFileName), maxUnitBytes)
	if err != nil {
		return false, fmt.Errorf("download %s: %w", unitFileName, err)
	}
	sum := sha256.Sum256(data)
	actualSum := hex.EncodeToString(sum[:])
	if !strings.EqualFold(actualSum, expectedSum) {
		return false, fmt.Errorf("%s checksum mismatch: got %s, want %s", unitFileName, actualSum, expectedSum)
	}

	existing, err := os.ReadFile(unitPath)
	if err != nil {
		return false, wrapPermErr("read existing unit file", err)
	}
	if bytes.Equal(existing, data) {
		return false, nil
	}

	if err := writeFileAtomic(unitPath, data, 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".brocadectl-unit-*")
	if err != nil {
		return wrapPermErr("create temp unit file", err)
	}
	tmpPath := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp unit file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp unit file: %w", err)
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return wrapPermErr("chmod unit file", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return wrapPermErr("replace unit file", err)
	}
	renamed = true
	return nil
}

func restartIfNeeded(ctx context.Context, opts ApplyOptions, unitUpdated bool) (bool, error) {
	if opts.RestartService != nil {
		if err := opts.RestartService(ctx, unitUpdated); err != nil {
			return false, fmt.Errorf("restart service: %w", err)
		}
		return true, nil
	}
	if runtime.GOOS != "linux" || opts.UnitPath == "" {
		return false, nil
	}
	if _, err := os.Stat(opts.UnitPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, wrapPermErr("stat unit file", err)
	}

	if unitUpdated {
		reloadCmd := exec.CommandContext(ctx, "systemctl", "daemon-reload")
		if out, err := reloadCmd.CombinedOutput(); err != nil {
			return false, fmt.Errorf("systemctl daemon-reload: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}

	isActiveCmd := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", ServiceName)
	if isActiveCmd.Run() != nil {
		return false, nil //nolint:nilerr // non-zero exit means the service is inactive and should not be restarted
	}

	restartCmd := exec.CommandContext(ctx, "systemctl", "restart", ServiceName)
	if out, err := restartCmd.CombinedOutput(); err != nil {
		return false, fmt.Errorf("systemctl restart %s: %w: %s", ServiceName, err, strings.TrimSpace(string(out)))
	}
	return true, nil
}

func wrapPermErr(action string, err error) error {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%s (try running with sudo): %w", action, err)
	}
	return fmt.Errorf("%s: %w", action, err)
}

// CheckState represents the state machine for background passive update checks in the web UI.
type CheckState string

const (
	StateDisabled  CheckState = "disabled"
	StateIdle      CheckState = "idle"
	StateUpToDate  CheckState = "up-to-date"
	StateAvailable CheckState = "available"
	StateError     CheckState = "error"
)

// Status snapshots the current state of a Checker.
type Status struct {
	State          CheckState
	CurrentVersion string
	LatestVersion  string
	ReleaseURL     string
	CheckedAt      time.Time
	LastError      string
}

// Checker performs periodic passive release checks and tracks state safely across goroutines.
type Checker struct {
	client   *Client
	current  string
	interval time.Duration

	mu     sync.RWMutex
	status Status
}

// NewChecker creates a background update checker.
// When currentVersion is empty or "dev", the checker starts in StateDisabled and performs no network requests.
func NewChecker(client *Client, currentVersion string, interval time.Duration) *Checker {
	if client == nil {
		client = &Client{}
	}
	if interval <= 0 {
		interval = DefaultInterval
	}
	state := StateIdle
	if currentVersion == "" || currentVersion == "dev" {
		state = StateDisabled
	}
	return &Checker{
		client:   client,
		current:  currentVersion,
		interval: interval,
		status: Status{
			State:          state,
			CurrentVersion: currentVersion,
		},
	}
}

// Status returns a snapshot of the checker's current status.
func (ch *Checker) Status() Status {
	ch.mu.RLock()
	defer ch.mu.RUnlock()
	return ch.status
}

// CheckNow runs an immediate update check unless the checker is disabled.
func (ch *Checker) CheckNow(ctx context.Context) Status {
	if ch.current == "" || ch.current == "dev" {
		return ch.Status()
	}

	rel, err := ch.client.Latest(ctx)
	now := time.Now().UTC()

	ch.mu.Lock()
	defer ch.mu.Unlock()

	if err != nil {
		ch.status = Status{
			State:          StateError,
			CurrentVersion: ch.current,
			LatestVersion:  ch.status.LatestVersion,
			ReleaseURL:     ch.status.ReleaseURL,
			CheckedAt:      now,
			LastError:      err.Error(),
		}
		return ch.status
	}

	nextState := StateUpToDate
	if IsNewer(rel.Version, ch.current) {
		nextState = StateAvailable
	}
	ch.status = Status{
		State:          nextState,
		CurrentVersion: ch.current,
		LatestVersion:  rel.Version,
		ReleaseURL:     rel.URL,
		CheckedAt:      now,
	}
	return ch.status
}

// Run immediately checks for updates and then repeats at the configured interval until ctx is canceled.
func (ch *Checker) Run(ctx context.Context) {
	if ch.current == "" || ch.current == "dev" {
		return
	}

	ch.CheckNow(ctx)

	ticker := time.NewTicker(ch.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ch.CheckNow(ctx)
		}
	}
}
