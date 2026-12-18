package update_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CS-5/brocadectl/internal/update"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("encode json response: %v", err)
	}
}

func TestParseCalVer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in     string
		wantY  int
		wantM  int
		wantN  int
		wantOK bool
	}{
		{in: "2026.12.01", wantY: 2026, wantM: 12, wantN: 1, wantOK: true},
		{in: "v2026.01.00", wantY: 2026, wantM: 1, wantN: 0, wantOK: true},
		{in: " 2027.06.42 ", wantY: 2027, wantM: 6, wantN: 42, wantOK: true},
		{in: "", wantOK: false},
		{in: "dev", wantOK: false},
		{in: "1.2.3", wantOK: false},
		{in: "2026.1.01", wantOK: false},
		{in: "2026.12.1", wantOK: false},
		{in: "2026.00.01", wantOK: false},
		{in: "2026.13.01", wantOK: false},
		{in: "2026.12.01-rc1", wantOK: false},
		{in: "2026.12.01.1", wantOK: false},
		{in: "vv2026.12.01", wantOK: false},
		{in: "202a.12.01", wantOK: false},
	}

	for _, tc := range tests {
		y, m, n, ok := update.ParseCalVer(tc.in)
		if ok != tc.wantOK || y != tc.wantY || m != tc.wantM || n != tc.wantN {
			t.Errorf("ParseCalVer(%q) = (%d, %d, %d, %v), want (%d, %d, %d, %v)",
				tc.in, y, m, n, ok, tc.wantY, tc.wantM, tc.wantN, tc.wantOK)
		}
	}
}

func TestCompareCalVer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		a, b   string
		want   int
		wantOK bool
	}{
		{a: "2026.12.01", b: "2026.12.01", want: 0, wantOK: true},
		{a: "v2026.12.01", b: "2026.12.01", want: 0, wantOK: true},
		{a: "2026.12.02", b: "2026.12.01", want: 1, wantOK: true},
		{a: "2026.12.01", b: "2026.12.02", want: -1, wantOK: true},
		{a: "2026.11.99", b: "2026.12.01", want: -1, wantOK: true},
		{a: "2027.01.01", b: "2026.12.99", want: 1, wantOK: true},
		{a: "dev", b: "2026.12.01", want: 0, wantOK: false},
		{a: "2026.12.01", b: "bad", want: 0, wantOK: false},
	}

	for _, tc := range tests {
		got, ok := update.CompareCalVer(tc.a, tc.b)
		if ok != tc.wantOK || got != tc.want {
			t.Errorf("CompareCalVer(%q, %q) = (%d, %v), want (%d, %v)",
				tc.a, tc.b, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestIsNewer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		candidate string
		current   string
		want      bool
	}{
		{candidate: "2026.12.02", current: "2026.12.01", want: true},
		{candidate: "v2027.01.00", current: "2026.12.99", want: true},
		{candidate: "2026.12.01", current: "2026.12.01", want: false},
		{candidate: "2026.12.00", current: "2026.12.01", want: false},
		{candidate: "2026.12.02", current: "", want: false},
		{candidate: "2026.12.02", current: "dev", want: false},
		{candidate: "dev", current: "2026.12.01", want: false},
	}

	for _, tc := range tests {
		if got := update.IsNewer(tc.candidate, tc.current); got != tc.want {
			t.Errorf("IsNewer(%q, %q) = %v, want %v", tc.candidate, tc.current, got, tc.want)
		}
	}
}

func TestAssetName(t *testing.T) {
	t.Parallel()

	got, err := update.AssetName("custom-asset", "windows", "386")
	if err != nil || got != "custom-asset" {
		t.Fatalf("AssetName(embedded) = (%q, %v), want (custom-asset, nil)", got, err)
	}

	cases := []struct {
		goos, goarch string
		want         string
		wantErr      bool
	}{
		{goos: "linux", goarch: "amd64", want: "brocadectl-linux-amd64"},
		{goos: "linux", goarch: "arm64", want: "brocadectl-linux-arm64"},
		{goos: "linux", goarch: "arm", want: "brocadectl-linux-armv7"},
		{goos: "darwin", goarch: "arm64", want: "brocadectl-darwin-arm64"},
		{goos: "darwin", goarch: "amd64", wantErr: true},
		{goos: "windows", goarch: "amd64", wantErr: true},
	}
	for _, tc := range cases {
		name, err := update.AssetName("", tc.goos, tc.goarch)
		if tc.wantErr {
			if err == nil {
				t.Errorf("AssetName(%q, %q) expected error, got %q", tc.goos, tc.goarch, name)
			}
			continue
		}
		if err != nil || name != tc.want {
			t.Errorf("AssetName(%q, %q) = (%q, %v), want (%q, nil)", tc.goos, tc.goarch, name, err, tc.want)
		}
	}
}

func TestParseChecksums(t *testing.T) {
	t.Parallel()

	sumA := strings.Repeat("a", 64)
	sumB := strings.Repeat("B", 64)
	input := strings.Join([]string{
		"",
		sumA + "  brocadectl-linux-amd64",
		sumB + " *brocadectl.service",
		"",
	}, "\n")

	got, err := update.ParseChecksums(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseChecksums unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("len(checksums) = %d, want 2", len(got))
	}
	if got["brocadectl-linux-amd64"] != sumA {
		t.Errorf("linux-amd64 sum = %q, want %q", got["brocadectl-linux-amd64"], sumA)
	}
	if got["brocadectl.service"] != strings.ToLower(sumB) {
		t.Errorf("service sum = %q, want %q", got["brocadectl.service"], strings.ToLower(sumB))
	}

	t.Run("duplicate", func(t *testing.T) {
		t.Parallel()
		dup := sumA + "  foo\n" + sumA + " *foo\n"
		if _, err := update.ParseChecksums(strings.NewReader(dup)); err == nil {
			t.Fatal("expected error for duplicate entry")
		}
	})

	t.Run("malformed", func(t *testing.T) {
		t.Parallel()
		cases := []string{
			sumA,
			"not-hex  foo",
			strings.Repeat("a", 63) + "  foo",
			sumA + "  *",
		}
		for _, c := range cases {
			if _, err := update.ParseChecksums(strings.NewReader(c)); err == nil {
				t.Errorf("ParseChecksums(%q) expected error, got nil", c)
			}
		}
	})
}

func TestClientLatest(t *testing.T) {
	t.Parallel()

	t.Run("success", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/repos/CS-5/brocadectl/releases/latest" {
				t.Errorf("unexpected path %q", r.URL.Path)
			}
			if got := r.Header.Get("Accept"); got != "application/vnd.github+json" {
				t.Errorf("Accept = %q, want application/vnd.github+json", got)
			}
			if got := r.Header.Get("User-Agent"); got != "brocadectl-test" {
				t.Errorf("User-Agent = %q, want brocadectl-test", got)
			}
			writeJSON(t, w, map[string]string{
				"tag_name": "2026.12.10",
				"html_url": "https://example.invalid/releases/2026.12.10",
			})
		}))
		defer srv.Close()

		c := &update.Client{HTTP: srv.Client(), APIBase: srv.URL, UserAgent: "brocadectl-test"}
		rel, err := c.Latest(t.Context())
		if err != nil {
			t.Fatalf("Latest error: %v", err)
		}
		if rel.Version != "2026.12.10" || rel.URL != "https://example.invalid/releases/2026.12.10" {
			t.Fatalf("unexpected release: %+v", rel)
		}
	})

	t.Run("non-200", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "boom", http.StatusBadGateway)
		}))
		defer srv.Close()

		c := &update.Client{HTTP: srv.Client(), APIBase: srv.URL}
		_, err := c.Latest(t.Context())
		if err == nil || !strings.Contains(err.Error(), "502") {
			t.Fatalf("err = %v, want HTTP 502 error", err)
		}
	})

	t.Run("empty tag_name", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tag_name":"","html_url":"https://example.invalid"}`))
		}))
		defer srv.Close()

		c := &update.Client{HTTP: srv.Client(), APIBase: srv.URL}
		_, err := c.Latest(t.Context())
		if err == nil || !strings.Contains(err.Error(), "empty tag_name") {
			t.Fatalf("err = %v, want empty tag_name error", err)
		}
	})
}

func TestClientApply(t *testing.T) {
	t.Parallel()

	const (
		repo     = "CS-5/brocadectl"
		version  = "2026.12.20"
		asset    = "brocadectl-linux-amd64"
		relURL   = "https://example.invalid/releases/tag/2026.12.20"
		unitName = "brocadectl.service"
	)

	newBinary := []byte("new-binary-contents-v2")
	oldBinary := []byte("old-binary-contents-v1")
	newUnit := []byte("[Unit]\nDescription=brocadectl v2\n")
	oldUnit := []byte("[Unit]\nDescription=brocadectl v1\n")

	newServer := func(t *testing.T, checksumOverride string, unitData []byte, assetHits *atomic.Int32) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			base := "/" + repo + "/releases/download/" + version + "/"
			switch r.URL.Path {
			case "/repos/" + repo + "/releases/latest":
				writeJSON(t, w, map[string]string{
					"tag_name": version,
					"html_url": relURL,
				})
			case base + "checksums.txt":
				if assetHits != nil {
					assetHits.Add(1)
				}
				binSum := checksumOverride
				if binSum == "" {
					binSum = strings.ToUpper(sha256Hex(newBinary))
				}
				unitSum := sha256Hex(unitData)
				_, _ = w.Write([]byte(binSum + "  " + asset + "\n" + unitSum + " *" + unitName + "\n"))
			case base + asset:
				if assetHits != nil {
					assetHits.Add(1)
				}
				_, _ = w.Write(newBinary)
			case base + unitName:
				if assetHits != nil {
					assetHits.Add(1)
				}
				_, _ = w.Write(unitData)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("already current", func(t *testing.T) {
		t.Parallel()
		var hits atomic.Int32
		srv := newServer(t, "", newUnit, &hits)
		c := &update.Client{HTTP: srv.Client(), Repo: repo, APIBase: srv.URL, DownloadBase: srv.URL}

		res, err := c.Apply(t.Context(), update.ApplyOptions{
			CurrentVersion: version,
			Asset:          asset,
		})
		if err != nil {
			t.Fatalf("Apply error: %v", err)
		}
		if !res.AlreadyCurrent || res.Updated || res.UpdateAvailable {
			t.Fatalf("unexpected result: %+v", res)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected no asset downloads, got %d", hits.Load())
		}
	})

	t.Run("check only", func(t *testing.T) {
		t.Parallel()
		var hits atomic.Int32
		srv := newServer(t, "", newUnit, &hits)
		c := &update.Client{HTTP: srv.Client(), Repo: repo, APIBase: srv.URL, DownloadBase: srv.URL}

		res, err := c.Apply(t.Context(), update.ApplyOptions{
			CurrentVersion: "2026.12.01",
			Asset:          asset,
			CheckOnly:      true,
		})
		if err != nil {
			t.Fatalf("Apply error: %v", err)
		}
		if !res.UpdateAvailable || res.Updated || res.AlreadyCurrent || res.LatestVersion != version || res.ReleaseURL != relURL {
			t.Fatalf("unexpected result: %+v", res)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected no asset downloads in CheckOnly mode, got %d", hits.Load())
		}
	})

	t.Run("full update with unit and restart", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, "", newUnit, nil)
		c := &update.Client{HTTP: srv.Client(), Repo: repo, APIBase: srv.URL, DownloadBase: srv.URL}

		dir := t.TempDir()
		execPath := filepath.Join(dir, "brocadectl")
		unitPath := filepath.Join(dir, "brocadectl.service")
		if err := os.WriteFile(execPath, oldBinary, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, oldUnit, 0o644); err != nil {
			t.Fatal(err)
		}

		var restartCalled bool
		var sawUnitUpdated bool
		res, err := c.Apply(t.Context(), update.ApplyOptions{
			CurrentVersion: "2026.12.01",
			Asset:          asset,
			ExecPath:       execPath,
			UnitPath:       unitPath,
			RestartService: func(_ context.Context, unitUpdated bool) error {
				restartCalled = true
				sawUnitUpdated = unitUpdated
				return nil
			},
		})
		if err != nil {
			t.Fatalf("Apply error: %v", err)
		}
		if !res.Updated || !res.UnitUpdated || !res.Restarted || !res.UpdateAvailable {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !restartCalled || !sawUnitUpdated {
			t.Fatalf("restart callback: called=%v unitUpdated=%v, want true/true", restartCalled, sawUnitUpdated)
		}

		gotBin, err := os.ReadFile(execPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotBin, newBinary) {
			t.Fatalf("binary = %q, want %q", gotBin, newBinary)
		}
		info, err := os.Stat(execPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o755 {
			t.Fatalf("binary mode = %o, want 0755", perm)
		}

		gotUnit, err := os.ReadFile(unitPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotUnit, newUnit) {
			t.Fatalf("unit = %q, want %q", gotUnit, newUnit)
		}
		unitInfo, err := os.Stat(unitPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := unitInfo.Mode().Perm(); perm != 0o644 {
			t.Fatalf("unit mode = %o, want 0644", perm)
		}
	})

	t.Run("unchanged unit and no restart", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, "", oldUnit, nil)
		c := &update.Client{HTTP: srv.Client(), Repo: repo, APIBase: srv.URL, DownloadBase: srv.URL}

		dir := t.TempDir()
		execPath := filepath.Join(dir, "brocadectl")
		unitPath := filepath.Join(dir, "brocadectl.service")
		if err := os.WriteFile(execPath, oldBinary, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, oldUnit, 0o644); err != nil {
			t.Fatal(err)
		}

		var restartCalled bool
		res, err := c.Apply(t.Context(), update.ApplyOptions{
			CurrentVersion: "2026.12.01",
			TargetVersion:  version,
			Asset:          asset,
			ExecPath:       execPath,
			UnitPath:       unitPath,
			NoRestart:      true,
			RestartService: func(_ context.Context, _ bool) error {
				restartCalled = true
				return nil
			},
		})
		if err != nil {
			t.Fatalf("Apply error: %v", err)
		}
		if !res.Updated || res.UnitUpdated || res.Restarted {
			t.Fatalf("unexpected result: %+v", res)
		}
		if restartCalled {
			t.Fatal("restart callback should not run when NoRestart is true")
		}
	})

	t.Run("checksum mismatch preserves existing binary", func(t *testing.T) {
		t.Parallel()
		badSum := strings.Repeat("0", 64)
		srv := newServer(t, badSum, newUnit, nil)
		c := &update.Client{HTTP: srv.Client(), Repo: repo, APIBase: srv.URL, DownloadBase: srv.URL}

		dir := t.TempDir()
		execPath := filepath.Join(dir, "brocadectl")
		if err := os.WriteFile(execPath, oldBinary, 0o755); err != nil {
			t.Fatal(err)
		}

		res, err := c.Apply(t.Context(), update.ApplyOptions{
			CurrentVersion: "2026.12.01",
			Asset:          asset,
			ExecPath:       execPath,
		})
		if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
			t.Fatalf("err = %v, want checksum mismatch error", err)
		}
		if res.Updated {
			t.Fatalf("res.Updated should be false on checksum mismatch: %+v", res)
		}
		gotBin, err := os.ReadFile(execPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotBin, oldBinary) {
			t.Fatalf("existing binary was overwritten: got %q, want %q", gotBin, oldBinary)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "brocadectl" {
			t.Fatalf("unexpected leftover files in dir: %v", entries)
		}
	})

	t.Run("restart error returned", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, "", newUnit, nil)
		c := &update.Client{HTTP: srv.Client(), Repo: repo, APIBase: srv.URL, DownloadBase: srv.URL}

		dir := t.TempDir()
		execPath := filepath.Join(dir, "brocadectl")
		if err := os.WriteFile(execPath, oldBinary, 0o755); err != nil {
			t.Fatal(err)
		}

		wantErr := errors.New("restart failed")
		res, err := c.Apply(t.Context(), update.ApplyOptions{
			CurrentVersion: "2026.12.01",
			Asset:          asset,
			ExecPath:       execPath,
			RestartService: func(_ context.Context, _ bool) error {
				return wantErr
			},
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}
		if !res.Updated || res.Restarted {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("missing asset in checksums", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, "", newUnit, nil)
		c := &update.Client{HTTP: srv.Client(), Repo: repo, APIBase: srv.URL, DownloadBase: srv.URL}

		dir := t.TempDir()
		execPath := filepath.Join(dir, "brocadectl")
		if err := os.WriteFile(execPath, oldBinary, 0o755); err != nil {
			t.Fatal(err)
		}

		res, err := c.Apply(t.Context(), update.ApplyOptions{
			CurrentVersion: "2026.12.01",
			Asset:          "brocadectl-missing-arch",
			ExecPath:       execPath,
		})
		if err == nil || !strings.Contains(err.Error(), "not found in checksums.txt") {
			t.Fatalf("err = %v, want missing asset error", err)
		}
		if res.Updated {
			t.Fatalf("res.Updated should be false: %+v", res)
		}
	})

	t.Run("unit checksum mismatch preserves existing unit", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			base := "/" + repo + "/releases/download/" + version + "/"
			switch r.URL.Path {
			case base + "checksums.txt":
				_, _ = w.Write([]byte(sha256Hex(newBinary) + "  " + asset + "\n" + strings.Repeat("f", 64) + "  " + unitName + "\n"))
			case base + asset:
				_, _ = w.Write(newBinary)
			case base + unitName:
				_, _ = w.Write(newUnit)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c := &update.Client{HTTP: srv.Client(), Repo: repo, APIBase: srv.URL, DownloadBase: srv.URL}
		dir := t.TempDir()
		execPath := filepath.Join(dir, "brocadectl")
		unitPath := filepath.Join(dir, "brocadectl.service")
		if err := os.WriteFile(execPath, oldBinary, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, oldUnit, 0o644); err != nil {
			t.Fatal(err)
		}

		res, err := c.Apply(t.Context(), update.ApplyOptions{
			CurrentVersion: "2026.12.01",
			TargetVersion:  version,
			Asset:          asset,
			ExecPath:       execPath,
			UnitPath:       unitPath,
		})
		if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
			t.Fatalf("err = %v, want unit checksum mismatch error", err)
		}
		if !res.Updated || res.UnitUpdated {
			t.Fatalf("unexpected result: %+v", res)
		}
		gotUnit, err := os.ReadFile(unitPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotUnit, oldUnit) {
			t.Fatalf("existing unit file was overwritten: got %q, want %q", gotUnit, oldUnit)
		}
	})
}

func TestChecker(t *testing.T) {
	t.Parallel()

	t.Run("disabled for dev and empty", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		c := &update.Client{HTTP: srv.Client(), APIBase: srv.URL}
		for _, ver := range []string{"", "dev"} {
			ch := update.NewChecker(c, ver, 10*time.Millisecond)
			if st := ch.Status(); st.State != update.StateDisabled {
				t.Fatalf("version %q: initial state = %q, want %q", ver, st.State, update.StateDisabled)
			}
			if st := ch.CheckNow(t.Context()); st.State != update.StateDisabled {
				t.Fatalf("version %q: CheckNow state = %q, want %q", ver, st.State, update.StateDisabled)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			ch.Run(ctx)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 HTTP calls for disabled checkers, got %d", calls.Load())
		}
	})

	t.Run("state transitions", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		mode := "available"
		var calls atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			mu.Lock()
			m := mode
			mu.Unlock()

			switch m {
			case "available":
				writeJSON(t, w, map[string]string{
					"tag_name": "2026.12.05",
					"html_url": "https://example.invalid/2026.12.05",
				})
			case "uptodate":
				writeJSON(t, w, map[string]string{
					"tag_name": "2026.12.01",
					"html_url": "https://example.invalid/2026.12.01",
				})
			case "error":
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
			}
		}))
		defer srv.Close()

		c := &update.Client{HTTP: srv.Client(), APIBase: srv.URL}
		ch := update.NewChecker(c, "2026.12.01", time.Hour)

		if st := ch.Status(); st.State != update.StateIdle {
			t.Fatalf("initial state = %q, want %q", st.State, update.StateIdle)
		}

		// Idle -> Available
		st := ch.CheckNow(t.Context())
		if st.State != update.StateAvailable || st.LatestVersion != "2026.12.05" || st.ReleaseURL != "https://example.invalid/2026.12.05" || st.LastError != "" || st.CheckedAt.IsZero() {
			t.Fatalf("after available check: %+v", st)
		}

		// Available -> Error
		mu.Lock()
		mode = "error"
		mu.Unlock()
		st = ch.CheckNow(t.Context())
		if st.State != update.StateError || st.LastError == "" || st.CheckedAt.IsZero() {
			t.Fatalf("after error check: %+v", st)
		}

		// Error -> UpToDate (clears LastError)
		mu.Lock()
		mode = "uptodate"
		mu.Unlock()
		st = ch.CheckNow(t.Context())
		if st.State != update.StateUpToDate || st.LatestVersion != "2026.12.01" || st.ReleaseURL != "https://example.invalid/2026.12.01" || st.LastError != "" {
			t.Fatalf("after uptodate check: %+v", st)
		}

		// Run performs an immediate check and exits on cancel.
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		before := calls.Load()
		go func() {
			ch.Run(ctx)
			close(done)
		}()
		deadline := time.Now().Add(2 * time.Second)
		for calls.Load() == before && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Checker.Run did not stop after context cancellation")
		}
		if calls.Load() <= before {
			t.Fatal("Checker.Run did not perform initial check")
		}
	})
}
