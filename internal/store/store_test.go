package store

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CS-5/brocadectl/internal/model"
)

type countCollector struct {
	polls   atomic.Int32
	started chan struct{}
	release chan struct{}
}

func (c *countCollector) Collect(context.Context) (*model.Snapshot, error) {
	c.polls.Add(1)
	if c.started != nil {
		c.started <- struct{}{}
		<-c.release
	}
	return &model.Snapshot{}, nil
}

func TestPollAsyncDoesNotBlockAndCoalesces(t *testing.T) {
	col := &countCollector{}
	st := New(col, func(context.Context) (*model.SwitchConfig, error) { return &model.SwitchConfig{}, nil })
	for range 5 {
		st.PollAsync()
	}
	if len(st.pollCh) != 1 {
		t.Fatalf("queued %d poll requests", len(st.pollCh))
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go st.Run(ctx, time.Hour, time.Hour)
	waitFor(t, func() bool { return col.polls.Load() >= 2 })
	if snap, _ := st.Snapshot(); snap == nil {
		t.Error("no snapshot")
	}
}

func TestRefreshRunsPollAndConfigConcurrently(t *testing.T) {
	col := &countCollector{started: make(chan struct{}), release: make(chan struct{})}
	cfgStarted := make(chan struct{})
	st := New(col, func(context.Context) (*model.SwitchConfig, error) {
		close(cfgStarted)
		return &model.SwitchConfig{}, nil
	})
	done := make(chan struct{})
	go func() { st.refreshAll(t.Context()); close(done) }()
	<-col.started
	select {
	case <-cfgStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("config read did not start while the poll was in flight")
	}
	close(col.release)
	<-done
	if cfg, _ := st.Config(); cfg == nil {
		t.Error("no config")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal("condition not met")
}

type flakyCollector struct {
	err error
}

func (f *flakyCollector) Collect(context.Context) (*model.Snapshot, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &model.Snapshot{CollectedAt: time.Now()}, nil
}

func TestStoreSyncStateTransitions(t *testing.T) {
	col := &flakyCollector{err: errors.New("snmp timeout")}
	var cfgErr error
	st := New(col, func(context.Context) (*model.SwitchConfig, error) {
		if cfgErr != nil {
			return nil, cfgErr
		}
		return &model.SwitchConfig{FetchedAt: time.Now()}, nil
	})

	if got := st.Status(); got.Snapshot.State != SyncPending || got.Config.State != SyncPending {
		t.Fatalf("initial status = %+v, want pending", got)
	}

	st.PollNow(t.Context())
	if got := st.Status().Snapshot; got.State != SyncError || got.Err == nil {
		t.Fatalf("after failed initial poll = %+v, want error", got)
	}

	col.err = nil
	st.PollNow(t.Context())
	st.RefreshConfig(t.Context())
	if got := st.Status(); got.Snapshot.State != SyncReady || got.Config.State != SyncReady {
		t.Fatalf("after successful sync = %+v, want ready", got)
	}

	col.err = errors.New("link down")
	cfgErr = errors.New("ssh refused")
	st.PollNow(t.Context())
	st.RefreshConfig(t.Context())
	if got := st.Status(); got.Snapshot.State != SyncStale || got.Config.State != SyncStale {
		t.Fatalf("after failed refresh with cached data = %+v, want stale", got)
	}
}
