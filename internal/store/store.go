// Package store keeps the latest snapshot and running-config and refreshes them in the background.
package store

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/CS-5/brocadectl/internal/brocade"
	"github.com/CS-5/brocadectl/internal/model"
)

// SyncState classifies the readiness of a cached switch data source.
type SyncState string

const (
	SyncPending SyncState = "pending" // initial fetch has not completed yet
	SyncReady   SyncState = "ready"   // fresh data loaded and last fetch succeeded
	SyncStale   SyncState = "stale"   // cached data exists, but the latest refresh failed
	SyncError   SyncState = "error"   // no data loaded and the latest attempt failed
)

// SourceStatus reports the sync state of one polled source (SNMP snapshot or running-config).
type SourceStatus struct {
	State     SyncState
	Err       error
	UpdatedAt time.Time
}

// Status reports the combined sync readiness of both switch data sources.
type Status struct {
	Snapshot SourceStatus
	Config   SourceStatus
}

func sourceStatus(hasData bool, updatedAt time.Time, err error) SourceStatus {
	switch {
	case hasData && err == nil:
		return SourceStatus{State: SyncReady, UpdatedAt: updatedAt}
	case hasData && err != nil:
		return SourceStatus{State: SyncStale, Err: err, UpdatedAt: updatedAt}
	case !hasData && err != nil:
		return SourceStatus{State: SyncError, Err: err}
	default:
		return SourceStatus{State: SyncPending}
	}
}

// ConfigReader fetches and parses the running-config.
type ConfigReader func(ctx context.Context) (*model.SwitchConfig, error)

type Store struct {
	collector brocade.Collector
	readCfg   ConfigReader

	mu        sync.RWMutex
	snap      *model.Snapshot
	snapErr   error
	cfg       *model.SwitchConfig
	cfgErr    error
	refreshCh chan struct{}
	pollCh    chan struct{}
}

func New(c brocade.Collector, r ConfigReader) *Store {
	return &Store{collector: c, readCfg: r, refreshCh: make(chan struct{}, 1), pollCh: make(chan struct{}, 1)}
}

// Status returns the explicit readiness state of both the SNMP snapshot and running-config.
func (s *Store) Status() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var snapAt, cfgAt time.Time
	if s.snap != nil {
		snapAt = s.snap.CollectedAt
	}
	if s.cfg != nil {
		cfgAt = s.cfg.FetchedAt
	}
	return Status{
		Snapshot: sourceStatus(s.snap != nil, snapAt, s.snapErr),
		Config:   sourceStatus(s.cfg != nil, cfgAt, s.cfgErr),
	}
}

// Snapshot returns the latest poll and the error from the most recent attempt, if any.
func (s *Store) Snapshot() (*model.Snapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snap, s.snapErr
}

func (s *Store) Config() (*model.SwitchConfig, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg, s.cfgErr
}

// PollNow refreshes the snapshot synchronously.
func (s *Store) PollNow(ctx context.Context) {
	snap, err := s.collector.Collect(ctx)
	s.mu.Lock()
	if err == nil {
		s.snap = snap
	}
	s.snapErr = err
	s.mu.Unlock()
	if err != nil {
		slog.Warn("snmp poll failed", "err", err)
	}
}

// RefreshConfig re-reads the running-config synchronously.
func (s *Store) RefreshConfig(ctx context.Context) {
	cfg, err := s.readCfg(ctx)
	s.mu.Lock()
	if err == nil {
		s.cfg = cfg
	}
	s.cfgErr = err
	s.mu.Unlock()
	if err != nil {
		slog.Warn("running-config read failed", "err", err)
	}
}

// RequestRefresh asks the background loop to re-read everything soon without blocking.
func (s *Store) RequestRefresh() {
	select {
	case s.refreshCh <- struct{}{}:
	default:
	}
}

// PollAsync asks the background loop to poll the snapshot soon without blocking.
func (s *Store) PollAsync() {
	select {
	case s.pollCh <- struct{}{}:
	default:
	}
}

// refreshAll polls and re-reads the running-config in parallel; they use separate sessions.
func (s *Store) refreshAll(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { s.PollNow(ctx) })
	wg.Go(func() { s.RefreshConfig(ctx) })
	wg.Wait()
}

// Run polls until ctx is cancelled.
func (s *Store) Run(ctx context.Context, poll, cfgEvery time.Duration) {
	s.refreshAll(ctx)
	pt := time.NewTicker(poll)
	ct := time.NewTicker(cfgEvery)
	defer pt.Stop()
	defer ct.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-pt.C:
			s.PollNow(ctx)
		case <-ct.C:
			s.RefreshConfig(ctx)
		case <-s.pollCh:
			s.PollNow(ctx)
		case <-s.refreshCh:
			s.refreshAll(ctx)
		}
	}
}
