package flow

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

func newTestCleaner(t *testing.T, cfg CleanerConfig) (*Cleaner, *SQLiteStore) {
	t.Helper()
	store := newTestStore(t)
	cleaner := NewCleaner(store, cfg, testutil.DiscardLogger())
	return cleaner, store
}

// saveCleanerSession is a helper that saves a minimal flow for cleaner tests.
func saveCleanerSession(t *testing.T, store *SQLiteStore, ts time.Time, reqURL string) {
	t.Helper()
	ctx := context.Background()

	fl := &Stream{
		Protocol:  "HTTP/1.x",
		Timestamp: ts,
	}
	if err := store.SaveStream(ctx, fl); err != nil {
		t.Fatalf("SaveFlow: %v", err)
	}

	msg := &Flow{
		StreamID:  fl.ID,
		Sequence:  0,
		Direction: "send",
		Timestamp: ts,
		Method:    "GET",
		URL:       mustParseURL(reqURL),
	}
	if err := store.SaveFlow(ctx, msg); err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
}

func TestCleaner_RunOnce_MaxAge(t *testing.T) {
	t.Parallel()
	cleaner, store := newTestCleaner(t, CleanerConfig{
		MaxAge: 12 * time.Hour,
	})
	ctx := context.Background()

	now := time.Now().UTC()
	saveCleanerSession(t, store, now.Add(-24*time.Hour), "http://example.com/old")
	saveCleanerSession(t, store, now.Add(-1*time.Hour), "http://example.com/new")

	n, err := cleaner.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if n != 1 {
		t.Errorf("RunOnce deleted %d, want 1", n)
	}

	remaining, err := store.ListStreams(ctx, StreamListOptions{})
	if err != nil {
		t.Fatalf("ListFlows: %v", err)
	}
	if len(remaining) != 1 {
		t.Fatalf("expected 1 remaining flow, got %d", len(remaining))
	}
}

func TestCleaner_RunOnce_MaxSessions(t *testing.T) {
	t.Parallel()
	cleaner, store := newTestCleaner(t, CleanerConfig{
		MaxStreams: 2,
	})
	ctx := context.Background()

	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		saveCleanerSession(t, store, now.Add(time.Duration(i)*time.Second), "http://example.com/entry")
	}

	n, err := cleaner.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if n != 3 {
		t.Errorf("RunOnce deleted %d, want 3", n)
	}

	remaining, err := store.ListStreams(ctx, StreamListOptions{})
	if err != nil {
		t.Fatalf("ListFlows: %v", err)
	}
	if len(remaining) != 2 {
		t.Errorf("expected 2 remaining sessions, got %d", len(remaining))
	}
}

func TestCleaner_RunOnce_Disabled(t *testing.T) {
	t.Parallel()
	cleaner, store := newTestCleaner(t, CleanerConfig{})
	ctx := context.Background()

	saveCleanerSession(t, store, time.Now().UTC(), "http://example.com/keep")

	n, err := cleaner.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if n != 0 {
		t.Errorf("RunOnce deleted %d, want 0", n)
	}
}

func TestCleaner_Start_RunsAtStartup(t *testing.T) {
	t.Parallel()
	cleaner, store := newTestCleaner(t, CleanerConfig{
		MaxStreams: 1,
		Interval:   time.Hour,
	})
	ctx := context.Background()

	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		saveCleanerSession(t, store, now.Add(time.Duration(i)*time.Second), "http://example.com/startup")
	}

	cleaner.Start(ctx)
	// Interval is an hour, so only the startup pass can delete anything.
	testutil.WaitFor(t, 5*time.Second, "the startup cleanup pass to trim the store to 1 stream", func() bool {
		streams, err := store.ListStreams(ctx, StreamListOptions{})
		if err != nil {
			t.Fatalf("ListStreams: %v", err)
		}
		return len(streams) == 1
	})
	cleaner.Stop()

	remaining, err := store.ListStreams(ctx, StreamListOptions{})
	if err != nil {
		t.Fatalf("ListFlows: %v", err)
	}
	if len(remaining) != 1 {
		t.Errorf("expected 1 remaining session after startup cleanup, got %d", len(remaining))
	}
}

// countingCleanerStore counts completed DeleteStreamsOlderThan calls so a
// test can tell when the cleaner's startup pass has finished.
type countingCleanerStore struct {
	*SQLiteStore
	ageDeletes atomic.Int64
}

func (s *countingCleanerStore) DeleteStreamsOlderThan(ctx context.Context, before time.Time) (int64, error) {
	n, err := s.SQLiteStore.DeleteStreamsOlderThan(ctx, before)
	s.ageDeletes.Add(1)
	return n, err
}

func TestCleaner_Start_Periodic(t *testing.T) {
	t.Parallel()
	store := &countingCleanerStore{SQLiteStore: newTestStore(t)}
	cleaner := NewCleaner(store, CleanerConfig{
		MaxAge:   50 * time.Millisecond,
		Interval: 100 * time.Millisecond,
	}, testutil.DiscardLogger())
	ctx := context.Background()

	cleaner.Start(ctx)
	defer cleaner.Stop()

	// Save the expired stream only after the startup pass has run on the
	// empty store, so that only a periodic tick can delete it.
	testutil.WaitFor(t, 5*time.Second, "the startup cleanup pass to finish", func() bool {
		return store.ageDeletes.Load() >= 1
	})
	saveCleanerSession(t, store.SQLiteStore, time.Now().UTC().Add(-time.Hour), "http://example.com/periodic")

	testutil.WaitFor(t, 5*time.Second, "a periodic cleanup pass to delete the expired stream", func() bool {
		streams, err := store.ListStreams(ctx, StreamListOptions{})
		if err != nil {
			t.Fatalf("ListStreams: %v", err)
		}
		return len(streams) == 0
	})
}

func TestCleanerConfig_Enabled(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		config CleanerConfig
		want   bool
	}{
		{"both zero", CleanerConfig{}, false},
		{"max sessions only", CleanerConfig{MaxStreams: 100}, true},
		{"max age only", CleanerConfig{MaxAge: time.Hour}, true},
		{"both set", CleanerConfig{MaxStreams: 100, MaxAge: time.Hour}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.config.Enabled()
			if got != tt.want {
				t.Errorf("Enabled() = %v, want %v", got, tt.want)
			}
		})
	}
}
