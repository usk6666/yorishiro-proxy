package pool

import (
	"context"
	"errors"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/usk6666/yorishiro-proxy/internal/testutil"
)

// -----------------------------------------------------------------------------
// fakeLayer: a poolLayer test-double driven by atomic counters. Used for the
// vast majority of tests to keep runtime low.
// -----------------------------------------------------------------------------

type fakeLayer struct {
	id                string
	active            atomic.Int32
	peerMax           atomic.Uint32
	lastErrMu         sync.Mutex
	lastErr           error
	goawayClosed      atomic.Bool
	shutdown          atomic.Bool
	closeBlockCh      chan struct{} // when non-nil, Close blocks on it
	closed            atomic.Bool
	closeCount        atomic.Int32
	closeInstrumented func()
}

func newFakeLayer(id string) *fakeLayer { return &fakeLayer{id: id} }

func (f *fakeLayer) ActiveStreamCount() int           { return int(f.active.Load()) }
func (f *fakeLayer) PeerMaxConcurrentStreams() uint32 { return f.peerMax.Load() }
func (f *fakeLayer) GoAwayClosed() bool               { return f.goawayClosed.Load() }
func (f *fakeLayer) IsShutdown() bool                 { return f.shutdown.Load() }

func (f *fakeLayer) LastReaderError() error {
	f.lastErrMu.Lock()
	defer f.lastErrMu.Unlock()
	return f.lastErr
}

func (f *fakeLayer) setReaderErr(err error) {
	f.lastErrMu.Lock()
	f.lastErr = err
	f.lastErrMu.Unlock()
}

func (f *fakeLayer) setGoAwayClosed(v bool) { f.goawayClosed.Store(v) }

func (f *fakeLayer) setShutdown(v bool) { f.shutdown.Store(v) }

func (f *fakeLayer) Close() error {
	f.closeCount.Add(1)
	if ch := f.closeBlockCh; ch != nil {
		<-ch
	}
	f.closed.Store(true)
	if f.closeInstrumented != nil {
		f.closeInstrumented()
	}
	return nil
}

// -----------------------------------------------------------------------------
// Helpers that drive the Pool through its fakeLayer-aware internal API.
// Production code uses Get/Put with *http2.Layer; tests want to use fakes too.
// We piggyback on getAny / putLayer / evictLayer which accept poolLayer.
// -----------------------------------------------------------------------------

func putFake(t *testing.T, p *Pool, key PoolKey, l *fakeLayer) {
	t.Helper()
	p.putLayer(key, l)
}

func getFake(t *testing.T, p *Pool, key PoolKey) (*fakeLayer, error) {
	t.Helper()
	l, err := p.getAny(key)
	if err != nil {
		return nil, err
	}
	if l == nil {
		return nil, nil
	}
	f, ok := l.(*fakeLayer)
	if !ok {
		t.Fatalf("getAny returned %T, want *fakeLayer", l)
	}
	return f, nil
}

// -----------------------------------------------------------------------------
// Fixed-time clocks for deterministic TTL tests.
// -----------------------------------------------------------------------------

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{now: t} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

func TestGet_Miss(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	l, err := p.Get(key)
	if err != nil {
		t.Fatalf("Get miss err: %v", err)
	}
	if l != nil {
		t.Fatalf("Get miss returned non-nil Layer")
	}
}

func TestPutGet_Same(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("a")
	putFake(t, p, key, fake)
	got, err := getFake(t, p, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != fake {
		t.Fatalf("Get returned different fake: got %p want %p", got, fake)
	}
}

// TestPublicGet_FakeMaskedAsMiss confirms the public Get API's type assertion
// path: a fake stored via putLayer is not leaked through the public *http2.Layer
// return — Get instead reports a miss. Production callers never put fakes, so
// this is defensive but documents the boundary.
func TestPublicGet_FakeMaskedAsMiss(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("a")
	putFake(t, p, key, fake)

	l, err := p.Get(key)
	if err != nil {
		t.Fatalf("public Get: %v", err)
	}
	if l != nil {
		t.Fatalf("public Get returned non-*http2.Layer entry: %v", l)
	}
}

func TestPutTwice_TwoEntries(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	f1 := newFakeLayer("a")
	f2 := newFakeLayer("b")
	putFake(t, p, key, f1)
	putFake(t, p, key, f2)

	// Both hold one slot. Get once → one of them; Get again → the other
	// (because inUseCount makes the first one still eligible if it's under
	// cap, so we can't rely on uniqueness unless we fill the cap).
	g1, err := getFake(t, p, key)
	if err != nil || g1 == nil {
		t.Fatalf("first Get: %v %v", g1, err)
	}
	g2, err := getFake(t, p, key)
	if err != nil || g2 == nil {
		t.Fatalf("second Get: %v %v", g2, err)
	}
	// Both slots are held. Ensure the pool still knows about both entries.
	p.mu.Lock()
	n := len(p.entries[key])
	p.mu.Unlock()
	if n != 2 {
		t.Fatalf("want 2 entries, got %d", n)
	}
}

func TestMaxStreamsPerConn_Cap(t *testing.T) {
	p := New(PoolOptions{MaxStreamsPerConn: 2})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("a")
	putFake(t, p, key, fake)

	// 1st and 2nd Get succeed; 3rd must miss.
	if g, err := getFake(t, p, key); g == nil || err != nil {
		t.Fatalf("1st get: %v %v", g, err)
	}
	if g, err := getFake(t, p, key); g == nil || err != nil {
		t.Fatalf("2nd get: %v %v", g, err)
	}
	if g, err := getFake(t, p, key); g != nil || err != nil {
		t.Fatalf("3rd get: want nil,nil got %v %v", g, err)
	}
}

func TestPeerMaxConcurrentStreams_Cap(t *testing.T) {
	p := New(PoolOptions{MaxStreamsPerConn: 100})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("a")
	fake.peerMax.Store(1)
	putFake(t, p, key, fake)

	if g, err := getFake(t, p, key); g == nil || err != nil {
		t.Fatalf("1st get: %v %v", g, err)
	}
	// Peer only allows 1 concurrent stream → 2nd Get must miss.
	if g, err := getFake(t, p, key); g != nil || err != nil {
		t.Fatalf("2nd get: want nil,nil got %v %v", g, err)
	}

	// Now test ActiveStreamCount cross-check: different layer, peer=0
	// (unbounded), but active count already high.
	key2 := PoolKey{HostPort: "example2:443", TLSConfigHash: "abc"}
	f2 := newFakeLayer("b")
	f2.active.Store(100)
	putFake(t, p, key2, f2)
	if g, err := getFake(t, p, key2); g != nil || err != nil {
		t.Fatalf("active-count cap: want nil,nil got %v %v", g, err)
	}
}

func TestIdleTimeout_Eviction(t *testing.T) {
	clk := newFakeClock(time.Unix(1000, 0))
	p := New(PoolOptions{IdleTimeout: 60 * time.Second, NowFn: clk.Now})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("a")
	putFake(t, p, key, fake)

	clk.Advance(61 * time.Second)
	got, err := getFake(t, p, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != nil {
		t.Fatalf("Get should miss after idle timeout, got %v", got)
	}
	// fake should have been closed.
	waitUntil(t, func() bool { return fake.closeCount.Load() > 0 })
}

func TestLRU_EvictOnOverflow(t *testing.T) {
	p := New(PoolOptions{MaxIdleConns: 2})
	defer p.Close()
	k1 := PoolKey{HostPort: "h1:443", TLSConfigHash: "x"}
	k2 := PoolKey{HostPort: "h2:443", TLSConfigHash: "x"}
	k3 := PoolKey{HostPort: "h3:443", TLSConfigHash: "x"}
	f1 := newFakeLayer("1")
	f2 := newFakeLayer("2")
	f3 := newFakeLayer("3")
	putFake(t, p, k1, f1)
	putFake(t, p, k2, f2)
	putFake(t, p, k3, f3)

	// f1 (oldest) should be gone.
	waitUntil(t, func() bool { return f1.closeCount.Load() > 0 })
	g, err := getFake(t, p, k1)
	if err != nil || g != nil {
		t.Fatalf("k1 should have been evicted; got %v %v", g, err)
	}
}

// getOrDialFake is the fake-flavored analogue of GetOrDial. It goes through
// the same internal engine (getOrDialAny) that GetOrDial uses, so coverage
// of singleflight / capacity / error paths transfers 1:1 to the public API.
func getOrDialFake(t *testing.T, p *Pool, key PoolKey, dial func() (*fakeLayer, error)) (*fakeLayer, error) {
	t.Helper()
	adapt := func() (poolLayer, error) {
		l, err := dial()
		if err != nil {
			return nil, err
		}
		if l == nil {
			return nil, errors.New("dial returned nil fake")
		}
		return l, nil
	}
	l, err := p.getOrDialAny(context.Background(), key, adapt)
	if err != nil {
		return nil, err
	}
	f, ok := l.(*fakeLayer)
	if !ok {
		t.Fatalf("getOrDialAny returned %T, want *fakeLayer", l)
	}
	return f, nil
}

func TestGetOrDial_DialsOnMiss(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("a")

	var calls atomic.Int32
	got, err := getOrDialFake(t, p, key, func() (*fakeLayer, error) {
		calls.Add(1)
		return fake, nil
	})
	if err != nil {
		t.Fatalf("getOrDial: %v", err)
	}
	if got != fake {
		t.Fatalf("unexpected layer: got %p want %p", got, fake)
	}
	if calls.Load() != 1 {
		t.Fatalf("dial called %d times, want 1", calls.Load())
	}
	p.putLayer(key, got)
}

func TestGetOrDial_Singleflight(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("a")

	var dialCount atomic.Int32
	release := make(chan struct{})
	dial := func() (*fakeLayer, error) {
		dialCount.Add(1)
		<-release
		return fake, nil
	}

	const N = 10
	var wg sync.WaitGroup
	results := make([]*fakeLayer, N)
	errs := make([]error, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			l, err := getOrDialFake(t, p, key, dial)
			results[i] = l
			errs[i] = err
		}(i)
	}
	// The first caller is inside dialFn, blocked on release.
	testutil.WaitFor(t, 5*time.Second, "the first caller to enter dialFn", func() bool {
		return dialCount.Load() == 1
	})
	// Coverage window, not synchronization: give the other callers a
	// moment to join sf.Do while the dial is still blocked. The assertion
	// holds either way — a caller arriving after release finds the pooled
	// entry and does not dial.
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := dialCount.Load(); got != 1 {
		t.Fatalf("dialFn called %d times, want 1", got)
	}
	for i, l := range results {
		if errs[i] != nil {
			t.Fatalf("caller %d error: %v", i, errs[i])
		}
		if l != fake {
			t.Fatalf("caller %d layer mismatch", i)
		}
	}

	// Each caller owes a Put. Return all slots.
	for _, l := range results {
		if l != nil {
			p.putLayer(key, l)
		}
	}
	// inUseCount should drop back to 0.
	p.mu.Lock()
	for _, e := range p.entries[key] {
		if e.inUseCount != 0 {
			t.Fatalf("after Put-all, inUseCount = %d, want 0", e.inUseCount)
		}
	}
	p.mu.Unlock()
}

func TestGetOrDial_UsesExistingPoolEntry(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("a")
	// Pre-populate.
	p.putLayer(key, fake)

	var dialCount atomic.Int32
	got, err := getOrDialFake(t, p, key, func() (*fakeLayer, error) {
		dialCount.Add(1)
		t.Fatalf("dialFn should not be called")
		return nil, errors.New("unreachable")
	})
	if err != nil {
		t.Fatalf("getOrDial: %v", err)
	}
	if got != fake {
		t.Fatalf("unexpected layer")
	}
	if dialCount.Load() != 0 {
		t.Fatalf("dialFn called %d times, want 0", dialCount.Load())
	}
	p.putLayer(key, got)
}

func TestGetOrDial_DialError(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	dialErr := errors.New("dial failure")
	_, err := getOrDialFake(t, p, key, func() (*fakeLayer, error) {
		return nil, dialErr
	})
	if !errors.Is(err, dialErr) {
		t.Fatalf("getOrDial err = %v, want %v", err, dialErr)
	}
	// Pool should not contain an entry for the failed dial.
	p.mu.Lock()
	n := len(p.entries[key])
	p.mu.Unlock()
	if n != 0 {
		t.Fatalf("failed dial leaked entry: %d", n)
	}
}

func TestEvict_RemovesFromPool(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("a")
	putFake(t, p, key, fake)
	p.evictLayer(key, fake)
	g, err := getFake(t, p, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if g != nil {
		t.Fatalf("evicted entry still present: %v", g)
	}
	waitUntil(t, func() bool { return fake.closeCount.Load() > 0 })
}

func TestEvict_UnknownLayer_NoOp(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("orphan")
	// Not inserted. Evict should just close it.
	p.evictLayer(key, fake)
	if fake.closeCount.Load() != 1 {
		t.Fatalf("orphan evict should close fake once, got %d", fake.closeCount.Load())
	}
}

// USK-1160: a borrower cut by a scope revocation retires the Layer; with no
// other borrower it is dropped and closed instead of parked as idle.
func TestRetire_SoleBorrower_DropsAndCloses(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("a")
	putFake(t, p, key, fake)
	if g, _ := getFake(t, p, key); g != fake {
		t.Fatalf("borrow = %v, want the pooled fake", g)
	}
	p.retireLayer(key, fake)
	if g, err := getFake(t, p, key); err != nil || g != nil {
		t.Fatalf("retired entry still present: %v, %v", g, err)
	}
	waitUntil(t, func() bool { return fake.closeCount.Load() > 0 })
}

// USK-1160: a Layer still borrowed by another connection (whose own
// admission check may still pass) is not closed by Retire; the remaining
// borrower's normal Put keeps it pooled.
func TestRetire_SharedBorrower_KeepsLayerForRemainingBorrower(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("shared")
	putFake(t, p, key, fake)
	for i := 0; i < 2; i++ {
		if g, _ := getFake(t, p, key); g != fake {
			t.Fatalf("borrow %d = %v, want the pooled fake", i, g)
		}
	}
	p.retireLayer(key, fake) // the cut borrower
	// No wait is needed for this negative: retireLayer's keep path is
	// synchronous and starts no goroutine. Its only async Close
	// (dropEntryLocked) also removes the entry, which the entry check
	// below sees synchronously (the later Put would re-insert the Layer,
	// so the post-Put Get alone cannot tell); its other Close calls are
	// synchronous and caught by the closeCount check.
	p.mu.Lock()
	var kept *entry
	for _, e := range p.entries[key] {
		if e.layer == fake {
			kept = e
		}
	}
	keptInUse := -1
	if kept != nil {
		keptInUse = kept.inUseCount
	}
	p.mu.Unlock()
	if keptInUse != 1 {
		t.Fatalf("after Retire by one of two borrowers, pooled entry inUseCount = %d, want 1 (-1 = entry dropped)", keptInUse)
	}
	if fake.closeCount.Load() != 0 {
		t.Fatal("Retire closed a Layer another borrower still holds")
	}
	putFake(t, p, key, fake) // the still-admitted borrower ends normally
	g, err := getFake(t, p, key)
	if err != nil || g != fake {
		t.Fatalf("after remaining borrower's Put, Get = %v, %v; want the fake kept pooled", g, err)
	}
	if fake.closeCount.Load() != 0 {
		t.Fatal("Layer closed after the remaining borrower's Put")
	}
}

// USK-1160: when every sharer is cut, the last Retire closes the Layer.
func TestRetire_LastOfSharedBorrowers_Closes(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("shared")
	putFake(t, p, key, fake)
	_, _ = getFake(t, p, key)
	_, _ = getFake(t, p, key)
	p.retireLayer(key, fake)
	p.retireLayer(key, fake)
	if g, err := getFake(t, p, key); err != nil || g != nil {
		t.Fatalf("retired entry still present: %v, %v", g, err)
	}
	waitUntil(t, func() bool { return fake.closeCount.Load() > 0 })
}

func TestRetire_OrphanLayer_Closes(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "example:443", TLSConfigHash: "abc"}
	fake := newFakeLayer("orphan")
	p.retireLayer(key, fake)
	if fake.closeCount.Load() != 1 {
		t.Fatalf("orphan retire should close fake once, got %d", fake.closeCount.Load())
	}
}

func TestClose_ClosesPooledLayers(t *testing.T) {
	p := New(PoolOptions{})
	k1 := PoolKey{HostPort: "h1:443", TLSConfigHash: "x"}
	k2 := PoolKey{HostPort: "h2:443", TLSConfigHash: "x"}
	f1 := newFakeLayer("1")
	f2 := newFakeLayer("2")
	putFake(t, p, k1, f1)
	putFake(t, p, k2, f2)

	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if f1.closeCount.Load() != 1 {
		t.Fatalf("f1 not closed")
	}
	if f2.closeCount.Load() != 1 {
		t.Fatalf("f2 not closed")
	}
	// Rejects further ops.
	if _, err := p.Get(k1); !errors.Is(err, ErrClosed) {
		t.Fatalf("Get after Close: want ErrClosed, got %v", err)
	}
}

func TestClose_Parallel_Bounded(t *testing.T) {
	p := New(PoolOptions{})
	key := PoolKey{HostPort: "h:443", TLSConfigHash: "x"}
	// Layers that block forever in Close → Close should return timeout.
	block := make(chan struct{})
	// Leave channel open so Close blocks.
	_ = block
	f1 := newFakeLayer("1")
	f1.closeBlockCh = block
	f2 := newFakeLayer("2")
	f2.closeBlockCh = block
	putFake(t, p, key, f1)
	putFake(t, p, key, f2)

	start := time.Now()
	err := p.Close()
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("Close should have reported timeout")
	}
	// Parallel: total time ~= 1s outer bound, not 2s.
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("Close took %v, expected ~1s outer bound", elapsed)
	}
	close(block) // let goroutines drain so we don't leak them past test end
}

func TestClose_Idempotent(t *testing.T) {
	p := New(PoolOptions{})
	if err := p.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestClosedPool_RejectsOps(t *testing.T) {
	p := New(PoolOptions{})
	_ = p.Close()
	key := PoolKey{HostPort: "h:443", TLSConfigHash: "x"}
	if _, err := p.Get(key); !errors.Is(err, ErrClosed) {
		t.Fatalf("Get: want ErrClosed, got %v", err)
	}
	// Put on a closed pool: should close the fake.
	f := newFakeLayer("x")
	p.putLayer(key, f)
	if f.closeCount.Load() != 1 {
		t.Fatalf("Put on closed pool should close layer, got %d", f.closeCount.Load())
	}
	// GetOrDial: closed pool → ErrClosed, no dial.
	var dialed atomic.Int32
	_, err := getOrDialFake(t, p, key, func() (*fakeLayer, error) {
		dialed.Add(1)
		return nil, errors.New("should not reach")
	})
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("GetOrDial on closed pool: want ErrClosed, got %v", err)
	}
	if dialed.Load() != 0 {
		t.Fatalf("dialFn called on closed pool")
	}
}

func TestLivenessProbe_DeadReader(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "h:443", TLSConfigHash: "x"}
	fake := newFakeLayer("dead")
	fake.setReaderErr(errors.New("broken pipe"))
	putFake(t, p, key, fake)

	g, err := getFake(t, p, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if g != nil {
		t.Fatalf("dead layer should not be returned")
	}
	waitUntil(t, func() bool { return fake.closeCount.Load() > 0 })
}

// TestLivenessProbe_Shutdown covers USK-796: when the upstream peer cleanly
// closes the h2 connection (FIN), handleReadError closes the Layer's
// shutdown channel without setting lastErr and without exchanging GOAWAY.
// LastReaderError() and GoAwayClosed() both return falsy values, so before
// this fix the pool retained the dead Layer and the next CONNECT
// fast-path-hit it, immediately surfacing "layer shutdown" via OpenStream.
// The pool must consult IsShutdown() to evict such entries so the next
// caller dials a fresh connection.
func TestLivenessProbe_Shutdown(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "h:443", TLSConfigHash: "x"}
	fake := newFakeLayer("shutdown")
	fake.setShutdown(true)
	putFake(t, p, key, fake)

	g, err := getFake(t, p, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if g != nil {
		t.Fatalf("shutdown layer should not be returned")
	}
	waitUntil(t, func() bool { return fake.closeCount.Load() > 0 })

	// Bucket must be empty after eviction so the next GetOrDial goes through
	// to a fresh dial rather than returning the dead entry again.
	p.mu.Lock()
	_, present := p.entries[key]
	p.mu.Unlock()
	if present {
		t.Fatalf("evicted shutdown entry still present in bucket")
	}
}

// TestLivenessProbe_Shutdown_GetOrDialDialsFresh confirms the regression-
// driving symptom: a pool entry whose IsShutdown() returns true must not be
// returned by the GetOrDial fast path. Instead, GetOrDial should dial a
// fresh Layer. This is the precise failure mode reported in USK-796 (the
// pool fast-path returning a dead Layer to the next CONNECT).
func TestLivenessProbe_Shutdown_GetOrDialDialsFresh(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "h:443", TLSConfigHash: "x"}
	dead := newFakeLayer("dead")
	dead.setShutdown(true)
	putFake(t, p, key, dead)

	fresh := newFakeLayer("fresh")
	var dialCount atomic.Int32
	got, err := getOrDialFake(t, p, key, func() (*fakeLayer, error) {
		dialCount.Add(1)
		return fresh, nil
	})
	if err != nil {
		t.Fatalf("GetOrDial: %v", err)
	}
	if got != fresh {
		t.Fatalf("GetOrDial returned dead layer; want fresh dial")
	}
	if dialCount.Load() != 1 {
		t.Fatalf("dialFn called %d times, want 1 (fresh dial after shutdown evict)", dialCount.Load())
	}
	waitUntil(t, func() bool { return dead.closeCount.Load() > 0 })
}

// TestLivenessProbe_GoAwayClosed covers USK-716: when the upstream peer has
// recycled the connection via GOAWAY, the layer is protocol-valid (no reader
// error) but cannot accept new streams — OpenStream would refuse. The pool
// must evict it so the next caller dials a fresh connection rather than
// surfacing a spurious "refused" failure.
func TestLivenessProbe_GoAwayClosed(t *testing.T) {
	p := New(PoolOptions{})
	defer p.Close()
	key := PoolKey{HostPort: "h:443", TLSConfigHash: "x"}
	fake := newFakeLayer("goaway")
	fake.setGoAwayClosed(true)
	putFake(t, p, key, fake)

	g, err := getFake(t, p, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if g != nil {
		t.Fatalf("GOAWAY-closed layer should not be returned")
	}
	waitUntil(t, func() bool { return fake.closeCount.Load() > 0 })

	// Bucket must be empty after eviction so the next GetOrDial goes through
	// to a fresh dial rather than returning the dead entry again.
	p.mu.Lock()
	_, present := p.entries[key]
	p.mu.Unlock()
	if present {
		t.Fatalf("evicted GOAWAY entry still present in bucket")
	}
}

func TestConcurrent_GetPutEvict_NoRace(t *testing.T) {
	p := New(PoolOptions{MaxIdleConns: 8, MaxStreamsPerConn: 16})
	defer p.Close()
	keys := []PoolKey{
		{HostPort: "h1:443", TLSConfigHash: "x"},
		{HostPort: "h2:443", TLSConfigHash: "x"},
		{HostPort: "h3:443", TLSConfigHash: "x"},
	}
	const numGoroutines = 16
	duration := 300 * time.Millisecond

	fakes := make([]*fakeLayer, 32)
	for i := range fakes {
		fakes[i] = newFakeLayer("f")
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(seed int64) {
			defer wg.Done()
			r := rand.New(rand.NewSource(seed))
			for {
				select {
				case <-stop:
					return
				default:
				}
				k := keys[r.Intn(len(keys))]
				switch r.Intn(4) {
				case 0:
					_, _ = getFake(t, p, k)
				case 1:
					p.putLayer(k, fakes[r.Intn(len(fakes))])
				case 2:
					p.evictLayer(k, fakes[r.Intn(len(fakes))])
				case 3:
					_, _ = p.Get(k) // returns nil because layer is fake, but exercises locks
				}
			}
		}(int64(i))
	}
	time.Sleep(duration) // deliberate run time, not synchronization
	close(stop)
	wg.Wait()
}

func TestHashTLSConfig_Deterministic(t *testing.T) {
	a := HashTLSConfig([]byte("serverName=example.com;alpn=h2"))
	b := HashTLSConfig([]byte("serverName=example.com;alpn=h2"))
	c := HashTLSConfig([]byte("serverName=other.com;alpn=h2"))
	if a != b {
		t.Fatalf("same input produced different hashes: %s vs %s", a, b)
	}
	if a == c {
		t.Fatalf("different input produced same hash")
	}
	if len(a) != 32 {
		t.Fatalf("hash length = %d, want 32", len(a))
	}
}

func TestPoolKey_String(t *testing.T) {
	k := PoolKey{HostPort: "example:443", TLSConfigHash: "abcd"}
	if got := k.String(); got != "example:443\x00abcd" {
		t.Fatalf("String = %q", got)
	}
}

// waitUntil waits up to 5s for cond(). Useful when a pool operation
// triggers an async Close goroutine.
func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	testutil.WaitFor(t, 5*time.Second, "the pool condition (async Close)", cond)
}
