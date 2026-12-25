package testutil

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTB records failures instead of failing the real test. Its Fatal and
// Fatalf end the calling goroutine with runtime.Goexit, as testing.T does,
// so code after a fatal call is never reached.
type fakeTB struct {
	testing.TB

	mu       sync.Mutex
	fatals   []string
	fatalAt  time.Time
	helperOK bool
}

func (f *fakeTB) Helper() {
	f.mu.Lock()
	f.helperOK = true
	f.mu.Unlock()
}

func (f *fakeTB) Fatalf(format string, args ...any) {
	f.mu.Lock()
	f.fatals = append(f.fatals, fmt.Sprintf(format, args...))
	f.fatalAt = time.Now()
	f.mu.Unlock()
	runtime.Goexit()
}

func (f *fakeTB) Fatal(args ...any) {
	f.mu.Lock()
	f.fatals = append(f.fatals, fmt.Sprint(args...))
	f.fatalAt = time.Now()
	f.mu.Unlock()
	runtime.Goexit()
}

// runWaitFor calls WaitFor with a fakeTB on a separate goroutine (so a
// Goexit from the fake Fatalf does not end the real test) and waits for it,
// bounded by guard.
func runWaitFor(t *testing.T, guard, timeout time.Duration, what string, cond func() bool) (*fakeTB, bool) {
	t.Helper()
	ftb := &fakeTB{TB: t}
	returned := false
	done := make(chan struct{})
	go func() {
		defer close(done)
		WaitFor(ftb, timeout, what, cond)
		returned = true
	}()
	select {
	case <-done:
	case <-time.After(guard):
		t.Fatalf("WaitFor did not return or fail within %s", guard)
	}
	return ftb, returned
}

func TestWaitFor_ConditionAlreadyTrue(t *testing.T) {
	calls := 0
	ftb, returned := runWaitFor(t, 5*time.Second, time.Second, "an already-true condition", func() bool {
		calls++
		return true
	})

	if !returned {
		t.Fatal("WaitFor did not return normally")
	}
	if len(ftb.fatals) != 0 {
		t.Fatalf("WaitFor failed the test: %q", ftb.fatals)
	}
	if calls != 1 {
		t.Errorf("cond called %d times, want 1", calls)
	}
	if !ftb.helperOK {
		t.Error("WaitFor did not call t.Helper()")
	}
}

func TestWaitFor_ConditionBecomesTrue(t *testing.T) {
	const k = 4
	calls := 0
	timeout := 5 * time.Second
	start := time.Now()
	ftb, returned := runWaitFor(t, 10*time.Second, timeout, "the k-th poll", func() bool {
		calls++
		return calls >= k
	})
	elapsed := time.Since(start)

	if !returned {
		t.Fatal("WaitFor did not return normally")
	}
	if len(ftb.fatals) != 0 {
		t.Fatalf("WaitFor failed the test: %q", ftb.fatals)
	}
	if calls != k {
		t.Errorf("cond called %d times, want %d", calls, k)
	}
	if elapsed >= timeout {
		t.Errorf("WaitFor took %s, want it to return before the %s deadline", elapsed, timeout)
	}
}

func TestWaitFor_ConditionNeverTrue(t *testing.T) {
	const what = "the frobnicator to settle"
	timeout := 50 * time.Millisecond
	calls := 0
	start := time.Now()
	ftb, returned := runWaitFor(t, 5*time.Second, timeout, what, func() bool {
		calls++
		return false
	})

	if returned {
		t.Fatal("WaitFor returned normally although cond was never true")
	}
	if len(ftb.fatals) != 1 {
		t.Fatalf("got %d fatal calls (%q), want exactly 1", len(ftb.fatals), ftb.fatals)
	}
	msg := ftb.fatals[0]
	if !strings.Contains(msg, what) {
		t.Errorf("failure message %q does not name what was awaited (%q)", msg, what)
	}
	if !strings.Contains(msg, timeout.String()) {
		t.Errorf("failure message %q does not include the timeout %s", msg, timeout)
	}
	if waited := ftb.fatalAt.Sub(start); waited < timeout {
		t.Errorf("WaitFor failed after %s, want >= the %s timeout", waited, timeout)
	}
	if calls < 2 {
		t.Errorf("cond called %d times, want it polled repeatedly", calls)
	}
}
