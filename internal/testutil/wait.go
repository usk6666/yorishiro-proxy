package testutil

import (
	"testing"
	"time"
)

// waitForPollInterval is how often WaitFor re-evaluates its condition.
const waitForPollInterval = 5 * time.Millisecond

// WaitFor polls cond until it returns true or timeout elapses. cond is
// evaluated immediately, then every few milliseconds. After the deadline cond
// is checked one final time; if it is still false, WaitFor fails the test
// with t.Fatalf, naming what was being waited for and the timeout.
//
// what should describe the awaited state in a way that reads naturally after
// "waiting for", e.g. "the held item to appear in the queue".
//
// Because it ends in t.Fatalf, WaitFor must be called from the goroutine
// running the test.
func WaitFor(t testing.TB, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(waitForPollInterval)
	}
	if cond() {
		return
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}
