package retries

import (
	"fmt"
	"testing"
	"time"
)

// A search is a retry for any address but the one that failed it last, once
// that one had time to pass and until TTL is over.
func TestRetry(t *testing.T) {
	failedAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name, search, addr string
		passed             string // who passed after the failure, if anyone
		after              time.Duration
		want               bool
	}{
		{name: "another address", search: "a", addr: "2", after: settle, want: true},
		{name: "another address, late in the day", search: "a", addr: "2", after: TTL - time.Second, want: true},
		{name: "a day on", search: "a", addr: "2", after: TTL},
		{name: "before the first had time to pass", search: "a", addr: "2", after: settle - time.Millisecond},
		{name: "the address that failed", search: "a", addr: "1", after: time.Minute},
		{name: "another search", search: "b", addr: "2", after: time.Minute},
		{name: "the first passed", search: "a", addr: "2", passed: "1", after: time.Minute},
		{name: "a third address passed", search: "a", addr: "2", passed: "3", after: time.Minute, want: true},
	} {
		var s Set
		if s.Retry(tc.search, tc.addr, failedAt) {
			t.Errorf("%s: an empty set knows a retry", tc.name)
		}
		s.Fail("a", "1", failedAt)
		if tc.passed != "" {
			s.Pass("a", tc.passed)
		}
		got := s.Retry(tc.search, tc.addr, failedAt.Add(tc.after))
		if got != tc.want {
			t.Errorf("%s: retry %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A full set takes no new search until the expired ones are swept.
func TestFailBound(t *testing.T) {
	prev := maxFailed
	maxFailed = 3
	t.Cleanup(func() { maxFailed = prev })
	var s Set
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for i := range 5 {
		s.Fail(fmt.Sprint(i), "1", now)
	}
	if len(s.failed) != 3 || s.Retry("4", "2", now.Add(time.Minute)) {
		t.Errorf("%d searches held, want 3 without the last", len(s.failed))
	}
	now = now.Add(TTL + time.Second)
	s.Fail("4", "1", now)
	if len(s.failed) != 1 || !s.Retry("4", "2", now.Add(time.Minute)) {
		t.Errorf("%d searches held after a sweep, want the new one alone", len(s.failed))
	}
}
