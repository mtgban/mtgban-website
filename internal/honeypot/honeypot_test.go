package honeypot

import (
	"testing"
	"time"
)

func TestSet(t *testing.T) {
	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var s Set
	if s.Flagged("192.0.2.1", start) {
		t.Fatal("an empty set flags an address")
	}
	s.Flag("192.0.2.1", start)
	for _, tc := range []struct {
		name, addr string
		at         time.Time
		want       bool
	}{
		{"just flagged", "192.0.2.1", start, true},
		{"before the TTL ends", "192.0.2.1", start.Add(TTL - time.Second), true},
		{"once the TTL ends", "192.0.2.1", start.Add(TTL), false},
		{"another address", "192.0.2.2", start, false},
	} {
		got := s.Flagged(tc.addr, tc.at)
		if got != tc.want {
			t.Errorf("%s: flagged %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Following the link again restarts the TTL.
func TestFlagAgainExtends(t *testing.T) {
	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var s Set
	s.Flag("192.0.2.1", start)
	s.Flag("192.0.2.1", start.Add(time.Hour))
	if !s.Flagged("192.0.2.1", start.Add(TTL)) {
		t.Error("a second visit did not restart the TTL")
	}
}

// A flag a TTL after the last sweep drops the expired addresses, and a full
// set flags no new address but still renews one it holds.
func TestSweepAndCap(t *testing.T) {
	saved := maxFlagged
	t.Cleanup(func() { maxFlagged = saved })
	maxFlagged = 2
	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var s Set
	s.Flag("192.0.2.1", start)
	s.Flag("192.0.2.2", start.Add(time.Hour))
	s.Flag("192.0.2.3", start.Add(time.Hour))
	if s.Flagged("192.0.2.3", start.Add(time.Hour)) {
		t.Error("a full set flagged a new address")
	}
	s.Flag("192.0.2.2", start.Add(2*time.Hour))
	if !s.Flagged("192.0.2.2", start.Add(TTL+time.Hour)) {
		t.Error("a full set did not renew an address it holds")
	}
	s.Flag("192.0.2.3", start.Add(TTL))
	if len(s.until) != 2 || !s.Flagged("192.0.2.3", start.Add(TTL)) {
		t.Errorf("after the sweep: %d addresses, want 2 with the new one flagged", len(s.until))
	}
}
