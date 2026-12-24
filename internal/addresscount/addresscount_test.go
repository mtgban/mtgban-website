package addresscount

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

var noon = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// addMany adds n new addresses for identity and returns the steps reported.
func addMany(c *Counter, identity string, n int, now time.Time) []string {
	var got []string
	for i := range n {
		step := c.Add(identity, fmt.Sprintf("192.0.2.%d", i), now)
		if step != "" {
			got = append(got, step)
		}
	}
	return got
}

// Each step is reported once, by the address that reaches it, and an
// identity past the last step keeps no more addresses.
func TestAddReportsEachStepOnce(t *testing.T) {
	for _, tc := range []struct {
		addresses int
		want      []string
	}{
		{1, []string{"1+"}},
		{5, []string{"1+", "2+"}},
		{10, []string{"1+", "2+", "6+"}},
		{11, []string{"1+", "2+", "6+", "11+"}},
		{200, []string{"1+", "2+", "6+", "11+", "21+", "51+"}},
	} {
		var c Counter
		got := addMany(&c, "a", tc.addresses, noon)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%d addresses: reported %v, want %v", tc.addresses, got, tc.want)
		}
		again := addMany(&c, "a", tc.addresses, noon)
		if len(again) != 0 {
			t.Errorf("%d addresses seen again: reported %v, want nothing", tc.addresses, again)
		}
		for _, kept := range c.seen {
			if len(kept) > Steps[len(Steps)-1] {
				t.Errorf("%d addresses: kept %d", tc.addresses, len(kept))
			}
		}
	}
}

// Two identities on one address count apart.
func TestIdentitiesCountApart(t *testing.T) {
	var c Counter
	for _, identity := range []string{"a", "b"} {
		got := c.Add(identity, "192.0.2.1", noon)
		if got != "1+" {
			t.Errorf("%s: reported %q, want 1+", identity, got)
		}
	}
}

// A window ends at the next 00:00 or 12:00 UTC and takes its addresses with
// it; a request timed just before the turn but added after it does not bring
// the old window back.
func TestWindowTurns(t *testing.T) {
	var c Counter
	late := noon.Add(Window - time.Second)
	for _, tc := range []struct {
		name, address string
		at            time.Time
		want          string
	}{
		{"first", "192.0.2.1", noon, "1+"},
		{"same window", "192.0.2.2", late, "2+"},
		{"next window", "192.0.2.2", noon.Add(Window), "1+"},
		{"a straggler", "192.0.2.3", late, "2+"},
		{"still the next window", "192.0.2.2", noon.Add(Window + time.Hour), ""},
	} {
		got := c.Add("a", tc.address, tc.at)
		if got != tc.want {
			t.Errorf("%s: reported %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Requests at once report each step once between them.
func TestAddAtOnce(t *testing.T) {
	var c Counter
	var wg sync.WaitGroup
	reported := make([][]string, 8)
	for i := range reported {
		wg.Go(func() { reported[i] = addMany(&c, "a", 30, noon) })
	}
	wg.Wait()
	got := slices.Concat(reported...)
	slices.Sort(got)
	want := []string{"1+", "11+", "2+", "21+", "6+"}
	if !slices.Equal(got, want) {
		t.Errorf("reported %v, want %v", got, want)
	}
}
