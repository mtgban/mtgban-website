package ebaylistings

import (
	"slices"
	"testing"
	"time"
)

func TestKnownDropsAGameWithoutAMarketplaceReading(t *testing.T) {
	kept, dropped := Known([]string{"Pokemon", "Nonesuch", "Lorcana"}, []string{"Lorcana", "Pokemon"})
	if !slices.Equal(kept, []string{"Pokemon", "Lorcana"}) || !slices.Equal(dropped, []string{"Nonesuch"}) {
		t.Errorf("kept %v, dropped %v", kept, dropped)
	}
	kept, dropped = Known([]string{"Pokemon", "Nonesuch", "Pokemon", "Nonesuch", "pokemon"}, []string{"Pokemon"})
	if !slices.Equal(kept, []string{"Pokemon"}) || !slices.Equal(dropped, []string{"Nonesuch", "pokemon"}) {
		t.Errorf("duplicates or case: kept %v, dropped %v", kept, dropped)
	}
	if kept, dropped := Known(nil, []string{"Pokemon"}); len(kept) != 0 || len(dropped) != 0 {
		t.Errorf("kept %v, dropped %v from nothing", kept, dropped)
	}
}

// An age above MaxMaxAge, a week, is held to it.
func TestMaxAgeClampsToAWeek(t *testing.T) {
	if MaxMaxAge != 168*time.Hour {
		t.Errorf("MaxMaxAge %v, want a week", MaxMaxAge)
	}
	for h, want := range map[int]time.Duration{168: MaxMaxAge, 169: MaxMaxAge, 100000: MaxMaxAge, 167: 167 * time.Hour} {
		if got := MaxAge(h); got != want {
			t.Errorf("MaxAge(%d) = %v, want %v", h, got, want)
		}
	}
}

func TestMaxAgeDefault(t *testing.T) {
	for _, h := range []int{0, -1} {
		if got := MaxAge(h); got != DefaultMaxAge {
			t.Errorf("MaxAge(%d) = %v, want %v", h, got, DefaultMaxAge)
		}
	}
	if got := MaxAge(6); got != 6*time.Hour {
		t.Errorf("MaxAge(6) = %v", got)
	}
}
