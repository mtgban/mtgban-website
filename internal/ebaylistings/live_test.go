package ebaylistings

import (
	"testing"
	"time"
)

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
