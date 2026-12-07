package ebaylistings

import (
	"slices"
	"time"
)

// Known splits live into the games kept, which are in games (those this build
// has a marketplace reading for), and the games dropped, in the order given.
// Names match exactly, and a name listed twice is kept or dropped once, at its
// first place.
func Known(live []string, games []string) (kept, dropped []string) {
	seen := map[string]bool{}
	for _, g := range live {
		if seen[g] {
			continue
		}
		seen[g] = true
		if slices.Contains(games, g) {
			kept = append(kept, g)
		} else {
			dropped = append(dropped, g)
		}
	}
	return kept, dropped
}

// MaxAge is the setting's hours as a duration; zero or less means
// DefaultMaxAge, and more than MaxMaxAge is held to it.
func MaxAge(hours int) time.Duration {
	switch {
	case hours <= 0:
		return DefaultMaxAge
	case hours > int(MaxMaxAge/time.Hour):
		return MaxMaxAge
	}
	return time.Duration(hours) * time.Hour
}
