package ebaylistings

import "time"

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
