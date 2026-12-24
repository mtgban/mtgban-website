// Package addresscount counts how many client addresses each signed identity
// is used from in a window of time, to show how widely logins and API keys
// are shared. It keeps no address and no identity, only hashes of them under
// a seed made for the window and dropped with it, in memory alone. A login's
// browsers are counted the same way, a session id standing for the address.
package addresscount

import (
	"hash/maphash"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Window is how long addresses add up for: windows start at 00:00 and 12:00
// UTC, the same on every site.
const Window = 12 * time.Hour

// Steps are the counts of addresses Add reports an identity reaching. Past
// the last one, an identity's further addresses are not kept.
var Steps = []int{1, 2, 6, 11, 21, 51}

// Counter holds the current window; its zero value is empty and ready.
type Counter struct {
	mu     sync.Mutex
	window time.Time
	seed   maphash.Seed
	seen   map[uint64][]uint64 // identity to its addresses, both hashed
}

// Add notes a use of identity from address at now. When that brings the
// identity's addresses in this window to one of Steps, it returns the step
// as Label writes it, and "" otherwise, so each step is reported once.
func (c *Counter) Add(identity, address string, now time.Time) string {
	window := now.UTC().Truncate(Window)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil || window.After(c.window) {
		c.window, c.seed, c.seen = window, maphash.MakeSeed(), map[uint64][]uint64{}
	}
	who, where := maphash.String(c.seed, identity), maphash.String(c.seed, address)
	addresses := c.seen[who]
	if len(addresses) >= Steps[len(Steps)-1] || slices.Contains(addresses, where) {
		return ""
	}
	c.seen[who] = append(addresses, where)
	reached := len(addresses) + 1
	if !slices.Contains(Steps, reached) {
		return ""
	}
	return Label(reached)
}

// Label is step as it is counted: "6+" for six addresses or more.
func Label(step int) string {
	return strconv.Itoa(step) + "+"
}
