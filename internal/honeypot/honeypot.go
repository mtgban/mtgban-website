// Package honeypot remembers, for a while, the addresses that followed a
// link no reader can see, so the pages a scraper is after can refuse them.
package honeypot

import (
	"sync"
	"time"
)

// TTL is how long an address stays flagged after it last followed the link.
const TTL = 24 * time.Hour

// maxFlagged bounds the set: past it, a new address is not flagged until a
// sweep frees room.
var maxFlagged = 1 << 20

// Set holds the flagged addresses; its zero value is empty and ready.
type Set struct {
	mu        sync.RWMutex
	until     map[string]time.Time
	lastSweep time.Time
}

// Flag marks addr as flagged until TTL after now, dropping the expired
// addresses at most once a TTL.
func (s *Set) Flag(addr string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.until == nil {
		s.until = map[string]time.Time{}
	}
	if now.Sub(s.lastSweep) >= TTL {
		for a, t := range s.until {
			if !now.Before(t) {
				delete(s.until, a)
			}
		}
		s.lastSweep = now
	}
	_, found := s.until[addr]
	if !found && len(s.until) >= maxFlagged {
		return
	}
	s.until[addr] = now.Add(TTL)
}

// Flagged says addr is flagged at now.
func (s *Set) Flagged(addr string, now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, found := s.until[addr]
	return found && now.Before(t)
}
