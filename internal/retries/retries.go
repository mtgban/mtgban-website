// Package retries remembers, for a while, the searches a client failed the
// browser check on, so the same search opened next from another address is
// known for a retry.
package retries

import (
	"hash/maphash"
	"sync"
	"time"
)

// TTL is how long a failed search is remembered.
const TTL = 24 * time.Hour

// settle is how long a browser is given to pass the check before it counts
// as failed.
const settle = 2 * time.Second

// sweepEvery is how often the expired searches are dropped, at most.
const sweepEvery = time.Hour

// maxFailed bounds the set: past it, a new search is not remembered until a
// sweep frees room.
var maxFailed = 1 << 19

// failure is who failed a search last, and when.
type failure struct {
	addr uint64
	at   int64 // Unix nanoseconds
}

// Set holds the failed searches, as hashes; its zero value is empty and ready.
type Set struct {
	mu        sync.Mutex
	seed      maphash.Seed
	failed    map[uint64]failure
	lastSweep time.Time
}

// Fail remembers that addr was given the browser check on search, which
// stands as failed unless Pass follows.
func (s *Set) Fail(search, addr string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed == nil {
		s.seed = maphash.MakeSeed()
		s.failed = map[uint64]failure{}
	}
	if now.Sub(s.lastSweep) >= sweepEvery {
		oldest := now.Add(-TTL).UnixNano()
		for key, f := range s.failed {
			if f.at < oldest {
				delete(s.failed, key)
			}
		}
		s.lastSweep = now
	}
	key := maphash.String(s.seed, search)
	_, found := s.failed[key]
	if !found && len(s.failed) >= maxFailed {
		return
	}
	s.failed[key] = failure{addr: maphash.String(s.seed, addr), at: now.UnixNano()}
}

// Pass forgets search if addr is who failed it last: it has passed since.
func (s *Set) Pass(search, addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failed) == 0 {
		return
	}
	key := maphash.String(s.seed, search)
	f, found := s.failed[key]
	if found && f.addr == maphash.String(s.seed, addr) {
		delete(s.failed, key)
	}
}

// Retry says another address than addr failed search in the last TTL.
func (s *Set) Retry(search, addr string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failed) == 0 {
		return false
	}
	f, found := s.failed[maphash.String(s.seed, search)]
	if !found || f.addr == maphash.String(s.seed, addr) {
		return false
	}
	age := now.Sub(time.Unix(0, f.at))
	return age >= settle && age < TTL
}
