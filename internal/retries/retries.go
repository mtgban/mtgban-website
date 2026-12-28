// Package retries remembers, for a while, the searches a client failed the
// browser check on, so the same search opened next from another address is
// known for a retry.
package retries

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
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
	addr int64
	at   int64 // Unix nanoseconds
}

// Set holds the failed searches, as hashes; its zero value is empty and ready.
type Set struct {
	// Secret keys the hashes, and is set before the first use: sets that
	// share a store share it.
	Secret []byte

	mu        sync.Mutex
	failed    map[int64]failure
	lastSweep time.Time
	unsaved   map[int64]bool // changed since the last Sync
	lastSync  time.Time
}

// hash is what stands for a search or an address, here and in the store.
func (s *Set) hash(text string) int64 {
	mac := hmac.New(sha256.New, s.Secret)
	mac.Write([]byte("retries\n" + text))
	return int64(binary.BigEndian.Uint64(mac.Sum(nil)))
}

// change notes that key is to be saved or, no longer failed, dropped.
func (s *Set) change(key int64) {
	if s.unsaved == nil {
		s.unsaved = map[int64]bool{}
	}
	// With no store to sync to, nothing else empties it.
	if len(s.unsaved) < maxFailed {
		s.unsaved[key] = true
	}
}

// Fail remembers that addr was given the browser check on search, which
// stands as failed unless Pass follows.
func (s *Set) Fail(search, addr string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed == nil {
		s.failed = map[int64]failure{}
	}
	if now.Sub(s.lastSweep) >= sweepEvery {
		oldest := now.Add(-TTL).UnixNano()
		for key, f := range s.failed {
			if f.at < oldest {
				delete(s.failed, key)
				delete(s.unsaved, key)
			}
		}
		s.lastSweep = now
	}
	key := s.hash(search)
	_, found := s.failed[key]
	if !found && len(s.failed) >= maxFailed {
		return
	}
	s.failed[key] = failure{addr: s.hash(addr), at: now.UnixNano()}
	s.change(key)
}

// Pass forgets search if addr is who failed it last: it has passed since.
func (s *Set) Pass(search, addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failed) == 0 {
		return
	}
	key := s.hash(search)
	f, found := s.failed[key]
	if found && f.addr == s.hash(addr) {
		delete(s.failed, key)
		s.change(key)
	}
}

// Retry says another address than addr failed search in the last TTL.
func (s *Set) Retry(search, addr string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failed) == 0 {
		return false
	}
	f, found := s.failed[s.hash(search)]
	if !found || f.addr == s.hash(addr) {
		return false
	}
	age := now.Sub(time.Unix(0, f.at))
	return age >= settle && age < TTL
}
