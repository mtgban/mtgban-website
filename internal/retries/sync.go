package retries

import (
	"context"
	"time"

	"github.com/mtgban/mtgban-website/observability"
)

// overlap is how far before the last Sync the next one reads, for what
// another process of the instance saved late.
const overlap = 5 * time.Minute

// Store keeps an instance's failed searches; *observability.Client is one.
type Store interface {
	SyncFailedSearches(ctx context.Context, instance string, sync observability.FailedSearchSync) ([]observability.FailedSearch, error)
}

// Sync saves to store what changed since the last Sync and takes from it what
// the instance's other processes saved: all of the last TTL the first time,
// which is what a restart picks up. After an error the next Sync tries again.
// It returns how many searches the set holds.
func (s *Set) Sync(ctx context.Context, store Store, instance string, now time.Time) (int, error) {
	s.mu.Lock()
	changed := s.unsaved
	s.unsaved = nil
	expired := now.Add(-TTL)
	batch := observability.FailedSearchSync{Expired: expired, Since: expired}
	if !s.lastSync.IsZero() {
		batch.Since = s.lastSync.Add(-overlap)
	}
	for key := range changed {
		f, found := s.failed[key]
		at := time.Unix(0, f.at)
		switch {
		case !found:
			batch.Drop = append(batch.Drop, key)
		case now.Sub(at) < settle:
			// It may still pass: left for the next Sync.
			s.change(key)
		default:
			batch.Save = append(batch.Save, observability.FailedSearch{Search: key, Address: f.addr, At: at})
		}
	}
	s.mu.Unlock()

	saved, err := store.SyncFailedSearches(ctx, instance, batch)

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		for key := range changed {
			s.change(key)
		}
		return len(s.failed), err
	}
	if s.failed == nil {
		s.failed = map[int64]failure{}
	}
	for _, row := range saved {
		f, found := s.failed[row.Search]
		// What changed here meanwhile is newer than the row.
		if s.unsaved[row.Search] || found && f.at >= row.At.UnixNano() || !found && len(s.failed) >= maxFailed {
			continue
		}
		s.failed[row.Search] = failure{addr: row.Address, at: row.At.UnixNano()}
	}
	s.lastSync = now
	return len(s.failed), nil
}
