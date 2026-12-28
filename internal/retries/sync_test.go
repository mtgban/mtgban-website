package retries

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/observability"
)

// fakeStore keeps one instance's rows as the table does.
type fakeStore struct {
	rows map[int64]observability.FailedSearch
	err  error
	// during runs once the batch is written, before it is answered.
	during func()
}

func (f *fakeStore) SyncFailedSearches(_ context.Context, _ string, sync observability.FailedSearchSync) ([]observability.FailedSearch, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.rows == nil {
		f.rows = map[int64]observability.FailedSearch{}
	}
	for _, key := range sync.Drop {
		delete(f.rows, key)
	}
	for _, row := range sync.Save {
		if f.rows[row.Search].At.Before(row.At) {
			f.rows[row.Search] = row
		}
	}
	var out []observability.FailedSearch
	for key, row := range f.rows {
		if row.At.Before(sync.Expired) {
			delete(f.rows, key)
		} else if !row.At.Before(sync.Since) {
			out = append(out, row)
		}
	}
	if f.during != nil {
		f.during()
	}
	return out, nil
}

// The next process knows the failures the last one saved, and only those that
// still stand.
func TestSyncRestart(t *testing.T) {
	failedAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	sync := func(t *testing.T, s *Set, store Store, now time.Time) {
		t.Helper()
		_, err := s.Sync(context.Background(), store, "magic", now)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name   string
		before func(t *testing.T, s *Set, store *fakeStore) // what the last process did after the failure
		secret string                                       // the next process's, if another
		addr   string                                       // who opens the search next
		after  time.Duration                                // how long after the failure the next process starts
		want   bool
	}{
		{name: "saved", before: func(t *testing.T, s *Set, store *fakeStore) {
			sync(t, s, store, failedAt.Add(time.Minute))
		}, addr: "2", after: time.Hour, want: true},
		{name: "the address that failed", before: func(t *testing.T, s *Set, store *fakeStore) {
			sync(t, s, store, failedAt.Add(time.Minute))
		}, addr: "1", after: time.Hour},
		{name: "a day on", before: func(t *testing.T, s *Set, store *fakeStore) {
			sync(t, s, store, failedAt.Add(time.Minute))
		}, addr: "2", after: TTL + time.Second},
		{name: "another secret", before: func(t *testing.T, s *Set, store *fakeStore) {
			sync(t, s, store, failedAt.Add(time.Minute))
		}, secret: "other", addr: "2", after: time.Hour},
		{name: "never synced", before: func(*testing.T, *Set, *fakeStore) {}, addr: "2", after: time.Hour},
		{name: "synced only before it had time to pass", before: func(t *testing.T, s *Set, store *fakeStore) {
			sync(t, s, store, failedAt.Add(settle-time.Millisecond))
		}, addr: "2", after: time.Hour},
		{name: "synced before it had time to pass and after", before: func(t *testing.T, s *Set, store *fakeStore) {
			sync(t, s, store, failedAt.Add(settle-time.Millisecond))
			sync(t, s, store, failedAt.Add(time.Minute))
		}, addr: "2", after: time.Hour, want: true},
		{name: "passed before the sync", before: func(t *testing.T, s *Set, store *fakeStore) {
			s.Pass("a", "1")
			sync(t, s, store, failedAt.Add(time.Minute))
		}, addr: "2", after: time.Hour},
		{name: "passed once saved", before: func(t *testing.T, s *Set, store *fakeStore) {
			sync(t, s, store, failedAt.Add(time.Minute))
			s.Pass("a", "1")
			sync(t, s, store, failedAt.Add(2*time.Minute))
		}, addr: "2", after: time.Hour},
		{name: "passed while it was being saved", before: func(t *testing.T, s *Set, store *fakeStore) {
			store.during = func() { s.Pass("a", "1") }
			sync(t, s, store, failedAt.Add(time.Minute))
			store.during = nil
			if s.Retry("a", "2", failedAt.Add(time.Minute)) {
				t.Error("the row read back undid the pass")
			}
			sync(t, s, store, failedAt.Add(2*time.Minute))
		}, addr: "2", after: time.Hour},
		{name: "saved at the second try", before: func(t *testing.T, s *Set, store *fakeStore) {
			store.err = errors.New("down")
			_, err := s.Sync(context.Background(), store, "magic", failedAt.Add(time.Minute))
			if err == nil {
				t.Error("the store's error is lost")
			}
			store.err = nil
			sync(t, s, store, failedAt.Add(2*time.Minute))
		}, addr: "2", after: time.Hour, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var store fakeStore
			last := Set{Secret: []byte("secret")}
			last.Fail("a", "1", failedAt)
			tc.before(t, &last, &store)

			next := Set{Secret: []byte("secret")}
			if tc.secret != "" {
				next.Secret = []byte(tc.secret)
			}
			now := failedAt.Add(tc.after)
			sync(t, &next, &store, now)
			got := next.Retry("a", tc.addr, now)
			if got != tc.want {
				t.Errorf("retry %v, want %v", got, tc.want)
			}
		})
	}
}

// While a deploy runs two processes, the new one learns what the old one was
// still told after the new one first read the store.
func TestSyncBetweenProcesses(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ctx := context.Background()
	var store fakeStore
	var before, after Set
	_, err := after.Sync(ctx, &store, "magic", start)
	if err != nil {
		t.Fatal(err)
	}
	before.Fail("a", "1", start.Add(time.Second))
	for i, s := range []*Set{&before, &after} {
		_, err = s.Sync(ctx, &store, "magic", start.Add(time.Minute+time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
	}
	if !after.Retry("a", "2", start.Add(2*time.Minute)) {
		t.Error("the new process does not know the old one's failure")
	}
}

// With no store, what waits to be saved goes with the searches it is about.
func TestUnsavedBound(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var s Set
	s.Fail("a", "1", now)
	s.Fail("b", "1", now.Add(TTL+time.Second))
	if len(s.unsaved) != 1 {
		t.Errorf("%d changes wait after a sweep, want the new one alone", len(s.unsaved))
	}
}
