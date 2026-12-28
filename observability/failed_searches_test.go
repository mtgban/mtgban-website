package observability

import (
	"cmp"
	"context"
	"slices"
	"testing"
	"time"
)

// Rows are kept by instance, at their latest failure, until they are dropped
// or expire.
func TestIntegrationSyncFailedSearches(t *testing.T) {
	const instance, other = "__test__failed", "__test__failed_other"
	c := testClient(t)
	t.Cleanup(func() {
		_, _ = c.db.Exec("DELETE FROM failed_searches WHERE instance IN ($1, $2)", instance, other)
	})
	now := time.Now().UTC().Truncate(time.Microsecond)
	day := now.Add(-24 * time.Hour)
	row := func(search, address int64, age time.Duration) FailedSearch {
		return FailedSearch{Search: search, Address: address, At: now.Add(-age)}
	}
	for _, step := range []struct {
		name, instance string
		sync           FailedSearchSync
		want           []FailedSearch
	}{
		{"an empty sync", instance, FailedSearchSync{Expired: day, Since: day}, nil},
		{"a first save", instance, FailedSearchSync{Expired: day, Since: day,
			Save: []FailedSearch{row(-1, 10, time.Hour), row(2, 20, 2*time.Hour)}},
			[]FailedSearch{row(-1, 10, time.Hour), row(2, 20, 2*time.Hour)}},
		{"another instance", other, FailedSearchSync{Expired: day, Since: day}, nil},
		{"a later failure and an earlier one", instance, FailedSearchSync{Expired: day, Since: day,
			Save: []FailedSearch{row(-1, 11, time.Minute), row(2, 21, 3*time.Hour)}},
			[]FailedSearch{row(-1, 11, time.Minute), row(2, 20, 2*time.Hour)}},
		{"only what is new", instance, FailedSearchSync{Expired: day, Since: now.Add(-5 * time.Minute)},
			[]FailedSearch{row(-1, 11, time.Minute)}},
		{"a pass", instance, FailedSearchSync{Expired: day, Since: day, Drop: []int64{-1, 99}},
			[]FailedSearch{row(2, 20, 2*time.Hour)}},
		{"expired", instance, FailedSearchSync{Expired: now.Add(-time.Hour), Since: day}, nil},
	} {
		got, err := c.SyncFailedSearches(context.Background(), step.instance, step.sync)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		slices.SortFunc(got, func(a, b FailedSearch) int { return cmp.Compare(a.Search, b.Search) })
		same := slices.EqualFunc(got, step.want, func(a, b FailedSearch) bool {
			return a.Search == b.Search && a.Address == b.Address && a.At.Equal(b.At)
		})
		if !same {
			t.Errorf("%s: read %v, want %v", step.name, got, step.want)
		}
	}
}
