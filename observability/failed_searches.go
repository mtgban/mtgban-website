package observability

import (
	"context"
	"fmt"
	"time"

	"github.com/lib/pq"
)

// FailedSearch is a search an address failed the browser check on, both as
// keyed hashes.
type FailedSearch struct {
	Search  int64
	Address int64
	At      time.Time
}

// FailedSearchSync is what SyncFailedSearches writes and reads.
type FailedSearchSync struct {
	Save    []FailedSearch
	Drop    []int64   // searches passed since they were saved
	Expired time.Time // rows from before go
	Since   time.Time // rows from then on are read back
}

// SyncFailedSearches writes an instance's changes and returns its rows, in one
// transaction. A saved search keeps its latest failure.
func (c *Client) SyncFailedSearches(ctx context.Context, instance string, sync FailedSearchSync) ([]FailedSearch, error) {
	var searches, addresses []int64
	var times []string
	for _, f := range sync.Save {
		searches = append(searches, f.Search)
		addresses = append(addresses, f.Address)
		times = append(times, f.At.UTC().Format(time.RFC3339Nano))
	}
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() // no-op after Commit
	const gone = `DELETE FROM failed_searches WHERE instance = $1 AND (at < $2 OR search = ANY($3))`
	_, err = tx.ExecContext(ctx, gone, instance, sync.Expired, pq.Array(sync.Drop))
	if err != nil {
		return nil, fmt.Errorf("observability: drop failed searches: %w", err)
	}
	const save = `INSERT INTO failed_searches (instance, search, address, at)
SELECT $1, * FROM unnest($2::bigint[], $3::bigint[], $4::timestamptz[])
ON CONFLICT (instance, search) DO UPDATE SET address = EXCLUDED.address, at = EXCLUDED.at
WHERE failed_searches.at < EXCLUDED.at`
	_, err = tx.ExecContext(ctx, save, instance, pq.Array(searches), pq.Array(addresses), pq.Array(times))
	if err != nil {
		return nil, fmt.Errorf("observability: save failed searches: %w", err)
	}
	const read = `SELECT search, address, at FROM failed_searches WHERE instance = $1 AND at >= $2`
	rows, err := tx.QueryContext(ctx, read, instance, sync.Since)
	if err != nil {
		return nil, fmt.Errorf("observability: read failed searches: %w", err)
	}
	defer rows.Close()
	var out []FailedSearch
	for rows.Next() {
		var f FailedSearch
		err = rows.Scan(&f.Search, &f.Address, &f.At)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	err = rows.Err()
	if err != nil {
		return nil, err
	}
	return out, tx.Commit()
}
