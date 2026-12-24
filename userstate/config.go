package userstate

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/mtgban/mtgban-website/timeseries"

	// registers the postgres driver database/sql opens by name
	_ "github.com/lib/pq"
)

// SQLConfig reuses the timeseries shape so user_state_config matches sql_config.
type SQLConfig = timeseries.SQLConfig

// HashEmail returns the hex sha256 of the lowercased email (the table PK).
func HashEmail(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(sum[:])
}

// Client wraps a Postgres connection pool for the user_state table.
type Client struct {
	db *sql.DB
}

// NewClient opens a pool, applies pool caps, pings, and ensures the schema.
func NewClient(cfg SQLConfig) (*Client, error) {
	db, err := sql.Open("postgres", cfg.DSN())
	if err != nil {
		return nil, fmt.Errorf("userstate: open: %w", err)
	}

	// Small pool under the server's cap, shared with alerts (its API and
	// evaluator); the default 5 covers user_state's PK reads and both.
	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 5
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = 2
	}
	lifetime := time.Duration(cfg.ConnMaxLifetimeSeconds) * time.Second
	if lifetime <= 0 {
		lifetime = 30 * time.Minute
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(lifetime)

	if err := db.Ping(); err != nil {
		if closeErr := db.Close(); closeErr != nil {
			return nil, fmt.Errorf("userstate: ping: %w, close: %w", err, closeErr)
		}
		return nil, fmt.Errorf("userstate: ping: %w", err)
	}

	if _, err := db.Exec(createTableSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("userstate: ensure schema: %w", err)
	}
	// ALTER needs ownership even when the column exists, so look first.
	var one int
	err = db.QueryRow(backpackColumnSQL).Scan(&one)
	switch {
	case err == sql.ErrNoRows:
		if _, err := db.Exec(addBackpackSQL); err != nil {
			db.Close()
			return nil, fmt.Errorf("userstate: the backpack column is missing and could not be added (run the ALTER in userstate/schema.go as the table owner): %w", err)
		}
	case err != nil:
		db.Close()
		return nil, fmt.Errorf("userstate: ensure schema: %w", err)
	}

	// Non-fatal: a role that cannot create this table keeps sync and
	// loses only upload sharing, whose insert then fails.
	if _, err := db.Exec(createUploadSharesSQL); err != nil {
		log.Println("userstate: upload shares unavailable:", err)
	}
	// Non-fatal for the same reason: losing this table loses only
	// Patreon session renewal.
	_, err = db.Exec(createPatreonSessionsSQL)
	if err != nil {
		log.Println("userstate: patreon sessions unavailable:", err)
	}
	// Non-fatal too: losing this table loses only Log out everywhere.
	_, err = db.Exec(createEndedLoginsSQL)
	if err != nil {
		log.Println("userstate: ending logins unavailable:", err)
	}

	// Non-fatal too: losing this table loses only favorites share links.
	if _, err := db.Exec(createSharesSQL); err != nil {
		log.Println("userstate: favorites shares unavailable:", err)
	}

	// Non-fatal too: losing these loses only the backpack history.
	_, err = db.Exec(createBackpackHistorySQL)
	if err != nil {
		log.Println("userstate: backpack history unavailable:", err)
	} else {
		err = db.QueryRow(backpackHistoryTriggerExistsSQL).Scan(&one)
		if err == sql.ErrNoRows {
			_, err = db.Exec(backpackHistoryTriggerSQL)
		}
		if err != nil {
			log.Println("userstate: backpack history not kept (run backpackHistoryTriggerSQL in userstate/schema.go as the user_state owner):", err)
		}
	}

	// Non-fatal too: losing these tables loses only invite links.
	if _, err := db.Exec(createInvitesSQL); err != nil {
		log.Println("userstate: invites unavailable:", err)
	}

	return &Client{db: db}, nil
}

// DB returns the underlying pool, for packages sharing it (e.g. alerts).
func (c *Client) DB() *sql.DB {
	return c.db
}

// Close shuts down the connection pool.
func (c *Client) Close() error {
	if c.db != nil {
		return c.db.Close()
	}
	return nil
}
