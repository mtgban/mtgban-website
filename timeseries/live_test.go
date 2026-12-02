package timeseries

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// liveConfig reads the live tests' database from the environment and skips
// the test when none is named, so an ordinary `go test` never touches one.
//
// TIMESERIES_TEST=1 with TIMESERIES_TEST_HOST names a server on which the
// tests make a database of their own, load db_migration's base schema into
// it, and drop it when they end; CI runs them this way. TCGLIVE_* names an
// existing database instead, used as it is:
//
//	TCGLIVE_HOST=... TCGLIVE_PORT=5432 TCGLIVE_USER=... TCGLIVE_PASSWORD=... \
//	TCGLIVE_DBNAME=card_prices TCGLIVE_SSLMODE=require \
//	go test ./timeseries/ -run Live -v
//
// Cases that create or drop partitions run only on a scratch database: the
// tests' own, or one TCGLIVE_SCRATCH=1 marks as such.
func liveConfig(t *testing.T) SQLConfig {
	t.Helper()
	if os.Getenv("TIMESERIES_TEST") == "1" {
		return scratchConfig(t)
	}
	host := os.Getenv("TCGLIVE_HOST")
	if host == "" {
		t.Skip("neither TIMESERIES_TEST nor TCGLIVE_HOST set; skipping live DB integration test")
	}
	port, _ := strconv.Atoi(os.Getenv("TCGLIVE_PORT"))
	if port == 0 {
		port = 5432
	}
	return SQLConfig{
		Host:     host,
		Port:     port,
		User:     os.Getenv("TCGLIVE_USER"),
		Password: os.Getenv("TCGLIVE_PASSWORD"),
		DBName:   os.Getenv("TCGLIVE_DBNAME"),
		SSLMode:  os.Getenv("TCGLIVE_SSLMODE"),
	}
}

// liveScratch reports whether the live tests may create and drop partitions.
func liveScratch() bool {
	return os.Getenv("TIMESERIES_TEST") == "1" || os.Getenv("TCGLIVE_SCRATCH") == "1"
}

// scratchDB is the database the tests made for themselves, once per run.
var scratchDB struct {
	once   sync.Once
	server SQLConfig
	config SQLConfig
	err    error
}

// scratchConfig makes the tests' own database on the TIMESERIES_TEST_HOST
// server and loads the base schema, the provider seed and the indexes into
// it: what db_migration/README.md lists for a fresh database.
func scratchConfig(t *testing.T) SQLConfig {
	t.Helper()
	scratchDB.once.Do(func() {
		host := os.Getenv("TIMESERIES_TEST_HOST")
		if host == "" {
			scratchDB.err = fmt.Errorf("TIMESERIES_TEST_HOST is not set")
			return
		}
		port, _ := strconv.Atoi(os.Getenv("TIMESERIES_TEST_PORT"))
		if port == 0 {
			port = 5432
		}
		scratchDB.server = SQLConfig{
			Host:     host,
			Port:     port,
			User:     os.Getenv("TIMESERIES_TEST_USER"),
			Password: os.Getenv("TIMESERIES_TEST_PASSWORD"),
			DBName:   "postgres",
			SSLMode:  "disable",
		}
		scratchDB.config = scratchDB.server
		scratchDB.config.DBName = fmt.Sprintf("timeseries_test_%d", os.Getpid())
		scratchDB.err = createScratchDatabase(scratchDB.server, scratchDB.config)
	})
	if scratchDB.err != nil {
		t.Fatalf("scratch database: %v", scratchDB.err)
	}
	return scratchDB.config
}

// createScratchDatabase makes config's database on server and loads the
// schema files into it.
func createScratchDatabase(server, config SQLConfig) error {
	admin, err := server.OpenDB()
	if err != nil {
		return err
	}
	defer admin.Close()
	_, err = admin.Exec(`DROP DATABASE IF EXISTS ` + config.DBName)
	if err != nil {
		return err
	}
	_, err = admin.Exec(`CREATE DATABASE ` + config.DBName)
	if err != nil {
		return err
	}

	db, err := config.OpenDB()
	if err != nil {
		return err
	}
	defer db.Close()
	for _, name := range []string{"01_schema.sql", "02_seed_providers.sql", "05_indexes.sql"} {
		raw, err := os.ReadFile("../db_migration/" + name)
		if err != nil {
			return err
		}
		for _, stmt := range sqlStatements(string(raw)) {
			// Postgres 17 refuses a NOT VALID foreign key on a partitioned
			// table, and no test reads the ban_id one.
			if strings.Contains(stmt, "NOT VALID") {
				continue
			}
			_, err = db.Exec(stmt)
			if err != nil {
				return fmt.Errorf("%s: %w\n%s", name, err, stmt)
			}
		}
	}
	return nil
}

// dropScratchDatabase drops the tests' own database, if they made one.
func dropScratchDatabase() {
	if scratchDB.config.DBName == "" || scratchDB.err != nil {
		return
	}
	admin, err := scratchDB.server.OpenDB()
	if err != nil {
		return
	}
	defer admin.Close()
	_, _ = admin.Exec(`DROP DATABASE IF EXISTS ` + scratchDB.config.DBName + ` WITH (FORCE)`)
}

// sqlStatements splits a psql script into its statements, leaving out
// psql's own backslash commands and the comments, and keeping a quoted
// string or a dollar-quoted body whole.
func sqlStatements(script string) []string {
	var out []string
	var stmt strings.Builder
	flush := func() {
		if s := strings.TrimSpace(stmt.String()); s != "" {
			out = append(out, s)
		}
		stmt.Reset()
	}
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), `\`) {
			continue
		}
		stmt.WriteString(line + "\n")
	}
	body := stmt.String()
	stmt.Reset()
	quote := ""
	for i := 0; i < len(body); i++ {
		switch {
		case quote != "":
			if strings.HasPrefix(body[i:], quote) {
				stmt.WriteString(quote)
				i += len(quote) - 1
				quote = ""
				continue
			}
		case strings.HasPrefix(body[i:], "--"):
			end := strings.IndexByte(body[i:], '\n')
			if end < 0 {
				end = len(body) - i
			}
			i += end - 1
			continue
		case strings.HasPrefix(body[i:], "$$"):
			quote = "$$"
			stmt.WriteString(quote)
			i++
			continue
		case body[i] == '\'':
			quote = "'"
		case body[i] == ';':
			flush()
			continue
		}
		stmt.WriteByte(body[i])
	}
	flush()
	return out
}

// scratchClient is a client on a scratch database, for a test that writes
// rows or changes the schema; it skips on a live archive.
func scratchClient(t *testing.T) *Client {
	t.Helper()
	cfg := liveConfig(t)
	if !liveScratch() {
		t.Skip("writes a scratch database's schema and rows; run with TIMESERIES_TEST=1")
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestMain(m *testing.M) {
	code := m.Run()
	dropScratchDatabase()
	os.Exit(code)
}
