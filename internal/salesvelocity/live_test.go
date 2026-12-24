package salesvelocity

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	_ "github.com/mtgban/go-mtgban/matcher/games"
	"github.com/mtgban/mtgban-website/timeseries"
)

// TestSalesVelocityLive times the sales velocity load on the newspaper and
// prints the tables docs/search-sales-velocity.md quotes. Read-only, and
// skipped unless asked for. The test runs in this directory, so the config is an
// absolute path, or the repo's config.json by default:
//
//	NEWSPAPER_LIVE=1 NEWSPAPER_LIVE_CONFIG=<absolute path> go test ./internal/salesvelocity -run TestSalesVelocityLive -v
func TestSalesVelocityLive(t *testing.T) {
	b, db := liveNewspaper(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	const game = "Magic: The Gathering"

	start := time.Now()
	var newest time.Time
	err := db.QueryRowContext(ctx, DayQuery, game, Window).Scan(&newest)
	if err != nil {
		t.Fatal(err)
	}
	dayTook := time.Since(start)
	err = db.QueryRowContext(ctx, GlobalDayQuery, Window).Scan(&newest)
	if err != nil {
		t.Fatal(err)
	}
	day := lastCompleteSaleDay(newest)
	t.Logf("the window ends on %s", day.Format(time.DateOnly))

	// Timed apart, not through readSales (which wraps both in one
	// transaction), so the window and last-sale queries get their own row.
	start = time.Now()
	rows, err := readSalesRows(ctx, db, game, day)
	if err != nil {
		t.Fatal(err)
	}
	rowsTook := time.Since(start)

	start = time.Now()
	last, err := readLastRows(ctx, db, game, day)
	if err != nil {
		t.Fatal(err)
	}
	lastTook := time.Since(start)

	start = time.Now()
	orders, err := readOrderRows(ctx, db, game)
	orderCount := fmt.Sprint(len(orders))
	if ordersUnavailable(err) != "" {
		orderCount = "n/a"
	} else if err != nil {
		t.Fatal(err)
	}
	ordersTook := time.Since(start)

	match := CardMatcher(b)
	start = time.Now()
	cards, unmatched := build(rows, last, orders, match)
	countFromFirstSale(cards, day)
	bands := grade(cards)
	buildTook := time.Since(start)
	if len(cards) == 0 {
		t.Fatal("no cards matched")
	}

	// readLastRows already scopes to this game; re-derive the same set from
	// tcgplayerproductinfomodel as an independent check that it did.
	products, err := db.QueryContext(ctx, `SELECT DISTINCT product_id FROM tcgplayerproductinfomodel WHERE game_name = $1`, game)
	if err != nil {
		t.Fatal(err)
	}
	inGame := map[int64]bool{}
	for products.Next() {
		var id int64
		err := products.Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		inGame[id] = true
	}
	err = products.Err()
	products.Close()
	if err != nil {
		t.Fatal(err)
	}
	gamePairs, gameUnmatched := 0, 0
	for _, row := range last {
		if !inGame[row.ProductID] {
			continue
		}
		gamePairs++
		if match(row.ProductID, row.Variant) == "" {
			gameUnmatched++
		}
	}

	zero := 0
	for _, v := range cards {
		if v.Copies == 0 {
			zero++
		}
	}

	fmt.Print("| query | ms | rows |\n|---|---:|---:|\n")
	fmt.Printf("| newest sale day | %d | 1 |\n", dayTook.Milliseconds())
	fmt.Printf("| %d-day window | %d | %d |\n", Window, rowsTook.Milliseconds(), len(rows))
	fmt.Printf("| last sale over %d days | %d | %d |\n", lookback, lastTook.Milliseconds(), len(last))
	fmt.Printf("| last orders | %d | %s |\n", ordersTook.Milliseconds(), orderCount)
	fmt.Printf("| match and build (cards) | %d | %d |\n\n", buildTook.Milliseconds(), len(cards))
	fmt.Print("| entries | with a price | zero | unmatched pairs | this game's pairs unmatched |\n|---:|---:|---:|---:|---:|\n")
	fmt.Printf("| %d | %d | %d | %d | %d of %d |\n\n", len(cards), pricedCount(cards), zero, unmatched, gameUnmatched, gamePairs)

	printBands(cards, bands)

	printRising(cards)
}

// TestManaPoolVelocityLive is TestSalesVelocityLive for Mana Pool's sales,
// with the heap a load holds.
func TestManaPoolVelocityLive(t *testing.T) {
	b, db := liveNewspaper(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	var day, finished time.Time
	err := db.QueryRowContext(ctx, ManaPoolRunQuery).Scan(&day, &finished)
	if err != nil {
		t.Fatal(err)
	}
	day = asUTC(day)
	t.Logf("the window ends on %s", day.Format(time.DateOnly))

	start := time.Now()
	catalog, err := readManaPoolCatalog(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	catalogTook := time.Since(start)
	start = time.Now()
	sold, err := readManaPoolSold(ctx, db, day)
	if err != nil {
		t.Fatal(err)
	}
	soldTook := time.Since(start)

	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	m := newManaPoolMatcher(b)
	before := heap()
	start = time.Now()
	cards, unmatched := buildManaPoolSales(catalog, sold, day, m)
	countFromFirstSale(cards, day)
	bands := grade(cards)
	buildTook := time.Since(start)
	held := heap() - before
	runtime.KeepAlive(sold)
	runtime.KeepAlive(b)

	zero, short := 0, 0
	for _, v := range cards {
		if v.Copies == 0 {
			zero++
		}
		if v.Span > 0 {
			short++
		}
	}
	unrated := 0
	for _, listing := range catalog {
		if !listing.rated(day) {
			unrated++
		}
	}

	fmt.Print("| query | ms | rows |\n|---|---:|---:|\n")
	fmt.Printf("| products | %d | %d |\n", catalogTook.Milliseconds(), len(catalog))
	fmt.Printf("| sales over %d days | %d | %d |\n", lookback, soldTook.Milliseconds(), len(sold))
	fmt.Printf("| match and build (cards) | %d | %d |\n\n", buildTook.Milliseconds(), len(cards))
	fmt.Print("| entries | zero | on fewer days | unmatched pairs | products with too few days | heap |\n|---:|---:|---:|---:|---:|---:|\n")
	fmt.Printf("| %d | %d | %d | %d | %d | %.1f MB |\n\n", len(cards), zero, short, unmatched, unrated, float64(held)/1e6)
	printBands(cards, bands)
	printRising(cards)
	runtime.KeepAlive(cards)
}

// printBands prints each band's cards with a sale in the window, and the
// slowest rate of each pace.
func printBands(cards map[string]*Sales, bands []Band) {
	counts := make([]int, len(bands))
	from := make([][PaceFastest + 1]float64, len(bands))
	for _, v := range cards {
		if v.Copies == 0 {
			continue
		}
		counts[v.Band]++
		rate := v.PerDay(Window)
		low := &from[v.Band][v.Pace]
		if *low == 0 || rate < *low {
			*low = rate
		}
	}
	fmt.Print("| band | cards | fastest from | fast from | steady from |\n|---|---:|---:|---:|---:|\n")
	for i, band := range bands {
		fmt.Printf("| %s | %d | %.2f | %.2f | %.2f |\n", cmp.Or(band.String(), "all"), counts[i],
			from[i][PaceFastest], from[i][PaceFast], from[i][PaceSteady])
	}
}

// printRising prints the cards rising, against those chance alone would flag
// were each card's orders spread evenly over the week and the days before it.
func printRising(cards map[string]*Sales) {
	fmt.Print("\n| orders in the window | cards | rising | by chance |\n|---|---:|---:|---:|\n")
	for _, quiet := range []bool{false, true} {
		eligible, rising, chance := 0, 0, 0.0
		for _, v := range cards {
			if v.Span > 0 || v.Orders < trendMinOrders || v.Orders < trendBusyOrders != quiet || v.UsualOrders == 0 {
				continue
			}
			eligible++
			if v.Rising() > 0 {
				rising++
			}
			chance += risingByChance(*v)
		}
		band := fmt.Sprintf("%d or more", trendBusyOrders)
		if quiet {
			band = fmt.Sprintf("%d to %d", trendMinOrders, trendBusyOrders-1)
		}
		fmt.Printf("| %s | %d | %d (%.1f%%) | %.0f (%.1f%%) |\n", band, eligible, rising, 100*float64(rising)/float64(eligible),
			chance, 100*chance/float64(eligible))
	}
}

// risingByChance is the odds v's orders, spread evenly, leave enough of them in
// the last TrendDays to read as rising.
func risingByChance(v Sales) float64 {
	all := v.RecentOrders + v.UsualOrders
	n := float64(all)
	p := TrendDays / float64(TrendDays+v.usualDays())
	odds := 0.0
	for k := range all {
		v.RecentOrders, v.UsualOrders = k, all-k
		if v.Rising() == 0 {
			continue
		}
		lnN, _ := math.Lgamma(n + 1)
		lnK, _ := math.Lgamma(float64(k) + 1)
		lnNK, _ := math.Lgamma(n - float64(k) + 1)
		odds += math.Exp(lnN - lnK - lnNK + float64(k)*math.Log(p) + (n-float64(k))*math.Log(1-p))
	}
	return odds
}

// liveNewspaper opens the Magic datastore and a read-only connection to the
// newspaper the config names, skipping unless NEWSPAPER_LIVE is set.
func liveNewspaper(t *testing.T) (*matcher.Backend, *sql.DB) {
	t.Helper()
	return liveNewspaperFor(t, matcher.GameMagic, "../../allprintings5.json")
}

// liveNewspaperFor is liveNewspaper for game's datastore at datastorePath.
func liveNewspaperFor(t *testing.T, game matcher.Game, datastorePath string) (*matcher.Backend, *sql.DB) {
	t.Helper()
	if os.Getenv("NEWSPAPER_LIVE") != "1" {
		t.Skip("NEWSPAPER_LIVE not set; skipping the live newspaper test")
	}
	datastore, err := os.Open(datastorePath)
	if err != nil {
		t.Skip("no local datastore: ", err)
	}
	defer datastore.Close()
	b, err := matcher.Open(game, datastore)
	if err != nil {
		t.Fatal(err)
	}

	path := cmp.Or(os.Getenv("NEWSPAPER_LIVE_CONFIG"), "../../config.json")
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var cfg struct {
		SQLConfig *timeseries.SQLConfig `json:"new_newspaper_sql_config"`
	}
	err = json.Unmarshal(blob, &cfg)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if cfg.SQLConfig == nil {
		t.Fatalf("%s has no new_newspaper_sql_config", path)
	}
	db, err := cfg.SQLConfig.OpenDB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	// One connection, so the read-only setting covers every query below.
	db.SetMaxOpenConns(1)
	_, err = db.Exec("SET default_transaction_read_only = on")
	if err != nil {
		t.Fatal(err)
	}
	return b, db
}
