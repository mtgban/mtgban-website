package salesvelocity

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"weak"

	"github.com/lib/pq"
	"github.com/mtgban/go-mtgban/matcher"
)

// The grade of an auction sale is the verdict's before the house's field: on a
// grade_mismatch the verdict holds the title's grade (the slab's), the house's
// field the converted one.
func TestAuctionGradedQueryTakesTheVerdictsGradeFirst(t *testing.T) {
	for name, query := range map[string]string{"column": auctionGradedQuery, "filter": auctionGradedAnyQuery} {
		if !strings.Contains(query, "coalesce(m.grade, s.grade)") || strings.Contains(query, "coalesce(s.grade, m.grade)") {
			t.Errorf("%s: the grade is not the verdict's first", name)
		}
	}
}

func TestGradedStoreReloadsOnlyWhenStale(t *testing.T) {
	var s GradedStore
	b := &matcher.Backend{}
	snap := &GradedSnapshot{Loaded: gradedNow, Backend: weak.Make(b)}
	s.Publish(snap)
	// Fresh and on the same backend: no query, so a nil database is fine.
	result, problem := s.Load(context.Background(), nil, b, "Pokemon", nil, gradedNow.Add(GradedReload-time.Minute))
	if result != "" || problem != "" || s.Snapshot() != snap {
		t.Errorf("a fresh load read again: %q, %q", result, problem)
	}
	runtime.KeepAlive(b)
}

// TestGradedStoreReloadsWhenLiveChanges reads again, however fresh the last
// load, once the houses live differ from those it was read with, so turning
// auction_sales_live on or off shows at the next run; the same houses in
// another order are no change.
func TestGradedStoreReloadsWhenLiveChanges(t *testing.T) {
	var s GradedStore
	b := &matcher.Backend{}
	s.Publish(&GradedSnapshot{Loaded: gradedNow, Backend: weak.Make(b)})
	db := &gradedDB{answer: func(query string) (driver.Rows, error) { return exists(false), nil }}
	sqlDB := sql.OpenDB(db)
	defer sqlDB.Close()
	soon := gradedNow.Add(time.Minute)

	result, _ := s.Load(context.Background(), sqlDB, b, "Pokemon", []string{"fanatics", "goldin"}, soon)
	if len(db.seen) == 0 {
		t.Fatal("did not read again with a house turned live")
	}
	// With no sale read, the result still gives each live house's newest.
	if result != "newest matched sale: fanatics none, goldin none" {
		t.Errorf("result %q for a read of nothing, want each live house's newest sale", result)
	}
	if got := s.Snapshot().Live; !slices.Equal(got, []string{"fanatics", "goldin"}) {
		t.Errorf("snapshot read with %q, want fanatics and goldin", got)
	}

	db.seen = nil
	s.Load(context.Background(), sqlDB, b, "Pokemon", []string{"goldin", "fanatics"}, soon)
	if len(db.seen) != 0 {
		t.Errorf("read again for the same houses in another order: %q", db.seen)
	}

	s.Load(context.Background(), sqlDB, b, "Pokemon", nil, soon)
	if len(db.seen) == 0 || len(s.Snapshot().Live) != 0 {
		t.Errorf("did not read again with the houses turned off: %d reads, live %q", len(db.seen), s.Snapshot().Live)
	}
	runtime.KeepAlive(b)
}

// TestGradedQueries keeps each existence check to its full read's game, date
// and filters: a check bound wider would load a game with nothing to show, one
// bound narrower would skip a game with sales.
func TestGradedQueries(t *testing.T) {
	auctionParts := []string{
		"FROM auctionsalemodel s JOIN auctionmatchmodel m ON m.kind = 'sale' AND m.source = s.source AND m.item_id = s.sale_id",
		"s.game = $1", "s.sold_at >= $2", "m.status = 'matched'", "s.removed_at IS NULL",
		"s.payment_status IS DISTINCT FROM 'unpaid'", "coalesce(m.grade, s.grade) IS NOT NULL",
		"s.source = ANY($3)",
		// Filed under a product and printing, priced in the dollars the page
		// prints, and judged since the sale last changed: the matcher
		// re-matches a sale changed after its verdict on its next run.
		"m.tcgplayer_product_id IS NOT NULL", "m.printing IS NOT NULL", "s.currency = 'USD'",
		// A NULL price would fail the scan, and with it every house's read.
		"s.price IS NOT NULL",
		"m.matched_at >= s.updated_at",
	}
	for name, c := range map[string]struct {
		query string
		parts []string
	}{
		"any":         {GradedAnyQuery, []string{"SELECT EXISTS", "i.game_name = $1", "g.sold_at >= $2", "g.source <> ALL($3)"}},
		"full":        {GradedQuery, []string{"WHERE game_name = $1", "g.sold_at >= $2", "g.source <> ALL($3)"}},
		"auction any": {auctionGradedAnyQuery, append([]string{"SELECT EXISTS"}, auctionParts...)},
		"auction":     {auctionGradedQuery, auctionParts},
	} {
		for _, part := range c.parts {
			if !strings.Contains(c.query, part) {
				t.Errorf("%s: missing %q", name, part)
			}
		}
	}

	// The auction read's columns in the order scanGraded reads both reads'.
	columns := []string{
		"m.tcgplayer_product_id", "m.printing", "'matched'", "coalesce(nullif(m.grader, ''), nullif(s.grader, ''), '')",
		"coalesce(m.grade, s.grade)", "coalesce(CASE WHEN m.grade IS NULL OR m.grade = s.grade THEN nullif(s.grade_label, '') END, m.grade_label, '')", "round(s.price*100)::bigint",
		"s.sold_at", "s.source", "s.sale_id", "false", "coalesce(s.title, '')", "coalesce(s.price_basis, '')", "FROM",
	}
	at := 0
	for _, column := range columns {
		next := strings.Index(auctionGradedQuery[at:], column)
		if next < 0 {
			t.Fatalf("auction: column %q missing or out of order", column)
		}
		at += next + len(column)
	}
	if strings.Contains(auctionGradedQuery, "'default'") {
		t.Error("auction: a printing source of default, which the builder reads as a guess")
	}
}

// gradedDB is a newspaper answering each query from answer, and recording
// them and their arguments.
type gradedDB struct {
	answer func(query string) (driver.Rows, error)
	seen   []string
	args   [][]driver.Value
}

func (d *gradedDB) Connect(context.Context) (driver.Conn, error) { return gradedConn{d}, nil }

func (d *gradedDB) Driver() driver.Driver { return nil }

type gradedConn struct{ d *gradedDB }

func (c gradedConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("no prepare") }

func (c gradedConn) Close() error { return nil }

func (c gradedConn) Begin() (driver.Tx, error) { return nil, errors.New("no begin") }

func (c gradedConn) QueryContext(_ context.Context, query string, named []driver.NamedValue) (driver.Rows, error) {
	c.d.seen = append(c.d.seen, query)
	args := make([]driver.Value, len(named))
	for i, arg := range named {
		args[i] = arg.Value
	}
	c.d.args = append(c.d.args, args)
	return c.d.answer(query)
}

// gradedRows is a canned result set.
type gradedRows struct {
	cols int
	vals [][]driver.Value
}

func (r *gradedRows) Columns() []string { return make([]string, r.cols) }

func (r *gradedRows) Close() error { return nil }

func (r *gradedRows) Next(dest []driver.Value) error {
	if len(r.vals) == 0 {
		return io.EOF
	}
	copy(dest, r.vals[0])
	r.vals = r.vals[1:]
	return nil
}

func exists(found bool) *gradedRows {
	return &gradedRows{cols: 1, vals: [][]driver.Value{{found}}}
}

// rowValues is row as a read of 13 columns returns it.
func rowValues(row gradedRow, basis string) []driver.Value {
	return []driver.Value{row.ProductID, row.Printing, row.PrintingSource, row.Company, row.Grade, row.Label,
		row.Cents, row.At, row.Source, row.ListingID, row.BestOffer, row.Title, basis}
}

// TestReadGradedBothOrigins reads each origin's sales where its check finds
// some, marking ours, their hammer prices and the prices whose basis the house
// does not state; a live house with no sale of ours is no problem.
func TestReadGradedBothOrigins(t *testing.T) {
	title := "Charizard 4/102 Base Set PSA 10"
	ppt := gradedSale(1, "PSA", 10, "", 1, 50000, title)
	// Unmarked: the scan marks them from the read and its price basis.
	ours := gradedSale(1, "PSA", 10, "", 2, 60000, title)
	ours.Source, ours.PrintingSource = "fanatics", "matched"
	hammer := ours
	hammer.At, hammer.Cents, hammer.ListingID = gradedNow.AddDate(0, 0, -3), 40000, "auction-hammer"
	unknown := ours
	unknown.At, unknown.Cents, unknown.ListingID = gradedNow.AddDate(0, 0, -4), 45000, "auction-unknown"
	for _, c := range []struct {
		name       string
		ppt, ours  bool
		want       int
		wantReads  int
		wantPPT    bool
		wantOurs   bool
		wantHammer bool
	}{
		{name: "both", ppt: true, ours: true, want: 4, wantReads: 4, wantPPT: true, wantOurs: true, wantHammer: true},
		{name: "ours alone", ours: true, want: 3, wantReads: 3, wantOurs: true, wantHammer: true},
		{name: "theirs alone", ppt: true, want: 1, wantReads: 3, wantPPT: true},
		{name: "neither", wantReads: 2},
	} {
		db := &gradedDB{answer: func(query string) (driver.Rows, error) {
			switch query {
			case GradedAnyQuery:
				return exists(c.ppt), nil
			case auctionGradedAnyQuery:
				return exists(c.ours), nil
			case GradedQuery:
				return &gradedRows{cols: 13, vals: [][]driver.Value{rowValues(ppt, "")}}, nil
			case auctionGradedQuery:
				return &gradedRows{cols: 13, vals: [][]driver.Value{rowValues(ours, "with_premium"), rowValues(hammer, "hammer"), rowValues(unknown, "unknown")}}, nil
			}
			return nil, fmt.Errorf("unexpected query %q", query)
		}}
		sqlDB := sql.OpenDB(db)
		gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
		found, problem, err := readGraded(context.Background(), sqlDB, "Pokemon", fanaticsLive, gb)
		sqlDB.Close()
		if err != nil || problem != "" || found != (c.want > 0) {
			t.Fatalf("%s: found %v, problem %q, err %v", c.name, found, problem, err)
		}
		if len(db.seen) != c.wantReads {
			t.Errorf("%s: ran %d queries, want %d", c.name, len(db.seen), c.wantReads)
		}
		var sales []GradedSale
		if card := gb.snapshot().For("charizard"); card != nil {
			sales = card.Grades[psa10].Sales
		}
		if len(sales) != c.want {
			t.Fatalf("%s: kept %d sales, want %d", c.name, len(sales), c.want)
		}
		gotPPT := slices.ContainsFunc(sales, func(s GradedSale) bool { return !s.Ours && s.Paid() })
		gotOurs := slices.ContainsFunc(sales, func(s GradedSale) bool { return s.Ours && s.Paid() })
		gotHammer := slices.ContainsFunc(sales, func(s GradedSale) bool { return s.Ours && s.Hammer && !s.BasisUnknown && s.Cents == 40000 })
		gotUnknown := slices.ContainsFunc(sales, func(s GradedSale) bool { return s.Ours && s.BasisUnknown && !s.Hammer && s.Cents == 45000 })
		if gotPPT != c.wantPPT || gotOurs != c.wantOurs || gotHammer != c.wantHammer || gotUnknown != c.wantOurs {
			t.Errorf("%s: sales %+v", c.name, sales)
		}
	}
}

// TestReadGradedAuctionFailure loads pokemonpricetracker's sales of every
// house, the live ones too, when our auction read fails for any reason: the
// tables missing or not granted, a timeout, a row that does not scan part-way
// through. Each house still comes from exactly one origin, no auction row of
// the failed read is kept, and the problem says so.
func TestReadGradedAuctionFailure(t *testing.T) {
	title := "Charizard 4/102 Base Set PSA 10"
	ebay := gradedSale(1, "PSA", 10, "", 1, 50000, title)
	fanatics := gradedSale(1, "PSA", 10, "", 2, 60000, title)
	fanatics.Source, fanatics.ListingID = "fanatics", "fanatics:1"
	crawled := gradedSale(1, "PSA", 10, "", 3, 70000, title)
	crawled.Source, crawled.ListingID, crawled.PrintingSource = "fanatics", "auction-1", "matched"
	broken := rowValues(crawled, "with_premium")
	broken[6] = "not cents"
	timeout := &pq.Error{Code: "57014", Message: "canceling statement due to statement timeout"}
	for _, c := range []struct {
		name    string
		any     error
		full    [][]driver.Value
		problem string
	}{
		{name: "tables missing", any: &pq.Error{Code: "42P01", Message: `relation "auctionsalemodel" does not exist`},
			problem: `relation "auctionsalemodel" does not exist`},
		{name: "not granted", any: &pq.Error{Code: "42501", Message: "permission denied for table auctionsalemodel"},
			problem: "permission denied for table auctionsalemodel"},
		{name: "timeout", any: timeout, problem: timeout.Message},
		{name: "scan fails part-way", full: [][]driver.Value{rowValues(crawled, "with_premium"), broken}, problem: "not cents"},
	} {
		db := &gradedDB{}
		db.answer = func(query string) (driver.Rows, error) {
			args := db.args[len(db.args)-1]
			switch query {
			case auctionGradedAnyQuery:
				if c.any != nil {
					return nil, c.any
				}
				return exists(true), nil
			case auctionGradedQuery:
				return &gradedRows{cols: 13, vals: c.full}, nil
			case GradedAnyQuery:
				return exists(true), nil
			case GradedQuery:
				if args[2] != "{}" {
					return nil, fmt.Errorf("pokemonpricetracker read excluding %v after the auction read failed", args[2])
				}
				return &gradedRows{cols: 13, vals: [][]driver.Value{rowValues(ebay, ""), rowValues(fanatics, "")}}, nil
			}
			return nil, fmt.Errorf("unexpected query %q", query)
		}
		sqlDB := sql.OpenDB(db)
		gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
		found, problem, err := readGraded(context.Background(), sqlDB, "Pokemon", fanaticsLive, gb)
		sqlDB.Close()
		if err != nil || !found {
			t.Fatalf("%s: found %v, err %v; want the pokemonpricetracker sales", c.name, found, err)
		}
		if !strings.HasPrefix(problem, "auction sales unavailable") || !strings.Contains(problem, c.problem) ||
			!strings.Contains(problem, "pokemonpricetracker") {
			t.Errorf("%s: problem %q, want the auction read's failure and the fallback", c.name, problem)
		}
		var got []string
		if card := gb.snapshot().For("charizard"); card != nil {
			for _, sale := range card.Grades[psa10].Sales {
				name := sourceKeys[sale.Source]
				if sale.Ours {
					name += " ours"
				}
				got = append(got, name)
			}
		}
		if want := []string{"ebay", "fanatics"}; !slices.Equal(got, want) {
			t.Errorf("%s: sales %q, want %q: every house from pokemonpricetracker alone", c.name, got, want)
		}
		if gb.st.rows != 2 {
			t.Errorf("%s: builder read %d rows, want only pokemonpricetracker's 2", c.name, gb.st.rows)
		}
	}
}

// TestReadGradedCancelled fails the load when its context ends during the
// auction read, rather than reading pokemonpricetracker's instead.
func TestReadGradedCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db := &gradedDB{answer: func(query string) (driver.Rows, error) {
		if query == auctionGradedAnyQuery {
			cancel()
			return nil, context.Canceled
		}
		return nil, fmt.Errorf("unexpected query %q", query)
	}}
	sqlDB := sql.OpenDB(db)
	defer sqlDB.Close()
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	_, _, err := readGraded(ctx, sqlDB, "Pokemon", fanaticsLive, gb)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err %v, want the cancellation", err)
	}
	if !slices.Equal(db.seen, []string{auctionGradedAnyQuery}) {
		t.Errorf("ran %q after the cancellation", db.seen)
	}
}

// TestGradedProblem is a load's problem: the builder's, or that it kept no
// card, with the auction tables' note after it.
func TestGradedProblem(t *testing.T) {
	note := `auction sales unavailable: relation "auctionsalemodel" does not exist`
	cases := []struct {
		name        string
		st          gradedStats
		cards       int
		unavailable string
		want        string
	}{
		{"clean", gradedStats{rows: 2}, 1, "", ""},
		{"tables only", gradedStats{rows: 2}, 1, note, note},
		{"unknown source only", gradedStats{rows: 2, unknownSource: 1}, 1, "", "dropped 1 graded sales of an unknown source"},
		{"unknown source and tables", gradedStats{rows: 2, unknownSource: 1}, 1, note,
			"dropped 1 graded sales of an unknown source; " + note},
		{"no cards kept", gradedStats{rows: 3, unknownSource: 1}, 0, "",
			"no cards kept of 3 graded sales, keeping the previous load"},
		{"no cards kept and tables", gradedStats{rows: 3}, 0, note,
			"no cards kept of 3 graded sales, keeping the previous load; " + note},
	}
	for _, c := range cases {
		got := gradedProblem(c.st, c.cards, c.unavailable)
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// fanaticsLive is Fanatics Collect read from our crawl, not pokemonpricetracker.
var fanaticsLive = []string{"fanatics"}

// TestReadGradedOneOriginPerHouse takes each house's sales from one origin:
// with no house live, pokemonpricetracker's read excludes nothing and our
// tables are not read; with Fanatics live, pokemonpricetracker's read excludes
// it and ours selects it, so with no crawled sale Fanatics shows none. eBay is
// excluded from neither.
func TestReadGradedOneOriginPerHouse(t *testing.T) {
	title := "Charizard 4/102 Base Set PSA 10"
	ebay := gradedSale(1, "PSA", 10, "", 1, 50000, title)
	fanatics := gradedSale(1, "PSA", 10, "", 2, 60000, title)
	fanatics.Source, fanatics.ListingID = "fanatics", "fanatics:1"
	crawled := gradedSale(1, "PSA", 10, "", 3, 70000, title)
	crawled.Source, crawled.ListingID, crawled.PrintingSource = "fanatics", "auction-1", "matched"
	stale := crawled
	stale.At, stale.ListingID = gradedNow.AddDate(0, 0, -9), "auction-2"
	everyPPT := [][]driver.Value{rowValues(ebay, ""), rowValues(fanatics, "")}
	// What the database returns for pokemonpricetracker with Fanatics
	// excluded.
	ebayOnly := [][]driver.Value{rowValues(ebay, "")}
	for _, c := range []struct {
		name      string
		live      []string
		ppt, ours [][]driver.Value
		wantArg   string
		wantReads []string
		wantSales []string
		// The result's line on each live house's newest sale of ours, which
		// however old is no problem.
		wantCrawled string
	}{
		{name: "none live", ppt: everyPPT, wantArg: "{}", wantReads: []string{GradedAnyQuery, GradedQuery},
			wantSales: []string{"ebay", "fanatics"}},
		{name: "empty list", live: []string{}, ppt: everyPPT, wantArg: "{}", wantReads: []string{GradedAnyQuery, GradedQuery},
			wantSales: []string{"ebay", "fanatics"}},
		{name: "fanatics live", live: fanaticsLive, ppt: ebayOnly, ours: [][]driver.Value{rowValues(crawled, "with_premium")},
			wantArg: `{"fanatics"}`, wantReads: []string{auctionGradedAnyQuery, auctionGradedQuery, GradedAnyQuery, GradedQuery},
			wantSales: []string{"ebay", "fanatics ours"}, wantCrawled: "newest matched sale: fanatics " + crawled.At.UTC().Format(time.DateOnly)},
		{name: "fanatics live, none crawled", live: fanaticsLive, ppt: ebayOnly,
			wantArg: `{"fanatics"}`, wantReads: []string{auctionGradedAnyQuery, GradedAnyQuery, GradedQuery},
			wantSales: []string{"ebay"}, wantCrawled: "newest matched sale: fanatics none"},
		{name: "fanatics live, crawled long ago", live: fanaticsLive, ppt: ebayOnly, ours: [][]driver.Value{rowValues(stale, "with_premium")},
			wantArg: `{"fanatics"}`, wantReads: []string{auctionGradedAnyQuery, auctionGradedQuery, GradedAnyQuery, GradedQuery},
			wantSales:   []string{"ebay", "fanatics ours"},
			wantCrawled: "newest matched sale: fanatics " + stale.At.UTC().Format(time.DateOnly)},
	} {
		db := &gradedDB{answer: func(query string) (driver.Rows, error) {
			switch query {
			case GradedAnyQuery:
				return exists(len(c.ppt) > 0), nil
			case auctionGradedAnyQuery:
				return exists(len(c.ours) > 0), nil
			case GradedQuery:
				return &gradedRows{cols: 13, vals: c.ppt}, nil
			case auctionGradedQuery:
				return &gradedRows{cols: 13, vals: c.ours}, nil
			}
			return nil, fmt.Errorf("unexpected query %q", query)
		}}
		sqlDB := sql.OpenDB(db)
		gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
		found, problem, err := readGraded(context.Background(), sqlDB, "Pokemon", c.live, gb)
		sqlDB.Close()
		if err != nil || problem != "" || !found {
			t.Fatalf("%s: found %v, problem %q, err %v", c.name, found, problem, err)
		}
		if gb.st.crawled != c.wantCrawled {
			t.Errorf("%s: crawled %q, want %q", c.name, gb.st.crawled, c.wantCrawled)
		}
		if !slices.Equal(db.seen, c.wantReads) {
			t.Errorf("%s: ran %d queries, want %d: %q", c.name, len(db.seen), len(c.wantReads), db.seen)
		}
		for i, args := range db.args {
			if len(args) != 3 || args[0] != "Pokemon" || args[2] != c.wantArg {
				t.Errorf("%s: query %d args %v, want the game, the date and %s", c.name, i, args, c.wantArg)
			}
			if strings.Contains(fmt.Sprint(args[2]), "ebay") {
				t.Errorf("%s: query %d names eBay in %v", c.name, i, args[2])
			}
		}
		var got []string
		if card := gb.snapshot().For("charizard"); card != nil {
			for _, sale := range card.Grades[psa10].Sales {
				name := sourceKeys[sale.Source]
				if sale.Ours {
					name += " ours"
				}
				got = append(got, name)
			}
		}
		if !slices.Equal(got, c.wantSales) {
			t.Errorf("%s: sales %q, want %q", c.name, got, c.wantSales)
		}
	}
}

// TestReadGradedAuctionGameName reads our auction tables under the
// newspaper's name for the game, which they store, and pokemonpricetracker's
// under the site's, which tcgplayerproductinfomodel stores. A game with no
// newspaper name reads every house from pokemonpricetracker and says why.
func TestReadGradedAuctionGameName(t *testing.T) {
	for _, c := range []struct {
		game, auction string
		problem       string
	}{
		{game: "Magic: The Gathering", auction: "Magic"},
		{game: "One Piece Card Game", auction: "One-Piece"},
		{game: "Pokemon", auction: "Pokemon"},
		{game: "Star Wars", problem: `no newspaper name for "Star Wars"`},
	} {
		db := &gradedDB{answer: func(query string) (driver.Rows, error) {
			switch query {
			case GradedAnyQuery, auctionGradedAnyQuery:
				return exists(false), nil
			}
			return nil, fmt.Errorf("unexpected query %q", query)
		}}
		sqlDB := sql.OpenDB(db)
		gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
		_, problem, err := readGraded(context.Background(), sqlDB, c.game, fanaticsLive, gb)
		sqlDB.Close()
		if err != nil {
			t.Fatalf("%s: %v", c.game, err)
		}
		if c.problem != "" {
			if !strings.HasPrefix(problem, "auction sales unavailable") || !strings.Contains(problem, c.problem) {
				t.Errorf("%s: problem %q, want it to say %s", c.game, problem, c.problem)
			}
			if !slices.Equal(db.seen, []string{GradedAnyQuery}) || db.args[0][2] != "{}" {
				t.Errorf("%s: ran %q with %v, want pokemonpricetracker's check of every house", c.game, db.seen, db.args)
			}
			continue
		}
		if problem != "" || !slices.Equal(db.seen, []string{auctionGradedAnyQuery, GradedAnyQuery}) {
			t.Fatalf("%s: problem %q, ran %q", c.game, problem, db.seen)
		}
		if db.args[0][0] != c.auction || db.args[1][0] != c.game {
			t.Errorf("%s: auction read under %v, pokemonpricetracker's under %v; want %q and %q",
				c.game, db.args[0][0], db.args[1][0], c.auction, c.game)
		}
	}
}

// TestAuctionGameNames gives no newspaper name for a game the table lacks.
func TestAuctionGameNames(t *testing.T) {
	if got, found := AuctionGame("Star Wars"); found {
		t.Errorf("Star Wars: %q, want none", got)
	}
}
