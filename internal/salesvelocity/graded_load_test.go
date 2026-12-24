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
	"github.com/mtgban/go-mtgban/mtgban"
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
	result, problem := s.Load(context.Background(), nil, b, "Pokemon", gradedNow.Add(GradedReload-time.Minute))
	if result != "" || problem != "" || s.Snapshot() != snap {
		t.Errorf("a fresh load read again: %q, %q", result, problem)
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
		"any":         {GradedAnyQuery, []string{"SELECT EXISTS", "i.game_name = $1", "g.sold_at >= $2"}},
		"full":        {GradedQuery, []string{"WHERE game_name = $1", "g.sold_at >= $2"}},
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
// does not state; finding none of ours is no problem.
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
		found, problem, err := readGraded(context.Background(), sqlDB, "Pokemon", gb)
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

// TestReadGradedAuctionFailure loads pokemonpricetracker's sales alone when our
// auction read fails for any reason: the tables missing or not granted, a
// timeout, a row that does not scan part-way through. No auction row of the
// failed read is kept or hides pokemonpricetracker's, and the problem says so.
func TestReadGradedAuctionFailure(t *testing.T) {
	title := "Charizard 4/102 Base Set PSA 10"
	ebay := gradedSale(1, "PSA", 10, "", 1, 50000, title)
	fanatics := gradedSale(1, "PSA", 10, "", 2, 60000, title)
	fanatics.Source, fanatics.ListingID = "fanatics", "fanatics:1"
	crawled := gradedSale(1, "PSA", 10, "", 3, 70000, title)
	crawled.Source, crawled.ListingID, crawled.PrintingSource = "fanatics", "1", "matched"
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
				return &gradedRows{cols: 13, vals: [][]driver.Value{rowValues(ebay, ""), rowValues(fanatics, "")}}, nil
			}
			return nil, fmt.Errorf("unexpected query %q", query)
		}
		sqlDB := sql.OpenDB(db)
		gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
		found, problem, err := readGraded(context.Background(), sqlDB, "Pokemon", gb)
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
			t.Errorf("%s: sales %q, want %q: pokemonpricetracker's alone", c.name, got, want)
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
	_, _, err := readGraded(ctx, sqlDB, "Pokemon", gb)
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

// TestReadGradedListsASaleOnce keeps one copy of a sale both origins have, our
// crawl's, and every sale only one of them has: pokemonpricetracker's from
// before our crawl began, and ours it has not pulled.
func TestReadGradedListsASaleOnce(t *testing.T) {
	title := "Charizard 4/102 Base Set PSA 10"
	sold := func(daysAgo int, source, id string) gradedRow {
		row := gradedSale(1, "PSA", 10, "", daysAgo, 50000+int64(daysAgo), title)
		row.Source, row.ListingID = source, id
		return row
	}
	ebay, both, before := sold(1, "ebay", "900000000001"), sold(2, "fanatics", "fanatics:WEEKLY2"), sold(9, "fanatics", "fanatics:WEEKLY9")
	bothOurs, alone, alt := sold(2, "fanatics", "WEEKLY2"), sold(3, "fanatics", "WEEKLY3"), sold(4, "alt", "WEEKLY9")
	db := &gradedDB{answer: func(query string) (driver.Rows, error) {
		switch query {
		case GradedAnyQuery, auctionGradedAnyQuery:
			return exists(true), nil
		case GradedQuery:
			return &gradedRows{cols: 13, vals: [][]driver.Value{rowValues(ebay, ""), rowValues(both, ""), rowValues(before, "")}}, nil
		case auctionGradedQuery:
			return &gradedRows{cols: 13, vals: [][]driver.Value{rowValues(bothOurs, "with_premium"), rowValues(alone, "with_premium"), rowValues(alt, "unknown")}}, nil
		}
		return nil, fmt.Errorf("unexpected query %q", query)
	}}
	sqlDB := sql.OpenDB(db)
	defer sqlDB.Close()
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	found, problem, err := readGraded(context.Background(), sqlDB, "Pokemon", gb)
	if err != nil || problem != "" || !found {
		t.Fatalf("found %v, problem %q, err %v", found, problem, err)
	}
	var got []string
	for _, sale := range gb.snapshot().For("charizard").Grades[psa10].Sales {
		got = append(got, fmt.Sprintf("%s %s %v", sourceKeys[sale.Source], sale.ListingID, sale.Ours))
	}
	want := []string{"ebay 900000000001 false", "fanatics WEEKLY2 true", "fanatics WEEKLY3 true", "alt WEEKLY9 true", "fanatics fanatics:WEEKLY9 false"}
	if !slices.Equal(got, want) {
		t.Errorf("sales %q, want %q", got, want)
	}
	crawled := "newest matched sale: alt " + alt.At.UTC().Format(time.DateOnly) + ", fanatics " + bothOurs.At.UTC().Format(time.DateOnly)
	if gb.st.crawled != crawled {
		t.Errorf("crawled %q, want %q", gb.st.crawled, crawled)
	}
}

// TestReadGradedAuctionGameName reads our auction tables under the
// newspaper's name for the game, which they store, and pokemonpricetracker's
// under the site's, which tcgplayerproductinfomodel stores. A game with no
// newspaper name reads pokemonpricetracker's alone and says why.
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
		_, problem, err := readGraded(context.Background(), sqlDB, c.game, gb)
		sqlDB.Close()
		if err != nil {
			t.Fatalf("%s: %v", c.game, err)
		}
		if c.problem != "" {
			if !strings.HasPrefix(problem, "auction sales unavailable") || !strings.Contains(problem, c.problem) {
				t.Errorf("%s: problem %q, want it to say %s", c.game, problem, c.problem)
			}
			if !slices.Equal(db.seen, []string{GradedAnyQuery}) {
				t.Errorf("%s: ran %q want pokemonpricetracker's check alone", c.game, db.seen)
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

// TestReadGradedManaPool files Mana Pool's slabs under the card in their finish
// and language, a two-sided token's by its TCGplayer id, and drops one the
// datastore lacks or whose description names another language.
func TestReadGradedManaPool(t *testing.T) {
	sold := func(daysAgo int, product string, tcgplayer int64, language, finish string, grade float64, description string) []driver.Value {
		return []driver.Value{product, tcgplayer, language, finish, "PSA", grade, int64(1000 + daysAgo),
			gradedNow.AddDate(0, 0, -daysAgo), fmt.Sprintf("https://manapool.com/card/%d", daysAgo), description}
	}
	rows := [][]driver.Value{
		sold(1, "opt", 0, "EN", "NF", 10, ""),
		sold(2, "opt", 0, "EN", "NF", 10, "Please note the card is in Japanese."),
		sold(3, "opt", 0, "JA", "NF", 10, "The Japanese one."),
		sold(4, "mp-3", 20, "EN", "NF", 9.5, ""),
		sold(5, "unknown", 0, "EN", "NF", 10, ""),
	}
	b := manaPoolBackend()
	read := func(pool *manaPoolMatcher, answer func() (driver.Rows, error)) (*gradedBuilder, *gradedDB, bool, string) {
		db := &gradedDB{answer: func(query string) (driver.Rows, error) {
			switch query {
			case GradedAnyQuery, auctionGradedAnyQuery:
				return exists(false), nil
			case manaPoolGradedQuery:
				return answer()
			}
			return nil, fmt.Errorf("unexpected query %q", query)
		}}
		sqlDB := sql.OpenDB(db)
		defer sqlDB.Close()
		gb := newGradedBuilder(gradedMatch, cardFacts(b), gradedNow)
		gb.pool = pool
		found, problem, err := readGraded(context.Background(), sqlDB, "Magic: The Gathering", gb)
		if err != nil {
			t.Fatal(err)
		}
		return gb, db, found, problem
	}

	gb, _, found, problem := read(&manaPoolMatcher{b: b}, func() (driver.Rows, error) {
		return &gradedRows{cols: 10, vals: rows}, nil
	})
	if !found || problem != "" {
		t.Fatalf("found %v, problem %q", found, problem)
	}
	snap := gb.snapshot()
	for cardID, want := range map[string]struct {
		grade float64
		sale  GradedSale
	}{
		"opt":    {10, GradedSale{Cents: 1001, ListingID: "https://manapool.com/card/1"}},
		"opt-ja": {10, GradedSale{Cents: 1003, ListingID: "https://manapool.com/card/3"}},
		"token":  {9.5, GradedSale{Cents: 1004, ListingID: "https://manapool.com/card/4"}},
	} {
		card := snap.For(cardID)
		if card == nil || card.Grades[mtgban.Slab{Grader: "PSA", Score: want.grade}] == nil {
			t.Errorf("%s: no PSA %g sales", cardID, want.grade)
			continue
		}
		sales := card.Grades[mtgban.Slab{Grader: "PSA", Score: want.grade}].Sales
		if len(sales) != 1 {
			t.Errorf("%s: %d sales, want 1", cardID, len(sales))
			continue
		}
		got := sales[0]
		if got.Cents != want.sale.Cents || got.ListingID != want.sale.ListingID || got.Source != SourceManaPool || !got.Ours || !got.Paid() {
			t.Errorf("%s: %+v", cardID, got)
		}
	}
	if len(snap.Cards) != 3 || gb.st.foreign != 1 || gb.st.unmatched != 1 {
		t.Errorf("%d cards, %d in another language, %d unmatched; want 3, 1 and 1", len(snap.Cards), gb.st.foreign, gb.st.unmatched)
	}

	_, _, found, problem = read(&manaPoolMatcher{b: b}, func() (driver.Rows, error) {
		return nil, &pq.Error{Code: "42P01", Message: `relation "manapooluniquesalemodel" does not exist`}
	})
	if found || problem != `Mana Pool's graded sales unavailable: relation "manapooluniquesalemodel" does not exist` {
		t.Errorf("a failed read: found %v, problem %q", found, problem)
	}

	// A game Mana Pool does not sell.
	_, db, _, _ := read(nil, nil)
	if slices.Contains(db.seen, manaPoolGradedQuery) {
		t.Error("read Mana Pool's sales without its matcher")
	}
}
