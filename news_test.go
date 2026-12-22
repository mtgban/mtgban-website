package main

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/robfig/cron.v2"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/timeseries"
)

// The delayed edition is built by rewriting "0 DAY" into "3 DAY" in the live
// query. That rewrite is the only thing standing between the two tiers, and it
// fails silently: a page whose query lost the literal, or grew a second one,
// would serve the live slice to the delayed tier with nothing logged.
func TestNewspaperQueriesCarryExactlyOneDelayInterval(t *testing.T) {
	for _, page := range newspaperPagesInitial {
		if page.Query == "" {
			continue
		}
		if got := strings.Count(page.Query, "0 DAY"); got != 1 {
			t.Errorf("%s: query has %d occurrences of \"0 DAY\", want exactly 1", page.Option, got)
		}

		delayed := strings.ReplaceAll(page.Query, "0 DAY", "3 DAY")
		if strings.Contains(delayed, "0 DAY") {
			t.Errorf("%s: delayed query still asks for the live slice", page.Option)
		}
		if !strings.Contains(delayed, "3 DAY") {
			t.Errorf("%s: delayed query lost its interval", page.Option)
		}
	}
}

// A slice is only worth showing if it holds rows the page can display, so the
// row filter has to reach every SELECT that picks a calc_date -- not just the
// outer query. Miss one and an edition lands on a slice whose rows the outer
// filter then deletes, which is what left four pages blank.
func TestNewspaperCalcDateFilterReachesEverySliceLookup(t *testing.T) {
	const rowFilter = "pct_drop_7d <> 0"
	fragment := newspaperCalcDateFilter("some_table", rowFilter)

	for i, lookup := range strings.Split(fragment, "SELECT ")[1:] {
		if strings.HasPrefix(lookup, "MAX(calc_date)") || strings.HasPrefix(lookup, "MIN(calc_date)") {
			if !strings.Contains(lookup, rowFilter) {
				t.Errorf("slice lookup %d picks a calc_date without the page's row filter", i)
			}
		}
	}

	if !strings.HasPrefix(fragment, rowFilter) {
		t.Error("fragment does not apply the row filter to the rows it returns")
	}
}

// Pages without a row filter still need a valid predicate in those lookups.
func TestNewspaperCalcDateFilterWithoutRowFilter(t *testing.T) {
	fragment := newspaperCalcDateFilter("some_table", "")

	if !strings.HasPrefix(fragment, "TRUE") {
		t.Error("fragment should stand in TRUE when a page has no row filter")
	}
	if strings.Count(fragment, "0 DAY") != 1 {
		t.Error("fragment should carry exactly one delay interval")
	}
}

// A game missing from gameMap leaves the newspaper empty and logs which game
// it was, rather than panicking: the entry only names the rows to read. The
// lookup comes before the database check, so no database is needed here.
func TestCacheNewspaperLogsAGameMissingFromGameMap(t *testing.T) {
	prevLog := log.Writer()
	t.Cleanup(func() { log.SetOutput(prevLog) })
	var logged bytes.Buffer
	log.SetOutput(&logged)

	newSite().cacheNewspaperWith(&matcher.Backend{Game: "nosuchgame"})

	log.SetOutput(prevLog)
	if !strings.Contains(logged.String(), `"nosuchgame" is missing from gameMap`) {
		t.Errorf("log = %q, want a line naming the missing game", logged.String())
	}
}

// TestNewspaperTier opens the Newspaper tiers, 0day, 1day and 3day, and dev
// mode with signing off, and nothing else.
func TestNewspaperTier(t *testing.T) {
	tierSig := func(tier string) string {
		return base64.StdEncoding.EncodeToString([]byte(url.Values{"NewsEnabled": {tier}}.Encode()))
	}
	withSigMode(t, false, true)
	for _, tc := range []struct {
		desc string
		sig  string
		want bool
	}{
		{"0day", tierSig("0day"), true},
		{"1day", tierSig("1day"), true},
		{"3day", tierSig("3day"), true},
		{"an empty tier", tierSig(""), false},
		{"an unknown tier", tierSig("7day"), false},
		{"a page flag", tierSig("true"), false},
		{"no signature", "", false},
	} {
		got := newspaperTier(tc.sig)
		if got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.desc, got, tc.want)
		}
	}

	withSigMode(t, true, false)
	if !newspaperTier("") {
		t.Error("dev mode with signing off: refused")
	}
	withSigMode(t, true, true)
	if newspaperTier("") {
		t.Error("dev mode with signing on: granted with no signature")
	}
}

// newsRowsConnector is a database whose every query answers its rows, the
// header's seven cells each, and then ends, with end or else io.EOF. The zero
// value answers no rows.
type newsRowsConnector struct {
	rows [][]driver.Value
	end  error
}

func (c newsRowsConnector) Connect(context.Context) (driver.Conn, error) { return newsRowsConn(c), nil }
func (newsRowsConnector) Driver() driver.Driver                          { return nil }

type newsRowsConn newsRowsConnector

func (newsRowsConn) Prepare(string) (driver.Stmt, error) { return nil, io.ErrUnexpectedEOF }
func (newsRowsConn) Close() error                        { return nil }
func (newsRowsConn) Begin() (driver.Tx, error)           { return nil, io.ErrUnexpectedEOF }
func (c newsRowsConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &newsRows{rows: c.rows, end: c.end}, nil
}

type newsRows struct {
	rows [][]driver.Value
	end  error
}

func (*newsRows) Columns() []string {
	return []string{"calc_date", "product_id", "ranking", "product_name", "set_name", "product_number", "variant"}
}
func (*newsRows) Close() error { return nil }
func (r *newsRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return cmp.Or(r.end, io.EOF)
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

// A query that succeeds with no rows marks the page loaded, so the API can
// answer an empty report; a query that fails leaves it never loaded.
func TestCacheNewspaperRecordsAnEmptyLoad(t *testing.T) {
	prevDB, prevGame, prevSkip := NewNewspaperDB, Config().Game, SkipNewspaper
	prevPages, prevUpdate := newspaperPagesPtr.Load(), lastNewspaperUpdatePtr.Load()
	t.Cleanup(func() {
		NewNewspaperDB, Config().Game, SkipNewspaper = prevDB, prevGame, prevSkip
		newspaperPagesPtr.Store(prevPages)
		lastNewspaperUpdatePtr.Store(prevUpdate)
	})
	Config().Game, SkipNewspaper = DefaultGame, false
	initial := slices.Clone(newspaperPagesInitial)
	newspaperPagesPtr.Store(&initial)

	refusing := sql.OpenDB(&refusingConnector{})
	t.Cleanup(func() { refusing.Close() })
	NewNewspaperDB = refusing
	newSite().cacheNewspaper()
	for _, page := range GetNewspaperPages() {
		if page.Loaded {
			t.Errorf("%s: loaded after a failed query", page.Option)
		}
	}

	empty := sql.OpenDB(newsRowsConnector{})
	t.Cleanup(func() { empty.Close() })
	NewNewspaperDB = empty
	newSite().cacheNewspaper()
	for _, page := range GetNewspaperPages() {
		if want := page.Query != ""; page.Loaded != want || len(page.Results) != 0 {
			t.Errorf("%s: loaded %t with %d rows, want loaded %t and none", page.Option, page.Loaded, len(page.Results), want)
		}
	}
	if !GetLastNewspaperUpdate().Equal(loadTime(prevUpdate)) {
		t.Error("an empty load moved the update time")
	}
}

// getResults returns every row of a query read to its end, and an error,
// with no rows, for a read cut short or a query whose context is done.
func TestGetResults(t *testing.T) {
	row := func(id string) []driver.Value {
		return []driver.Value{"2026-12-13", id, "1", "Card " + id, "Set", "1", "Normal"}
	}
	done, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		desc string
		ctx  context.Context
		conn newsRowsConnector
		want int
		fail bool
	}{
		{"read to the end", context.Background(), newsRowsConnector{rows: [][]driver.Value{row("1"), row("2")}}, 2, false},
		{"no rows", context.Background(), newsRowsConnector{}, 0, false},
		{"the connection drops mid-read", context.Background(), newsRowsConnector{rows: [][]driver.Value{row("1"), row("2")}, end: io.ErrUnexpectedEOF}, 0, true},
		{"the context is done", done, newsRowsConnector{rows: [][]driver.Value{row("1")}}, 0, true},
	} {
		db := sql.OpenDB(tc.conn)
		results, err := getResults(tc.ctx, nil, db, "SELECT 1")
		db.Close()
		if (err != nil) != tc.fail || len(results) != tc.want {
			t.Errorf("%s: got %d rows and error %v, want %d rows and an error %t", tc.desc, len(results), err, tc.want, tc.fail)
		}
	}
}

// newsRowCols are a spike_score row's columns, as getResults reads them.
var newsRowCols = []string{"calc_date", "product_id", "ranking", "product_name", "set_name", "product_number", "variant", "bucket_name", "bucket_rank", "current_price"}

// A matched row takes the card's name, edition, number and rarity, keeps its
// calc_date in Date, and maps the report's own columns.
func TestNewspaperRowKeepsRarityApart(t *testing.T) {
	co := &matcher.CardObject{Card: matcher.Card{
		UUID: "u-ragavan", Name: "Ragavan, Nimble Pilferer", SetCode: "MH2", Number: "138", Rarity: "mythic",
	}, Edition: "Modern Horizons 2"}
	b := &matcher.Backend{UUIDs: map[string]*matcher.CardObject{"u-ragavan": co}}
	raw := []string{"2026-10-13T00:00:00Z", "u-ragavan", "1", "RAGAVAN", "MH2", "138", "Normal", "$50+", "1", "64.99"}

	got, ok := newspaperRow(b, newsRowCols, raw, true)
	want := NewspaperResult{
		Date: "2026-10-13T00:00:00Z", UUID: "u-ragavan", Ranking: 1,
		CardName: "Ragavan, Nimble Pilferer", Edition: "Modern Horizons 2", Number: "138",
		Variant: "Normal", Rarity: "mythic", BucketName: "$50+", BucketRank: 1, CurrentPrice: 64.99,
	}
	if !ok || got != want {
		t.Errorf("matched row = %+v, %t\nwant %+v", got, ok, want)
	}

	// Unmatched, the row keeps its own values and has no rarity.
	got, ok = newspaperRow(b, newsRowCols, raw, false)
	if !ok || got.Date != "2026-10-13T00:00:00Z" || got.CardName != "RAGAVAN" || got.Edition != "MH2" || got.Rarity != "" {
		t.Errorf("unmatched row = %+v, %t", got, ok)
	}
}

// A row whose id matches no card is dropped and logged.
func TestNewspaperRowDropsAnUnknownID(t *testing.T) {
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	saved := LogPages["Newspaper"]
	t.Cleanup(func() { LogPages["Newspaper"] = saved })
	var logged bytes.Buffer
	LogPages["Newspaper"] = log.New(&logged, "", 0)

	b := &matcher.Backend{UUIDs: map[string]*matcher.CardObject{}}
	raw := []string{"2026-10-13", "999", "1", "Nope", "XXX", "1", "Normal", "$2+", "1", "2"}
	if got, ok := newspaperRow(b, newsRowCols, raw, true); ok {
		t.Errorf("unknown id kept: %+v", got)
	}
	if !strings.Contains(logged.String(), "match 999 Normal") {
		t.Errorf("log = %q", logged.String())
	}
}

// newsInitialPage is a report as newspaperPagesInitial declares it.
func newsInitialPage(t *testing.T, option string) NewspaperPage {
	t.Helper()
	for _, page := range newspaperPagesInitial {
		if page.Option == option {
			return page
		}
	}
	t.Fatalf("no newspaper page %q", option)
	return NewspaperPage{}
}

// Each report's price and change columns are dollar and percent columns it shows.
func TestNewspaperReportsNameTheirColumns(t *testing.T) {
	has := func(page NewspaperPage, field string, perc bool) bool {
		return slices.ContainsFunc(page.Head, func(h Heading) bool {
			return h.Field == field && (perc && h.IsPerc || !perc && h.IsDollar)
		})
	}
	for _, page := range newspaperPagesInitial {
		if page.Priced != "" && !has(page, page.Priced, false) {
			t.Errorf("%s: Priced %q is not a dollar column", page.Option, page.Priced)
		}
		if page.PercChanged != "" && !has(page, page.PercChanged, true) {
			t.Errorf("%s: PercChanged %q is not a percent column", page.Option, page.PercChanged)
		}
	}
	for option, want := range map[string][2]string{
		"combined_spike_score":       {"tcg_market_price", ""},
		"spike_score":                {"current_price", ""},
		"greatest_increase_listings": {"", "pct_gain_7d"},
		"greatest_decrease_listings": {"", "pct_drop_7d"},
		"greatest_increase_buylist":  {"ck_buy_price", "pct_increase_7d"},
		"greatest_decrease_buylist":  {"ck_buy_price", "pct_decrease_7d"},
	} {
		page := newsInitialPage(t, option)
		if got := [2]string{page.Priced, page.PercChanged}; got != want {
			t.Errorf("%s: Priced, PercChanged = %q, want %q", option, got, want)
		}
	}
}

// newsWithRows is a report with a live edition and the filter values cached from it.
func newsWithRows(t *testing.T, option string, rows []NewspaperResult) NewspaperPage {
	t.Helper()
	page := newsInitialPage(t, option)
	page.Loaded = true
	page.Results = rows
	page.AvailableEditions, page.PossibleFinish = newspaperFilterValues(rows)
	return page
}

// boundOf is a bound for a query literal.
func boundOf(v float64) *float64 { return &v }

// newsRankings lists rows' rankings in order.
func newsRankings(rows []NewspaperResult) []int {
	out := []int{}
	for _, r := range rows {
		out = append(out, r.Ranking)
	}
	return out
}

// newsFilterPage takes buckets, a price and a change.
var newsFilterPage = NewspaperPage{Option: "fixture", HasBucket: true, Priced: "current_price", PercChanged: "pct_gain_7d"}

// newsFilterRows span two sets, every rarity letter, both finishes, one row with no rarity and one with no change; changes are fractions.
func newsFilterRows() []NewspaperResult {
	return []NewspaperResult{
		{Ranking: 1, UUID: "a", CardName: "Alpha", Edition: "Bloomburrow", Variant: "Normal", Rarity: "mythic", BucketName: "$50+", CurrentPrice: 60, WeeklyPctChange: 0.5},
		{Ranking: 2, UUID: "b", CardName: "Bravo", Edition: "Bloomburrow", Variant: "Foil", Rarity: "rare", BucketName: "$20+", CurrentPrice: 25, WeeklyPctChange: -0.05},
		{Ranking: 3, UUID: "c", CardName: "Charlie", Edition: "Duskmourn", Variant: "Normal", Rarity: "uncommon", BucketName: "$2+", CurrentPrice: 2.5, WeeklyPctChange: 0.3333},
		{Ranking: 4, UUID: "d", CardName: "Delta", Edition: "Duskmourn", Variant: "Normal", Rarity: "common", BucketName: "$2+", CurrentPrice: 2.5, WeeklyPctChange: 0},
		{Ranking: 5, UUID: "e", CardName: "Echo", Edition: "Duskmourn", Variant: "Foil", Rarity: "", BucketName: "$5+", CurrentPrice: 7, WeeklyPctChange: 0.03},
	}
}

// newsFilterBackend knows the two fixture sets by name, for the skip list.
func newsFilterBackend() *matcher.Backend {
	blb := &matcher.Set{Code: "BLB", Name: "Bloomburrow"}
	dsk := &matcher.Set{Code: "DSK", Name: "Duskmourn"}
	return &matcher.Backend{
		Sets:           map[string]*matcher.Set{"BLB": blb, "DSK": dsk},
		NormalizedSets: map[string]*matcher.Set{matcher.Normalize("Bloomburrow"): blb, matcher.Normalize("Duskmourn"): dsk},
	}
}

// Each filter alone and together; a row with no rarity passes a rarity filter, as on the page.
func TestNewsFilter(t *testing.T) {
	b := newsFilterBackend()
	for _, tc := range []struct {
		name string
		q    newsQuery
		want []int
	}{
		{"no filter", newsQuery{}, []int{1, 2, 3, 4, 5}},
		{"set", newsQuery{Set: "Duskmourn"}, []int{3, 4, 5}},
		{"rarity", newsQuery{Rarity: "M"}, []int{1, 5}},
		{"rarity pair", newsQuery{Rarity: "M/R"}, []int{1, 2, 5}},
		{"other rarity pair", newsQuery{Rarity: "U/C"}, []int{3, 4, 5}},
		{"finish", newsQuery{Finish: "Foil"}, []int{2, 5}},
		{"bucket", newsQuery{Bucket: "$2+"}, []int{3, 4}},
		{"min price", newsQuery{MinPrice: boundOf(7)}, []int{1, 2, 5}},
		{"max price", newsQuery{MaxPrice: boundOf(7)}, []int{3, 4, 5}},
		{"price bounds are inclusive", newsQuery{MinPrice: boundOf(2.5), MaxPrice: boundOf(2.5)}, []int{3, 4}},
		{"min change", newsQuery{MinChange: boundOf(0)}, []int{1, 3, 5}},
		{"max change", newsQuery{MaxChange: boundOf(0)}, []int{2}},
		{"change bounds are inclusive percents", newsQuery{MinChange: boundOf(3), MaxChange: boundOf(33.33)}, []int{3, 5}},
		{"min change in percent", newsQuery{MinChange: boundOf(40)}, []int{1}},
		{"skip a set", newsQuery{SkipSets: []string{"BLB"}}, []int{3, 4, 5}},
		{"skip sets", newsQuery{SkipSets: []string{"DSK", "XXX"}}, []int{1, 2}},
		{"together", newsQuery{Set: "Duskmourn", Finish: "Normal", MinPrice: boundOf(2)}, []int{3, 4}},
		{"nothing", newsQuery{Set: "Bloomburrow", Rarity: "C"}, []int{}},
	} {
		got := newsRankings(newsFilter(b, newsFilterPage, newsFilterRows(), tc.q))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A change bound is in percent: the stored fraction times 100, to two decimals.
func TestNewsFilterChangeIsPercent(t *testing.T) {
	for _, tc := range []struct {
		change, min float64
		keep        bool
	}{
		{0.2, 20, true},
		{0.2, 21, false},
		{0.29, 29, true},
	} {
		rows := []NewspaperResult{{Ranking: 1, WeeklyPctChange: tc.change}}
		got := len(newsFilter(newsFilterBackend(), newsFilterPage, rows, newsQuery{MinChange: boundOf(tc.min)})) == 1
		if got != tc.keep {
			t.Errorf("change %v, min_change=%v: kept %t, want %t", tc.change, tc.min, got, tc.keep)
		}
	}
}

// A row with no value in a bound's column fails the bound and passes without one.
func TestNewsFilterNoValueFailsABound(t *testing.T) {
	rows := []NewspaperResult{{Ranking: 1, CurrentPrice: 5, WeeklyPctChange: 0.1}, {Ranking: 2}}
	for _, tc := range []struct {
		name string
		q    newsQuery
		want []int
	}{
		{"no bound", newsQuery{}, []int{1, 2}},
		{"min price 0", newsQuery{MinPrice: boundOf(0)}, []int{1}},
		{"max price", newsQuery{MaxPrice: boundOf(100)}, []int{1}},
		{"max change", newsQuery{MaxChange: boundOf(100)}, []int{1}},
	} {
		got := newsRankings(newsFilter(newsFilterBackend(), newsFilterPage, rows, tc.q))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A report that names no price or change column ignores those bounds.
func TestNewsFilterIgnoresBoundsWithoutAColumn(t *testing.T) {
	q := newsQuery{MinPrice: boundOf(100), MaxChange: boundOf(-100)}
	got := newsRankings(newsFilter(newsFilterBackend(), NewspaperPage{}, newsFilterRows(), q))
	if !slices.Equal(got, []int{1, 2, 3, 4, 5}) {
		t.Errorf("got %v", got)
	}
}

// The sort is the page's: numeric when either side is a nonzero number, else
// by text, descending unless asked otherwise, ties kept in their order, and a
// row with no value last either way.
func TestNewsFilterSorts(t *testing.T) {
	b := newsFilterBackend()
	for _, tc := range []struct {
		sort, dir string
		want      []int
	}{
		{"", "", []int{1, 2, 3, 4, 5}},
		{"current_price", "", []int{1, 2, 5, 3, 4}},
		{"current_price", "asc", []int{3, 4, 5, 2, 1}},
		{"pct_gain_7d", "desc", []int{1, 3, 5, 2, 4}},
		{"pct_gain_7d", "asc", []int{2, 5, 3, 1, 4}},
		{"product_name", "asc", []int{1, 2, 3, 4, 5}},
		{"product_name", "desc", []int{5, 4, 3, 2, 1}},
		{"ranking", "desc", []int{5, 4, 3, 2, 1}},
	} {
		got := newsRankings(newsFilter(b, newsFilterPage, newsFilterRows(), newsQuery{Sort: tc.sort, Dir: tc.dir}))
		if !slices.Equal(got, tc.want) {
			t.Errorf("sort %q dir %q: got %v, want %v", tc.sort, tc.dir, got, tc.want)
		}
	}
}

// newsFilter answers a new slice and leaves the one it read, the cached one, as it was.
func TestNewsFilterLeavesItsInputAlone(t *testing.T) {
	rows := newsFilterRows()
	out := newsFilter(newsFilterBackend(), newsFilterPage, rows, newsQuery{Sort: "current_price", Dir: "asc"})
	out[0].CardName = "changed"
	if got := newsRankings(rows); !slices.Equal(got, []int{1, 2, 3, 4, 5}) || rows[2].CardName != "Charlie" {
		t.Errorf("input changed: %+v", rows)
	}
}

// A bound is blank, a finite number, or an error; the page reads 0 and errors as none.
func TestNewsParseBound(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want *float64
		bad  bool
	}{
		{"", nil, false},
		{"  ", nil, false},
		{"5", boundOf(5), false},
		{" -2.5 ", boundOf(-2.5), false},
		{"0", boundOf(0), false},
		{"cheap", nil, true},
		{"NaN", nil, true},
		{"Inf", nil, true},
		{"-inf", nil, true},
	} {
		got, err := newsParseBound(tc.in)
		if (err != nil) != tc.bad || (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
			t.Errorf("newsParseBound(%q) = %v, %v", tc.in, got, err)
		}
	}
	// The page's links send 0 for an unset bound, a bad one reads as none, and
	// a decimal comma is a point.
	for in, want := range map[string]*float64{"": nil, "0": nil, "x": nil, "3": boundOf(3), "2,5": boundOf(2.5), "1,000": boundOf(1000), "1,2,3": nil} {
		got := newsPageBound(in)
		if (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Errorf("newsPageBound(%q) = %v", in, got)
		}
	}
}

// A live edition whose query found nothing says so, on desktop and mobile
// alike, where a never-loaded one and the delayed edition still say not ready.
func TestNewspaperPageLoadedEmpty(t *testing.T) {
	withSigMode(t, true, false)
	db, err := timeseries.SQLConfig{Host: "127.0.0.1", Port: 1, User: "none", Password: "none", DBName: "none"}.OpenDB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	prevDB, prevPages := NewNewspaperDB, newspaperPagesPtr.Load()
	t.Cleanup(func() {
		NewNewspaperDB = prevDB
		newspaperPagesPtr.Store(prevPages)
	})
	NewNewspaperDB = db

	loaded := newsInitialPage(t, "spike_score")
	loaded.Loaded = true
	pages := []NewspaperPage{loaded, newsInitialPage(t, "greatest_decrease_listings")}
	newspaperPagesPtr.Store(&pages)

	const empty, notReady = "No entries for this report right now", "This data is not ready yet"
	get := func(query string, cookies ...*http.Cookie) string {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/newspaper?"+query, nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		testSite.Newspaper(rec, req)
		return rec.Body.String()
	}
	for _, tc := range []struct {
		desc, query string
		cookies     []*http.Cookie
		want, not   string
	}{
		{"loaded empty, live", "page=spike_score", nil, empty, notReady},
		{"loaded empty, live, mobile", "page=spike_score", []*http.Cookie{{Name: "MobileView", Value: "true"}}, empty, notReady},
		{"loaded empty, delayed", "page=spike_score&force3day=true", nil, notReady, empty},
		{"never loaded, live", "page=greatest_decrease_listings", nil, notReady, empty},
	} {
		body := get(tc.query, tc.cookies...)
		if !strings.Contains(body, tc.want) || strings.Contains(body, tc.not) {
			t.Errorf("%s: want %q and not %q", tc.desc, tc.want, tc.not)
		}
	}
}

// The front page dates its edition and counts down to the next one, by the
// refresh that follows each day's scores on the host's clock.
func TestFillNewsTimes(t *testing.T) {
	prev, prevSchedule := newsPublishedPtr.Load(), newsSchedule
	t.Cleanup(func() {
		newsPublishedPtr.Store(prev)
		newsSchedule = prevSchedule
	})

	at := func(day, hour, minute int) time.Time {
		return time.Date(2026, 12, day, hour, minute, 0, 0, time.UTC)
	}
	for _, tc := range []struct {
		desc            string
		day             string
		zone            string
		now, last, seen time.Time
		published       time.Time
		next            string
		threeDay        bool
	}{
		{"host on UTC", "2026-12-21", "UTC", at(22, 16, 11), at(22, 15, 33), time.Time{}, at(21, 21, 33), "5 hours, 22 minutes", false},
		{"host behind UTC", "2026-12-21", "America/New_York", at(22, 15, 11), at(22, 14, 33), time.Time{}, at(21, 20, 33), "5 hours, 22 minutes", false},
		{"seen going up", "2026-12-21", "UTC", at(22, 16, 11), at(22, 15, 33), at(21, 18, 33), at(21, 18, 33), "5 hours, 22 minutes", false},
		{"loaded ahead of the refresh", "2026-12-21", "UTC", at(21, 20, 33), at(21, 20, 0), time.Time{}, at(21, 20, 0), "25 hours", false},
		{"late", "2026-12-21", "UTC", at(22, 21, 33), at(22, 18, 33), time.Time{}, at(21, 21, 33), "", false},
		{"the 3-day edition", "2026-12-21", "UTC", at(22, 16, 11), at(22, 15, 33), at(21, 18, 33), at(18, 21, 33), "5 hours, 22 minutes", true},
		{"nothing loaded", "", "UTC", at(22, 16, 11), time.Time{}, time.Time{}, time.Time{}, "", false},
	} {
		schedule, err := cron.Parse("TZ=" + tc.zone + " " + newsCron)
		if err != nil {
			t.Fatal(err)
		}
		newsSchedule = schedule
		newsPublishedPtr.Store(nil)
		if !tc.seen.IsZero() {
			newsPublishedPtr.Store(&tc.seen)
		}
		var pages []NewspaperPage
		if tc.day != "" {
			// Reports land on different days: the newest dates the edition
			pages = []NewspaperPage{
				{Results: []NewspaperResult{{Date: "2026-12-20T00:00:00Z"}}},
				{Results: []NewspaperResult{{Date: tc.day + "T00:00:00Z"}}, Results3Day: []NewspaperResult{{Date: "2026-12-18T00:00:00Z"}}},
			}
		}
		pageVars := PageVars{LastUpdate: tc.last, NewsVars: NewsVars{IsOneDay: !tc.threeDay}}
		fillNewsTimes(&pageVars, pages, tc.now)
		if !pageVars.NewsPublished.Equal(tc.published) || pageVars.NextNews != tc.next {
			t.Errorf("%s: published %s, next in %q, want %s and %q", tc.desc, pageVars.NewsPublished, pageVars.NextNews, tc.published, tc.next)
		}
	}
}

func TestNewsRemaining(t *testing.T) {
	for _, tc := range []struct {
		d    time.Duration
		want string
	}{
		{-time.Minute, ""},
		{0, ""},
		{time.Second, "1 minute"},
		{22 * time.Minute, "22 minutes"},
		{time.Hour, "1 hour"},
		{time.Hour + time.Minute, "1 hour, 1 minute"},
		{5*time.Hour + 21*time.Minute + time.Second, "5 hours, 22 minutes"},
	} {
		if got := newsRemaining(tc.d); got != tc.want {
			t.Errorf("newsRemaining(%s) = %q, want %q", tc.d, got, tc.want)
		}
	}
}

// A refresh that takes a newer day stamps when it went up; the first load and
// a refresh finding the same day do not.
func TestCacheNewspaperStampsANewDay(t *testing.T) {
	prevDB, prevSkip := NewNewspaperDB, SkipNewspaper
	prevPages, prevUpdate, prevPublished := newspaperPagesPtr.Load(), lastNewspaperUpdatePtr.Load(), newsPublishedPtr.Load()
	prevUUIDs := newspaperUUIDsPtr.Load()
	t.Cleanup(func() {
		NewNewspaperDB, SkipNewspaper = prevDB, prevSkip
		newspaperPagesPtr.Store(prevPages)
		lastNewspaperUpdatePtr.Store(prevUpdate)
		newsPublishedPtr.Store(prevPublished)
		newspaperUUIDsPtr.Store(prevUUIDs)
	})
	SkipNewspaper = false
	newsPublishedPtr.Store(nil)
	pages := []NewspaperPage{newsInitialPage(t, "greatest_decrease_listings")}
	newspaperPagesPtr.Store(&pages)

	b := &matcher.Backend{Game: DefaultGame, UUIDs: map[string]*matcher.CardObject{
		"u-ragavan": {Card: matcher.Card{UUID: "u-ragavan", Name: "Ragavan, Nimble Pilferer"}},
	}}
	for _, tc := range []struct {
		day     string
		stamped bool
	}{
		{"2026-12-20", false},
		{"2026-12-20", false},
		{"2026-12-21", true},
	} {
		db := sql.OpenDB(newsRowsConnector{rows: [][]driver.Value{{tc.day, "u-ragavan", "1", "Ragavan", "MH2", "138", "Normal"}}})
		t.Cleanup(func() { db.Close() })
		NewNewspaperDB = db
		newSite().cacheNewspaperWith(b)
		if latest := newsLatest(GetNewspaperPages()); latest != tc.day {
			t.Fatalf("latest day = %q, want %q", latest, tc.day)
		}
		if stamped := newsPublishedPtr.Load() != nil; stamped != tc.stamped {
			t.Errorf("%s: stamped %t, want %t", tc.day, stamped, tc.stamped)
		}
	}
}

// The page reads its report through newsFilter: the bounds now apply, the
// table still pages at 25, and a sort leaves the cached slice in rank order.
func TestNewspaperPageFiltersAndPages(t *testing.T) {
	withSigMode(t, true, false)
	db, err := timeseries.SQLConfig{Host: "127.0.0.1", Port: 1, User: "none", Password: "none", DBName: "none"}.OpenDB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	prevDB, prevPages := NewNewspaperDB, newspaperPagesPtr.Load()
	t.Cleanup(func() {
		NewNewspaperDB = prevDB
		newspaperPagesPtr.Store(prevPages)
	})
	NewNewspaperDB = db

	var rows []NewspaperResult
	for i := 1; i <= 30; i++ {
		rows = append(rows, NewspaperResult{Ranking: i, UUID: fmt.Sprint("u-", i), CardName: fmt.Sprint("Card ", i), Edition: "Bloomburrow", Variant: "Normal", Rarity: "rare", BucketName: "$2+", CurrentPrice: float64(i)})
	}
	pages := []NewspaperPage{newsWithRows(t, "spike_score", rows)}
	newspaperPagesPtr.Store(&pages)

	get := func(query string) string {
		rec := httptest.NewRecorder()
		testSite.Newspaper(rec, httptest.NewRequest(http.MethodGet, "/newspaper?"+query, nil))
		return rec.Body.String()
	}
	rank := func(n int) string { return fmt.Sprintf(`<span class="news-rank">%d</span>`, n) }

	first := get("page=spike_score")
	if !strings.Contains(first, rank(1)) || !strings.Contains(first, rank(25)) || strings.Contains(first, rank(26)) {
		t.Error("page 1 is not ranks 1 to 25")
	}
	second := get("page=spike_score&index=2")
	if !strings.Contains(second, rank(26)) || !strings.Contains(second, rank(30)) || strings.Contains(second, rank(25)) {
		t.Error("page 2 is not ranks 26 to 30")
	}
	bounded := get("page=spike_score&min_price=10&max_price=12")
	for n := 1; n <= 30; n++ {
		if got, want := strings.Contains(bounded, rank(n)), n >= 10 && n <= 12; got != want {
			t.Errorf("min_price=10&max_price=12: rank %d shown %t, want %t", n, got, want)
		}
	}
	if !strings.Contains(bounded, `name="min_price" value="10"`) {
		t.Error("the price inputs are not drawn with the bound")
	}
	zero := get("page=spike_score&min_price=0&max_price=0")
	if !strings.Contains(zero, rank(1)) || !strings.Contains(zero, rank(25)) {
		t.Error("a 0 bound, which the page's links send for none, filtered rows")
	}
	get("page=spike_score&sort=current_price&dir=desc")
	if GetNewspaperPages()[0].Results[0].Ranking != 1 {
		t.Error("the page sorted the cached slice in place")
	}
}

// registeredGames is every game matcher activates through its games
// package, which is what a deployment can be configured as. Read from
// matcher.RegisteredGames() rather than a hand-kept list, so a game whose
// blank import lands here doesn't first need a matching edit in this file.
var registeredGames = matcher.RegisteredGames()

// A game absent from gameMap gets no newspaper, cacheNewspaper logging an
// error on every refresh, so the entry has to exist before an instance of
// that game is stood up.
func TestEveryRegisteredGameIsNamed(t *testing.T) {
	for _, game := range registeredGames {
		name, found := gameMap[game]
		if !found {
			t.Errorf("game %q has no gameMap entry; a deployment of it would serve no newspaper", game)
			continue
		}
		if name == "" {
			t.Errorf("game %q is named by an empty string", game)
		}
	}
}

// TestNewspaperReadCostLive measures what each report costs to serve: it reads
// the live editions from the configured newspaper database, read-only, requests
// every page of each report through the handler as JSON and CSV, and prints a
// markdown table of the sums for docs/api-v2-newspaper.md. Skipped unless asked for:
//
//	NEWSPAPER_LIVE=1 NEWSPAPER_LIVE_CONFIG=config.json go test -run TestNewspaperReadCostLive -v
func TestNewspaperReadCostLive(t *testing.T) {
	if os.Getenv("NEWSPAPER_LIVE") != "1" {
		t.Skip("NEWSPAPER_LIVE not set; skipping the live newspaper cost test")
	}
	skipWithoutDatastore(t)
	path := cmp.Or(os.Getenv("NEWSPAPER_LIVE_CONFIG"), "config.json")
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

	withConfigCopy(t)
	Config().Game = DefaultGame
	withSigMode(t, true, false)
	prevDB, prevSkip := NewNewspaperDB, SkipNewspaper
	prevPages, prevUpdate := newspaperPagesPtr.Load(), lastNewspaperUpdatePtr.Load()
	t.Cleanup(func() {
		NewNewspaperDB, SkipNewspaper = prevDB, prevSkip
		newspaperPagesPtr.Store(prevPages)
		lastNewspaperUpdatePtr.Store(prevUpdate)
	})
	NewNewspaperDB, SkipNewspaper = db, false

	// newspaperRow logs a dropped row through LogPages["Newspaper"], nil
	// under tests unless a page logger is set here.
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	savedLogger := LogPages["Newspaper"]
	t.Cleanup(func() { LogPages["Newspaper"] = savedLogger })
	var logged bytes.Buffer
	LogPages["Newspaper"] = log.New(&logged, "", 0)

	b := backend()
	game := gameMap[Config().Game]
	pages := slices.Clone(newspaperPagesInitial)
	dropped := map[string]int{}
	for i := range pages {
		if pages[i].Query == "" || !pages[i].shown() {
			continue
		}
		query := strings.ReplaceAll(pages[i].Query, "__GAME__", game) + " ORDER BY ranking ASC;"
		start := time.Now()
		before := logged.Len()
		results, err := getResults(context.Background(), b, db, query)
		if err != nil {
			t.Fatalf("%s: %v", pages[i].Option, err)
		}
		dropped[pages[i].Option] = strings.Count(logged.String()[before:], "\n")
		t.Logf("%s: %d rows read in %v", pages[i].Option, len(results), time.Since(start).Round(time.Millisecond))
		pages[i].Results = results
		pages[i].AvailableEditions, pages[i].PossibleFinish = newspaperFilterValues(results)
	}
	newspaperPagesPtr.Store(&pages)
	SetLastNewspaperUpdate(time.Now())

	fmt.Println("| report | rows | JSON bytes | JSON gzip | CSV bytes | CSV gzip | JSON ms | CSV ms |")
	fmt.Println("|---|---|---|---|---|---|---|---|")
	for _, page := range newsReports() {
		jsonSize, jsonGzip, jsonTime := newsLiveSum(t, "/api/v2/newspaper/"+page.Option+".json")
		csvSize, csvGzip, csvTime := newsLiveSum(t, "/api/v2/newspaper/"+page.Option+".csv")
		fmt.Printf("| %s | %d | %d | %d | %d | %d | %.1f | %.1f |\n", page.Option, len(page.Results),
			jsonSize, jsonGzip, csvSize, csvGzip,
			float64(jsonTime.Microseconds())/1000, float64(csvTime.Microseconds())/1000)
	}

	fmt.Print("dropped (failed match):")
	for _, page := range newsReports() {
		fmt.Printf(" %s=%d", page.Option, dropped[page.Option])
	}
	fmt.Println()
}

// newsLiveSum requests every page of a report in one format and sums the
// bytes, the gzipped bytes and the handler time; the first page names the count.
func newsLiveSum(t *testing.T, target string) (size, gzipped int, elapsed time.Duration) {
	t.Helper()
	pages := 1
	for n := 1; n <= pages; n++ {
		rec, took := newsLiveGet(t, target+"?page="+strconv.Itoa(n))
		if n == 1 {
			pages = newsLivePages(t, target, rec)
		}
		size += rec.Body.Len()
		gzipped += gzipSize(rec.Body.Bytes())
		elapsed += took
	}
	return size, gzipped, elapsed
}

// newsLivePages reads a first page's page count: X-MTGBAN-Pages on CSV, meta.pages on JSON.
func newsLivePages(t *testing.T, target string, rec *httptest.ResponseRecorder) int {
	t.Helper()
	var pages int
	if h := rec.Header().Get("X-MTGBAN-Pages"); h != "" {
		pages, _ = strconv.Atoi(h)
	} else {
		var out struct {
			Meta struct {
				Pages int `json:"pages"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		pages = out.Meta.Pages
	}
	if pages < 1 {
		t.Fatalf("%s: no page count on the first page", target)
	}
	return pages
}

// newsLiveGet serves one request through the handler and times it.
func newsLiveGet(t *testing.T, target string) (*httptest.ResponseRecorder, time.Duration) {
	t.Helper()
	rec := httptest.NewRecorder()
	start := time.Now()
	testSite.NewspaperAPI(rec, httptest.NewRequest(http.MethodGet, target, nil))
	elapsed := time.Since(start)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d: %s", target, rec.Code, rec.Body.String())
	}
	return rec, elapsed
}

// gzipSize is a body's size gzipped at the default level.
func gzipSize(body []byte) int {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(body)
	zw.Close()
	return buf.Len()
}

// The SYP list has a row per card and condition, its buy price and quantity
// as the row's, and sorts newest edition first by default, by name, by
// quantity or by price; one card's conditions keep their order.
func TestSYPOrder(t *testing.T) {
	skipWithoutDatastore(t)
	t.Parallel()
	b := backend()
	printing := func(set, name string) string {
		t.Helper()
		ed, err := b.GetSet(set)
		if err != nil {
			t.Fatalf("%s: %v", set, err)
		}
		for _, card := range ed.Cards {
			co, err := b.GetUUID(card.UUID)
			if err == nil && co.Name == name && !co.Foil && !co.Etched {
				return co.UUID
			}
		}
		t.Fatalf("no %s in %s", name, set)
		return ""
	}
	bolt := printing("LEA", "Lightning Bolt")
	counter := printing("TMP", "Counterspell")
	elves := printing("M19", "Llanowar Elves")
	syp := mtgban.BuylistRecord{
		bolt:    {{Conditions: "NM", BuyPrice: 1, Quantity: 2, URL: "bolt"}},
		counter: {{Conditions: "SP", BuyPrice: 3, Quantity: 5}, {Conditions: "NM", BuyPrice: 4, Quantity: 1}},
		elves:   {{Conditions: "NM", BuyPrice: 2, Quantity: 3}},
	}

	type row struct {
		card string
		cond mtgban.Condition
	}
	for _, tc := range []struct {
		sorting string
		want    []row
	}{
		{"", []row{{elves, "NM"}, {counter, "NM"}, {counter, "SP"}, {bolt, "NM"}}},
		{"alpha", []row{{counter, "NM"}, {counter, "SP"}, {bolt, "NM"}, {elves, "NM"}}},
		{"available", []row{{counter, "SP"}, {elves, "NM"}, {bolt, "NM"}, {counter, "NM"}}},
		{"sell_price", []row{{counter, "NM"}, {counter, "SP"}, {elves, "NM"}, {bolt, "NM"}}},
	} {
		arbit := sypEntries(syp)
		sortSYP(b, arbit, tc.sorting)
		var got []row
		for _, entry := range arbit {
			got = append(got, row{entry.CardID, entry.InventoryEntry.Conditions})
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("sort %q: got %v, want %v", tc.sorting, got, tc.want)
		}
	}

	rows := sypEntries(syp)
	entry := rows[slices.IndexFunc(rows, func(e mtgban.ArbitEntry) bool { return e.CardID == bolt })]
	if entry.InventoryEntry.Price != 1 || entry.InventoryEntry.Quantity != 2 || entry.Quantity != 2 || entry.InventoryEntry.URL != "bolt" {
		t.Errorf("the buylist entry did not carry over: %+v", entry)
	}
}
