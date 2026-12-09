package auctionlots

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
)

var testNow = time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)

// fakeSource hands LoadFrom the rows a test chooses.
type fakeSource struct {
	lots []Lot
	seen time.Time
	// lotsSeen, if set, is what seen becomes once the lots are read: a crawl
	// landing between the two reads.
	lotsSeen time.Time
	lotsErr  error
	seenErr  error
	gotGame  string
	gotHouse string
}

func (f *fakeSource) Lots(_ context.Context, source, newspaperGame string, _ time.Time) ([]Lot, error) {
	f.gotHouse, f.gotGame = source, newspaperGame
	if !f.lotsSeen.IsZero() {
		f.seen = f.lotsSeen
	}
	return f.lots, f.lotsErr
}

func (f *fakeSource) LastSeen(context.Context, string, string, time.Time) (time.Time, error) {
	return f.seen, f.seenErr
}

// cardOf resolves product 1000+n, any printing, to the card "card-n", and
// nothing else, as a datastore holding a few products would.
func cardOf(productID int64, printing string) string {
	if productID < 1000 || productID > 1099 || printing == "" {
		return ""
	}
	return "card-" + string(rune('a'+productID-1000))
}

func lot(id string, product int64, grader string, grade float64, label string, bid float64) Lot {
	return Lot{
		ID: id, URL: "https://house.example/lot/" + id, Grader: grader,
		VerdictGrade: sql.NullFloat64{Float64: grade, Valid: true},
		Label:        label,
		CurrentBid:   sql.NullFloat64{Float64: bid, Valid: bid > 0},
		StartingBid: sql.NullFloat64{
			Float64: 1, Valid: true,
		},
		Bids:       3,
		EndsAt:     testNow.Add(2 * time.Hour),
		PremiumPct: sql.NullFloat64{Float64: 20, Valid: true},
		ProductID:  product, Printing: "Holofoil", Currency: "USD",
	}
}

func load(t *testing.T, src *fakeSource) (mtgban.Seller, time.Time, map[string]int) {
	t.Helper()
	seller, read, skipped, err := loadWith(context.Background(), src, cardOf, matcher.GamePokemon, "Pokemon", Houses()["fanatics"], testNow)
	if err != nil {
		t.Fatal(err)
	}
	return seller, read, skipped
}

func entries(seller mtgban.Seller) int {
	count := 0
	for _, list := range seller.Inventory() {
		count += len(list)
	}
	return count
}

func TestLoadBuildsOneEntryPerLotWithEveryField(t *testing.T) {
	src := &fakeSource{seen: testNow.Add(-time.Minute), lots: []Lot{lot("L1", 1000, "PSA", 10, "", 150)}}
	seller, read, skipped := load(t, src)

	info := seller.Info()
	if info.Name != "Fanatics Collect" || info.Shorthand != "FCAuction" || !info.GradedMode || !info.AuctionMode || info.Game != matcher.GamePokemon {
		t.Errorf("info %+v", info)
	}
	if info.InventoryTimestamp == nil || !info.InventoryTimestamp.Equal(src.seen) || !read.Equal(src.seen) {
		t.Errorf("timestamp %v, read %v, want %v", info.InventoryTimestamp, read, src.seen)
	}
	if len(skipped) != 0 {
		t.Errorf("skipped %v", skipped)
	}
	if src.gotHouse != "fanatics" || src.gotGame != "Pokemon" {
		t.Errorf("read %q under %q, want fanatics under the newspaper's Pokemon", src.gotHouse, src.gotGame)
	}
	list := seller.Inventory()["card-a"]
	if len(list) != 1 {
		t.Fatalf("entries %+v", seller.Inventory())
	}
	got := list[0]
	if got.Price != 150 || got.Quantity != 1 || got.URL != "https://house.example/lot/L1" || got.OriginalID != "L1" || got.InstanceID != "L1" {
		t.Errorf("entry %+v", got)
	}
	if got.Slab == nil || *got.Slab != (mtgban.Slab{Grader: "PSA", Score: 10}) || got.Conditions != mtgban.NM {
		t.Errorf("slab %+v, conditions %q", got.Slab, got.Conditions)
	}
	want := map[string]float64{"bids": 3, "endsAt": float64(testNow.Add(2 * time.Hour).Unix()), "premiumPct": 20}
	if len(got.ExtraValues) != 3 || got.ExtraValues["bids"] != want["bids"] || got.ExtraValues["endsAt"] != want["endsAt"] || got.ExtraValues["premiumPct"] != want["premiumPct"] {
		t.Errorf("extra values %v, want %v", got.ExtraValues, want)
	}
}

func TestLoadKeepsTwoLotsOfTheSameCardAndGradeApart(t *testing.T) {
	src := &fakeSource{seen: testNow, lots: []Lot{lot("L1", 1000, "PSA", 9, "", 40), lot("L2", 1000, "PSA", 9, "", 40)}}
	seller, _, _ := load(t, src)
	if got := seller.Inventory()["card-a"]; len(got) != 2 || got[0].InstanceID == got[1].InstanceID {
		t.Errorf("entries %+v, want two of different lots", got)
	}
}

func TestLoadPricesANoBidLotAtItsStartingBid(t *testing.T) {
	noBid := lot("L1", 1000, "CGC", 9.5, "", 0)
	noBid.StartingBid = sql.NullFloat64{Float64: 25, Valid: true}
	noBid.Bids = 0
	zeroBid := lot("L2", 1001, "CGC", 9.5, "", 0)
	zeroBid.CurrentBid = sql.NullFloat64{Float64: 0, Valid: true}
	zeroBid.Bids = 0
	zeroBid.StartingBid = sql.NullFloat64{Float64: 30, Valid: true}
	src := &fakeSource{seen: testNow, lots: []Lot{noBid, zeroBid}}
	seller, _, _ := load(t, src)
	if got := seller.Inventory()["card-a"][0]; got.Price != 25 || got.ExtraValues["bids"] != 0 {
		t.Errorf("no-bid entry %+v, want the starting bid and no bids", got)
	}
	if got := seller.Inventory()["card-b"][0]; got.Price != 30 {
		t.Errorf("zero-bid entry %+v, want the starting bid", got)
	}
}

// A lot with bids but no current bid stated would be shown at a price below
// what it has reached: it is skipped under price, not shown at its starting bid.
func TestLoadSkipsALotWithBidsAndNoCurrentBid(t *testing.T) {
	bidOnly := lot("L1", 1000, "PSA", 10, "", 0)
	bidOnly.StartingBid = sql.NullFloat64{Float64: 25, Valid: true}
	bidOnly.Bids = 2
	bidZero := lot("L2", 1001, "PSA", 10, "", 0)
	bidZero.CurrentBid = sql.NullFloat64{Float64: 0, Valid: true}
	bidZero.Bids = 1
	seller, _, skipped := load(t, &fakeSource{seen: testNow, lots: []Lot{bidOnly, bidZero}})
	if entries(seller) != 0 || skipped[skipPrice] != 2 {
		t.Errorf("entries %d, skipped %v, want both under price", entries(seller), skipped)
	}
}

// Where the title and the house's grade field disagree (a CGC label on the old
// scale, "9.5", that the house's field converted to 10) the verdict settles it
// and holds the title's grade: the lot is published at the verdict's grade. A
// verdict with no grade falls back to the house's field.
func TestLoadPublishesTheVerdictsGrade(t *testing.T) {
	mismatch := lot("L1", 1000, "CGC", 9.5, "", 90) // the verdict's grade
	mismatch.HouseGrade = sql.NullFloat64{Float64: 10, Valid: true}
	fallback := lot("L2", 1001, "CGC", 0, "", 90)
	fallback.VerdictGrade = sql.NullFloat64{}
	fallback.HouseGrade = sql.NullFloat64{Float64: 8, Valid: true}
	agree := lot("L3", 1002, "CGC", 10, "", 90)
	agree.HouseGrade = sql.NullFloat64{Float64: 10, Valid: true}
	seller, _, skipped := load(t, &fakeSource{seen: testNow, lots: []Lot{mismatch, fallback, agree}})
	if len(skipped) != 0 {
		t.Fatalf("skipped %v", skipped)
	}
	for card, want := range map[string]float64{"card-a": 9.5, "card-b": 8, "card-c": 10} {
		got := seller.Inventory()[card]
		if len(got) != 1 || got[0].Slab.Score != want {
			t.Errorf("%s: %+v, want a slab graded %v", card, got, want)
		}
	}
}

func TestLoadDropsALotThatIsNotOpenForBids(t *testing.T) {
	ended := lot("L1", 1000, "PSA", 10, "", 10)
	ended.EndsAt = testNow.Add(-time.Second)
	endsNow := lot("L2", 1001, "PSA", 10, "", 10)
	endsNow.EndsAt = testNow
	noEnd := lot("L3", 1002, "PSA", 10, "", 10)
	noEnd.EndsAt = time.Time{}
	preview := lot("L4", 1003, "PSA", 10, "", 10)
	preview.StartsAt = sql.NullTime{Time: testNow.Add(time.Hour), Valid: true}
	started := lot("L5", 1004, "PSA", 10, "", 10)
	started.StartsAt = sql.NullTime{Time: testNow.Add(-time.Hour), Valid: true}
	src := &fakeSource{seen: testNow, lots: []Lot{ended, endsNow, noEnd, preview, started}}
	seller, _, skipped := load(t, src)
	if entries(seller) != 1 || len(seller.Inventory()["card-e"]) != 1 {
		t.Errorf("inventory %+v, want the started lot alone", seller.Inventory())
	}
	if skipped[skipEnds] != 3 || skipped[skipNotStart] != 1 {
		t.Errorf("skipped %v, want 3 ended or endless and 1 not started", skipped)
	}
}

func TestLoadShowsAnSGCLotAsNMUnderItsScore(t *testing.T) {
	src := &fakeSource{seen: testNow, lots: []Lot{lot("L1", 1000, "SGC", 9.5, "", 60)}}
	seller, _, skipped := load(t, src)
	got := seller.Inventory()["card-a"]
	if len(got) != 1 || len(skipped) != 0 {
		t.Fatalf("entries %+v, skipped %v", seller.Inventory(), skipped)
	}
	if *got[0].Slab != (mtgban.Slab{Grader: "SGC", Score: 9.5}) || got[0].Conditions != mtgban.NM {
		t.Errorf("slab %+v, conditions %q", got[0].Slab, got[0].Conditions)
	}
}

func TestLoadFoldsAGradeToItsCondition(t *testing.T) {
	src := &fakeSource{seen: testNow, lots: []Lot{lot("L1", 1000, "PSA", 7, "", 20), lot("L2", 1001, "BGS", 9.5, "", 20)}}
	seller, _, _ := load(t, src)
	psa := seller.Inventory()["card-a"][0]
	want, _ := psa.Slab.Fold()
	if psa.Conditions != want {
		t.Errorf("PSA 7 is %q, Fold says %q", psa.Conditions, want)
	}
	if want == "" {
		t.Error("a PSA 7 should fold")
	}
	bgs := seller.Inventory()["card-b"][0]
	if bgs.Slab == nil || *bgs.Slab != (mtgban.Slab{Grader: "BGS", Score: 9.5}) {
		t.Fatalf("BGS slab %+v", bgs.Slab)
	}
	wantBGS, folds := bgs.Slab.Fold()
	if !folds || bgs.Conditions != wantBGS {
		t.Errorf("BGS 9.5 is %q, Fold says %q (folds %v)", bgs.Conditions, wantBGS, folds)
	}
}

// The verdict's label vocabulary is the site's (gemMint, pristine, blackLabel,
// perfect), the slab's is the stores' wording, the same one the Graded page's
// sales use: gemMint is the plain score.
func TestLoadTranslatesEachLabel(t *testing.T) {
	cases := []struct{ label, want string }{
		{"", ""},
		{"gemMint", ""},
		{"pristine", "Pristine"},
		{"blackLabel", "Black Label"},
		{"perfect", "Perfect"},
	}
	for i, c := range cases {
		src := &fakeSource{seen: testNow, lots: []Lot{lot("L1", 1000+int64(i), "BGS", 10, c.label, 90)}}
		seller, _, skipped := load(t, src)
		got := seller.Inventory()[cardOf(1000+int64(i), "x")]
		if len(got) != 1 || len(skipped) != 0 {
			t.Errorf("label %q: entries %+v, skipped %v", c.label, got, skipped)
			continue
		}
		if got[0].Slab.Label != c.want {
			t.Errorf("label %q is %q, want %q", c.label, got[0].Slab.Label, c.want)
		}
	}
}

func TestLoadCountsALabelItDoesNotKnow(t *testing.T) {
	src := &fakeSource{seen: testNow, lots: []Lot{lot("L1", 1000, "BGS", 10, "Black Label", 90), lot("L2", 1001, "BGS", 10, "gold", 90)}}
	seller, _, skipped := load(t, src)
	if entries(seller) != 0 || skipped[skipLabel] != 2 {
		t.Errorf("entries %d, skipped %v: a label outside the vocabulary is counted, not passed through", entries(seller), skipped)
	}
}

// A signed item's authentication is not a card grade: PSA/DNA is never shown
// as PSA, and so is not a grader the Graded page lists.
func TestLoadSkipsAGraderTheStoresDoNotList(t *testing.T) {
	var lots []Lot
	for i, grader := range []string{"PSA/DNA", "BVG", "ACE", "Factory Sealed", ""} {
		lots = append(lots, lot("L"+grader, 1000+int64(i), grader, 9, "", 50))
	}
	lots = append(lots, lot("ok", 1010, "cgc", 9, "", 50))
	src := &fakeSource{seen: testNow, lots: lots}
	seller, _, skipped := load(t, src)
	if skipped[skipGrader] != 5 {
		t.Errorf("skipped %v, want 5 under the grader", skipped)
	}
	if entries(seller) != 1 {
		t.Fatalf("inventory %+v", seller.Inventory())
	}
	for _, list := range seller.Inventory() {
		if list[0].Slab.Grader != "CGC" {
			t.Errorf("slab %+v, want the grader's own spelling", list[0].Slab)
		}
	}
	if len(seller.Inventory()["card-a"]) != 0 {
		t.Error("PSA/DNA was published")
	}
}

func TestLoadCountsWhatItCannotPublish(t *testing.T) {
	noGrade := lot("L1", 1000, "PSA", 0, "", 10)
	noGrade.VerdictGrade = sql.NullFloat64{}
	noPrice := lot("L2", 1001, "PSA", 10, "", 0)
	noPrice.StartingBid = sql.NullFloat64{}
	euros := lot("L3", 1002, "PSA", 10, "", 10)
	euros.Currency = "EUR"
	noCard := lot("L4", 1500, "PSA", 10, "", 10)
	oddGrade := lot("L5", 1003, "PSA", 8.7, "", 10)
	src := &fakeSource{seen: testNow, lots: []Lot{noGrade, noPrice, euros, noCard, oddGrade}}
	seller, _, skipped := load(t, src)
	want := map[string]int{skipGrade: 1, skipPrice: 1, skipCurrency: 1, skipCard: 1, skipEntry: 1}
	if entries(seller) != 0 || len(skipped) != len(want) {
		t.Fatalf("entries %d, skipped %v", entries(seller), skipped)
	}
	for reason, n := range want {
		if skipped[reason] != n {
			t.Errorf("skipped %v, want %d under %s", skipped, n, reason)
		}
	}
}

// A negative bid count or buyer's premium from the crawl is refused here, the
// one place an entry is made, so the page reads the values as written.
func TestLoadSkipsANegativeBidCountOrPremium(t *testing.T) {
	negBids := lot("L1", 1000, "PSA", 10, "", 10)
	negBids.Bids = -1
	negPremium := lot("L2", 1001, "PSA", 10, "", 10)
	negPremium.PremiumPct = sql.NullFloat64{Float64: -5, Valid: true}
	noPremium := lot("L3", 1002, "PSA", 10, "", 10)
	noPremium.PremiumPct = sql.NullFloat64{}
	src := &fakeSource{seen: testNow, lots: []Lot{negBids, negPremium, noPremium}}
	seller, _, skipped := load(t, src)
	if entries(seller) != 1 || len(seller.Inventory()["card-c"]) != 1 {
		t.Errorf("inventory %+v, want the lot with no premium stated alone", seller.Inventory())
	}
	if len(skipped) != 1 || skipped[skipNegative] != 2 {
		t.Errorf("skipped %v, want 2 under %s", skipped, skipNegative)
	}
}

func TestLoadAnswersAnEmptySellerForNoRows(t *testing.T) {
	src := &fakeSource{seen: testNow.Add(-time.Hour)}
	seller, read, skipped := load(t, src)
	if entries(seller) != 0 || len(skipped) != 0 || !read.Equal(src.seen) || !seller.Info().AuctionMode {
		t.Errorf("seller %+v with %d entries, read %v, skipped %v", seller.Info(), entries(seller), read, skipped)
	}
}

// The sighting is read after the lots, so a crawl landing between the two
// reads is no older than the lots it wrote, and a fresh house is not stale.
func TestLoadReadsTheSightingAfterTheLots(t *testing.T) {
	src := &fakeSource{seen: testNow.Add(-2 * StaleAfter), lotsSeen: testNow.Add(-time.Minute)}
	_, read, _ := load(t, src)
	if !read.Equal(src.lotsSeen) {
		t.Errorf("read %v, want %v, the sighting after the lots", read, src.lotsSeen)
	}
}

func TestLoadReportsAReadThatFailed(t *testing.T) {
	boom := errors.New("boom")
	for _, src := range []*fakeSource{{lotsErr: boom}, {seenErr: boom}} {
		seller, _, _, err := loadWith(context.Background(), src, cardOf, matcher.GamePokemon, "Pokemon", Houses()["fanatics"], testNow)
		if !errors.Is(err, boom) || seller != nil {
			t.Errorf("seller %v, err %v", seller, err)
		}
	}
	_, _, _, err := loadWith(context.Background(), &fakeSource{}, cardOf, matcher.GamePokemon, "Nonesuch", Houses()["fanatics"], testNow)
	if err == nil || !strings.Contains(err.Error(), "Nonesuch") {
		t.Errorf("a game with no newspaper name gave %v", err)
	}
}

// The query's text is what keeps a stale verdict, a lot not open yet, a lot
// the crawl stopped seeing and a lot of another game out; these are the clauses the fake source cannot test.
func TestLotsQueryHoldsEachGuard(t *testing.T) {
	for _, clause := range []string{
		"m.kind = 'lot'", "m.status = 'matched'", "m.matched_at >= l.updated_at", "l.status = 'live'",
		"l.ends_at > $3", "l.starts_at <= $3", "l.source = $1", "l.game = $2", "l.last_seen_at >= $4",
		"m.tcgplayer_product_id IS NOT NULL", "m.printing IS NOT NULL",
	} {
		if !strings.Contains(lotsQuery, clause) {
			t.Errorf("lotsQuery lacks %q", clause)
		}
	}
	// A house's newest sighting is of a lot still open, so a house between
	// auctions has none and a stopped crawl an aging one.
	for _, clause := range []string{"source = $1", "game = $2", "status = 'live'", "ends_at > $3"} {
		if !strings.Contains(seenQuery, clause) {
			t.Errorf("seenQuery lacks %q", clause)
		}
	}
}

// queryDB answers the two queries with canned rows, to read a Database.
type queryDB struct {
	args map[string][]driver.Value
	lots [][]driver.Value
	seen driver.Value
}

func (d *queryDB) Connect(context.Context) (driver.Conn, error) { return queryConn{d}, nil }
func (d *queryDB) Driver() driver.Driver                        { return nil }

type queryConn struct{ d *queryDB }

func (c queryConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("no prepare") }
func (c queryConn) Close() error                        { return nil }
func (c queryConn) Begin() (driver.Tx, error)           { return nil, errors.New("no begin") }

func (c queryConn) QueryContext(_ context.Context, query string, named []driver.NamedValue) (driver.Rows, error) {
	args := make([]driver.Value, len(named))
	for i, n := range named {
		args[i] = n.Value
	}
	if c.d.args == nil {
		c.d.args = map[string][]driver.Value{}
	}
	switch query {
	case lotsQuery:
		c.d.args["lots"] = args
		return &queryRows{cols: len(c.d.lots[0]), vals: c.d.lots}, nil
	case seenQuery:
		c.d.args["seen"] = args
		return &queryRows{cols: 1, vals: [][]driver.Value{{c.d.seen}}}, nil
	}
	return nil, errors.New("unexpected query")
}

type queryRows struct {
	cols int
	vals [][]driver.Value
	at   int
}

func (r *queryRows) Columns() []string {
	cols := make([]string, r.cols)
	for i := range cols {
		cols[i] = "c"
	}
	return cols
}
func (r *queryRows) Close() error { return nil }
func (r *queryRows) Next(dest []driver.Value) error {
	if r.at >= len(r.vals) {
		return io.EOF
	}
	copy(dest, r.vals[r.at])
	r.at++
	return nil
}

// selectList is the expressions between SELECT and FROM of query, split on the
// commas outside parentheses, spaces collapsed.
func selectList(query string) []string {
	body := query[strings.Index(query, "SELECT")+len("SELECT") : strings.Index(query, "FROM")]
	var exprs []string
	depth, start := 0, 0
	for i, r := range body {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				exprs = append(exprs, strings.Join(strings.Fields(body[start:i]), " "))
				start = i + 1
			}
		}
	}
	return append(exprs, strings.Join(strings.Fields(body[start:]), " "))
}

// Each SELECT expression of lotsQuery is handed its own value, found by the
// expression's text, and must land in the Lot field of that name: swapping two
// columns in the query, or two destinations in the scan, fails here, and a new
// column must be given a value.
func TestDatabaseReadsEachColumnIntoItsField(t *testing.T) {
	ends, starts := testNow.Add(time.Hour), testNow.Add(-time.Hour)
	byExpr := map[string]driver.Value{
		"l.lot_id":            "LOT",
		"coalesce(l.url, '')": "https://url",
		"coalesce(nullif(m.grader, ''), nullif(l.grader, ''), '')": "GRADER",
		"m.grade": 9.5,
		"l.grade": 9.0,
		"coalesce(CASE WHEN m.grade IS NULL OR m.grade = l.grade THEN nullif(l.grade_label, '') END, m.grade_label, '')": "LABEL",
		"l.current_bid":            12.5,
		"l.starting_bid":           7.5,
		"coalesce(l.bid_count, 0)": int64(4),
		"l.ends_at":                ends,
		"l.starts_at":              starts,
		"l.buyer_premium_pct":      22.0,
		"m.tcgplayer_product_id":   int64(1234),
		"m.printing":               "PRINTING",
		"l.currency":               "CURRENCY",
	}
	exprs := selectList(lotsQuery)
	row := make([]driver.Value, len(exprs))
	for i, expr := range exprs {
		value, known := byExpr[expr]
		if !known {
			t.Fatalf("column %d, %q, has no test value: give it one and the field it lands in", i, expr)
		}
		row[i] = value
	}
	if len(exprs) != len(byExpr) {
		t.Errorf("%d columns selected, %d expected", len(exprs), len(byExpr))
	}
	db := &queryDB{seen: testNow, lots: [][]driver.Value{row}}
	d := Database{sql.OpenDB(db)}
	lots, err := d.Lots(context.Background(), "fanatics", "Pokemon", testNow)
	if err != nil {
		t.Fatal(err)
	}
	want := Lot{
		ID: "LOT", URL: "https://url", Grader: "GRADER", VerdictGrade: sql.NullFloat64{Float64: 9.5, Valid: true}, HouseGrade: sql.NullFloat64{Float64: 9, Valid: true}, Label: "LABEL",
		CurrentBid: sql.NullFloat64{Float64: 12.5, Valid: true}, StartingBid: sql.NullFloat64{Float64: 7.5, Valid: true},
		Bids: 4, EndsAt: ends, StartsAt: sql.NullTime{Time: starts, Valid: true},
		PremiumPct: sql.NullFloat64{Float64: 22, Valid: true}, ProductID: 1234, Printing: "PRINTING",
		Currency: "CURRENCY",
	}
	if len(lots) != 1 || lots[0] != want {
		t.Errorf("lots %+v, want %+v", lots, want)
	}
	got := db.args["lots"]
	if len(got) != 4 || got[0] != "fanatics" || got[1] != "Pokemon" || got[3] != testNow.Add(-StaleAfter) {
		t.Errorf("args %v, want the house, the game, now and %v before it", got, StaleAfter)
	}
	seen, err := d.LastSeen(context.Background(), "fanatics", "Pokemon", testNow)
	if err != nil || !seen.Equal(testNow) {
		t.Errorf("seen %v, %v", seen, err)
	}
	if got := db.args["seen"]; len(got) != 3 || got[0] != "fanatics" || got[1] != "Pokemon" || got[2] != testNow {
		t.Errorf("seen args %v, want the house, the game and now", got)
	}
	db.seen = nil
	seen, err = d.LastSeen(context.Background(), "fanatics", "Pokemon", testNow)
	if err != nil || !seen.IsZero() {
		t.Errorf("a house with no lot open: %v, %v", seen, err)
	}
}

// loadHouse is load for another house than Fanatics.
func loadHouse(t *testing.T, src *fakeSource, source string) (mtgban.Seller, map[string]int) {
	t.Helper()
	seller, _, skipped, err := loadWith(context.Background(), src, cardOf, matcher.GamePokemon, "Pokemon", Houses()[source], testNow)
	if err != nil {
		t.Fatal(err)
	}
	return seller, skipped
}

// Goldin stores a Preview lot as live with a start in the future. The query
// holds it back (TestLotsQueryHoldsEachGuard) and so does the loader, for
// every house alike: it is Fanatics' next-week rule too.
func TestLoadHoldsBackAGoldinPreviewLot(t *testing.T) {
	preview := lot("G1", 1000, "PSA", 10, "", 0)
	preview.Bids = 0
	preview.StartingBid = sql.NullFloat64{Float64: 100, Valid: true}
	preview.StartsAt = sql.NullTime{Time: testNow.Add(3 * 24 * time.Hour), Valid: true}
	preview.PremiumPct = sql.NullFloat64{Float64: 22, Valid: true}
	open := lot("G2", 1001, "PSA", 9, "", 40)
	open.StartsAt = sql.NullTime{Time: testNow.Add(-time.Hour), Valid: true}
	open.PremiumPct = sql.NullFloat64{Float64: 22, Valid: true}
	src := &fakeSource{seen: testNow, lots: []Lot{preview, open}}
	seller, skipped := loadHouse(t, src, "goldin")
	if src.gotHouse != "goldin" || entries(seller) != 1 || skipped[skipNotStart] != 1 {
		t.Errorf("read %q, entries %d, skipped %v: want the open lot only and the preview under notstart", src.gotHouse, entries(seller), skipped)
	}
	if info := seller.Info(); info.Name != "Goldin" || info.Shorthand != "GDAuction" {
		t.Errorf("info %+v", info)
	}
	if got := seller.Inventory()["card-b"]; len(got) != 1 || got[0].ExtraValues[ExtraPremiumPct] != 22 {
		t.Errorf("goldin's lot %+v, want its own premium of 22", got)
	}
}

// Alt states no buyer's premium on any lot: the key is absent, not zero.
func TestLoadOmitsAnAltPremiumItDoesNotState(t *testing.T) {
	alt := lot("A1", 1000, "PSA", 10, "", 75)
	alt.URL = "https://alt.xyz/itm/7b22bcdf-548d-43a2-afcd-0e9449e093cb"
	alt.PremiumPct = sql.NullFloat64{}
	src := &fakeSource{seen: testNow, lots: []Lot{alt}}
	seller, skipped := loadHouse(t, src, "alt")
	if len(skipped) != 0 || entries(seller) != 1 {
		t.Fatalf("entries %d, skipped %v", entries(seller), skipped)
	}
	got := seller.Inventory()["card-a"][0]
	if _, has := got.ExtraValues[ExtraPremiumPct]; has {
		t.Errorf("extra values %v carry a premium Alt never stated", got.ExtraValues)
	}
	if got.ExtraValues[ExtraBids] != 3 || got.URL != alt.URL {
		t.Errorf("entry %+v", got)
	}
	if info := seller.Info(); info.Name != "Alt" || info.Shorthand != "ALTAuction" {
		t.Errorf("info %+v", info)
	}
}

// Alt lots have no starting bid: one with no bids and no current bid has no
// price, and is counted under price, not shown at 0.
func TestLoadSkipsAnAltLotWithNoPrice(t *testing.T) {
	noPrice := lot("A1", 1000, "PSA", 10, "", 0)
	noPrice.Bids = 0
	noPrice.StartingBid = sql.NullFloat64{}
	noPrice.PremiumPct = sql.NullFloat64{}
	// Alt's own price of an unbid lot is its current bid, with no starting bid.
	priced := lot("A2", 1001, "PSA", 10, "", 30)
	priced.Bids = 0
	priced.StartingBid = sql.NullFloat64{}
	priced.PremiumPct = sql.NullFloat64{}
	src := &fakeSource{seen: testNow, lots: []Lot{noPrice, priced}}
	seller, skipped := loadHouse(t, src, "alt")
	if skipped[skipPrice] != 1 || entries(seller) != 1 {
		t.Errorf("entries %d, skipped %v, want one priced lot and one under price", entries(seller), skipped)
	}
	if got := seller.Inventory()["card-b"]; len(got) != 1 || got[0].Price != 30 {
		t.Errorf("priced lot %+v", got)
	}
}

// The labels Alt's rows hold are "", pristine and blackLabel: each maps, and
// one outside the vocabulary is counted.
func TestLoadMapsTheLabelsAltHolds(t *testing.T) {
	src := &fakeSource{seen: testNow, lots: []Lot{
		lot("A1", 1000, "CGC", 10, "pristine", 50),
		lot("A2", 1001, "BGS", 10, "blackLabel", 50),
		lot("A3", 1002, "PSA", 10, "", 50),
		lot("A4", 1003, "TAG", 10, "", 50),
		lot("A5", 1004, "BGS", 10, "Black Label", 50),
	}}
	seller, skipped := loadHouse(t, src, "alt")
	if skipped[skipLabel] != 1 || entries(seller) != 4 {
		t.Errorf("entries %d, skipped %v", entries(seller), skipped)
	}
	if got := seller.Inventory()["card-a"][0].Slab; got.Label != "Pristine" {
		t.Errorf("slab %+v", got)
	}
	if got := seller.Inventory()["card-b"][0].Slab; got.Label != "Black Label" {
		t.Errorf("slab %+v", got)
	}
}

// A lot with no URL is still an entry, with an empty URL.
func TestLoadKeepsALotWithNoURL(t *testing.T) {
	bare := lot("A1", 1000, "PSA", 10, "", 50)
	bare.URL = ""
	seller, skipped := loadHouse(t, &fakeSource{seen: testNow, lots: []Lot{bare}}, "alt")
	if len(skipped) != 0 || entries(seller) != 1 || seller.Inventory()["card-a"][0].URL != "" {
		t.Errorf("entries %d, skipped %v", entries(seller), skipped)
	}
}
