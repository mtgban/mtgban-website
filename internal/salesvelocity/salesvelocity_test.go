package salesvelocity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/mtgban/mtgban-website/internal/currency"
)

// snapshotOf is a load of cards.
func snapshotOf(cards map[string]*Sales) *Snapshot {
	return &Snapshot{Day: time.Date(2026, 10, 12, 0, 0, 0, 0, time.UTC), Cards: cards, Window: Window}
}

// TestBuild keys the pairs by card, adds up pairs on one card,
// keeps a year's sale with no sale in the window, and drops unmatched pairs.
func TestBuild(t *testing.T) {
	day := func(m time.Month, d int) time.Time { return time.Date(2026, m, d, 0, 0, 0, 0, time.UTC) }
	rows := []salesRow{
		{ProductID: 1, Variant: "Normal", Copies: 69, Orders: 31, Days: 18, Price: 1.5},
		{ProductID: 2, Variant: "Foil", Copies: 12, Orders: 9, Days: 4, Price: 40},
		// Two products filed under one card: copies and orders add up, and
		// the price is their mean weighted by orders.
		{ProductID: 3, Variant: "Normal", Copies: 2, Orders: 2, Days: 2, Price: 2, RecentOrders: 1, RecentCopies: 2},
		{ProductID: 4, Variant: "Normal", Copies: 3, Orders: 1, Days: 1, Price: 5, RecentOrders: 1, RecentCopies: 3},
		// Their days keep the larger count, not the sum: the rows can't say which days overlap.
		{ProductID: 7, Variant: "Normal", Copies: 40, Orders: 40, Days: 12, Price: 1},
		{ProductID: 8, Variant: "Normal", Copies: 40, Orders: 40, Days: 20, Price: 1},
		// No card.
		{ProductID: 5, Variant: "Normal", Copies: 1, Orders: 1, Days: 1},
	}
	last := []lastRow{
		{ProductID: 1, Variant: "Normal", Last: day(10, 11), First: day(1, 5)},
		{ProductID: 2, Variant: "Foil", Last: day(10, 12), First: day(10, 1)},
		// The first sale is the earlier of the two.
		{ProductID: 3, Variant: "Normal", Last: day(10, 10), First: day(4, 2), UsualOrders: 4},
		{ProductID: 4, Variant: "Normal", Last: day(10, 12), First: day(3, 9), UsualOrders: 3},
		{ProductID: 7, Variant: "Normal", Last: day(10, 12)},
		{ProductID: 8, Variant: "Normal", Last: day(10, 11)},
		{ProductID: 5, Variant: "Normal", Last: day(10, 12)},
		// Sold in the year, not in the window.
		{ProductID: 6, Variant: "Normal", Last: day(8, 2)},
		// No card, and no sale in the window.
		{ProductID: 9, Variant: "Foil", Last: day(3, 1)},
	}
	ids := map[salesPair]string{
		{1, "Normal"}: "steady", {2, "Foil"}: "foil",
		{3, "Normal"}: "merged", {4, "Normal"}: "merged",
		{6, "Normal"}: "zero", {7, "Normal"}: "busy", {8, "Normal"}: "busy",
	}
	asked := map[salesPair]int{}
	match := func(productID int64, variant string) string {
		asked[salesPair{productID, variant}]++
		return ids[salesPair{productID, variant}]
	}

	cards, unmatched := build(rows, last, nil, match)
	if unmatched != 2 {
		t.Errorf("unmatched: got %d, want 2", unmatched)
	}
	want := map[string]Sales{
		"steady": {Copies: 69, Orders: 31, Days: 18, FirstSale: day(1, 5), LastSale: day(10, 11), Price: 1.5},
		"foil":   {Copies: 12, Orders: 9, Days: 4, FirstSale: day(10, 1), LastSale: day(10, 12), Price: 40},
		"merged": {Copies: 5, Orders: 3, Days: 2, FirstSale: day(3, 9), LastSale: day(10, 12), Price: 3, RecentOrders: 2, RecentCopies: 5, UsualOrders: 7},
		"busy":   {Copies: 80, Orders: 80, Days: 20, LastSale: day(10, 12), Price: 1},
		"zero":   {LastSale: day(8, 2)},
	}
	if len(cards) != len(want) {
		t.Fatalf("got %d cards, want %d: %+v", len(cards), len(want), cards)
	}
	for id, w := range want {
		got := cards[id]
		if got == nil || *got != w {
			t.Errorf("%s: got %+v, want %+v", id, got, w)
		}
	}
	for pair, n := range asked {
		if n != 1 {
			t.Errorf("%v: matched %d times, want once", pair, n)
		}
	}
}

// TestShown is a card's row by when it last sold: none past quietAfter days, or
// for a card Mana Pool lists and never sold.
func TestShown(t *testing.T) {
	day := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	s := &Snapshot{Day: day, Cards: map[string]*Sales{
		"sells":  {Copies: 1, LastSale: day},
		"quiet":  {LastSale: day.AddDate(0, 0, -89)},
		"stale":  {LastSale: day.AddDate(0, 0, -90)},
		"unsold": {},
	}}
	for card, want := range map[string]bool{"sells": true, "quiet": true, "stale": false, "unsold": false, "missing": false} {
		if got := s.Shown(card); got != want {
			t.Errorf("%s: got %v, want %v", card, got, want)
		}
	}
	if (*Snapshot)(nil).Shown("sells") {
		t.Error("shown with no sales loaded")
	}
}

// TestBuildOrders attaches the newest order to a card with a sale in the lookback.
func TestBuildOrders(t *testing.T) {
	day := func(m time.Month, d int) time.Time { return time.Date(2026, m, d, 0, 0, 0, 0, time.UTC) }
	at := func(m time.Month, d, h int) time.Time { return time.Date(2026, m, d, h, 4, 0, 0, time.UTC) }
	ids := map[salesPair]string{{1, "Normal"}: "card", {2, "Normal"}: "card", {3, "Normal"}: "other"}
	match := func(productID int64, variant string) string { return ids[salesPair{productID, variant}] }
	one := []lastRow{{ProductID: 1, Variant: "Normal", Last: day(11, 17)}}
	two := []lastRow{
		{ProductID: 1, Variant: "Normal", Last: day(11, 17)},
		{ProductID: 2, Variant: "Normal", Last: day(11, 17)},
	}
	for _, tc := range []struct {
		desc      string
		last      []lastRow
		orders    []orderRow
		want      Sales
		unmatched int
		cards     int
	}{
		{"same day", one, []orderRow{{1, "Normal", at(11, 17, 15), "Lightly Played", 12.34}},
			Sales{LastSale: day(11, 17), LastPrice: 12.34, LastCondition: "LP"}, 0, 1},
		{"a later day moves the date", one, []orderRow{{1, "Normal", time.Date(2026, 11, 18, 2, 0, 0, 0, time.UTC), "Near Mint", 3}},
			Sales{LastSale: day(11, 18), LastPrice: 3, LastCondition: "NM"}, 0, 1},
		{"an earlier day is left out", one, []orderRow{{1, "Normal", at(11, 10, 1), "Near Mint", 3}},
			Sales{LastSale: day(11, 17)}, 0, 1},
		{"the later of two pairs", two, []orderRow{
			{1, "Normal", at(11, 17, 10), "Near Mint", 5},
			{2, "Normal", at(11, 17, 12), "Near Mint", 6},
		}, Sales{LastSale: day(11, 17), LastPrice: 6, LastCondition: "NM"}, 0, 1},
		{"the same instant keeps the first", two, []orderRow{
			{1, "Normal", at(11, 17, 10), "Near Mint", 5},
			{2, "Normal", at(11, 17, 10), "Near Mint", 6},
		}, Sales{LastSale: day(11, 17), LastPrice: 5, LastCondition: "NM"}, 0, 1},
		{"a matched pair with no lookback row", one, []orderRow{{3, "Normal", at(11, 17, 10), "Near Mint", 5}},
			Sales{LastSale: day(11, 17)}, 0, 1},
		{"no price", one, []orderRow{{1, "Normal", at(11, 17, 10), "Near Mint", 0}},
			Sales{LastSale: day(11, 17)}, 0, 1},
		{"a moved date does not disqualify the other pair", two, []orderRow{
			{1, "Normal", at(11, 18, 3), "Near Mint", 7},
			{2, "Normal", at(11, 17, 3), "Near Mint", 4},
		}, Sales{LastSale: day(11, 18), LastPrice: 7, LastCondition: "NM"}, 0, 1},
	} {
		cards, unmatched := build(nil, tc.last, tc.orders, match)
		if unmatched != tc.unmatched || len(cards) != tc.cards {
			t.Errorf("%s: %d cards, %d unmatched; want %d, %d", tc.desc, len(cards), unmatched, tc.cards, tc.unmatched)
		}
		got := cards["card"]
		if got == nil || got.LastSale != tc.want.LastSale || got.LastPrice != tc.want.LastPrice || got.LastCondition != tc.want.LastCondition {
			t.Errorf("%s: got %+v, want %+v", tc.desc, got, tc.want)
		}
	}
}

// TestBuildOrdersUnmatched counts a pair no card matches once, by its sales row.
func TestBuildOrdersUnmatched(t *testing.T) {
	at := time.Date(2026, 11, 17, 10, 4, 0, 0, time.UTC)
	match := func(int64, string) string { return "" }
	last := []lastRow{{ProductID: 9, Variant: "Normal", Last: time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)}}
	orders := []orderRow{{9, "Normal", at, "Near Mint", 5}}
	cards, unmatched := build(nil, last, orders, match)
	if unmatched != 1 || len(cards) != 0 {
		t.Errorf("got %d cards, %d unmatched; want 0, 1", len(cards), unmatched)
	}
}

// TestShortCondition abbreviates the feed's grades, drops a sealed product's
// and leaves the rest as sent.
func TestShortCondition(t *testing.T) {
	for in, want := range map[string]string{
		"Near Mint": "NM", "Lightly Played": "LP", "Moderately Played": "MP",
		"Heavily Played": "HP", "Damaged": "DMG", "Unopened": "", "Other": "Other", "": "",
	} {
		if got := shortCondition(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// pricedCards is n cards at price, selling 1 to n copies, keyed prefix and copies.
func pricedCards(cards map[string]*Sales, prefix string, n int, price float64) {
	for k := 1; k <= n; k++ {
		cards[fmt.Sprintf("%s%d", prefix, k)] = &Sales{Copies: int32(k), Price: price}
	}
}

// TestGrade judges each card against its own price band: the fastest tenth,
// the next three, the bottom quarter, and no sale in the window as slow. A
// band too small to grade joins the one below it.
func TestGrade(t *testing.T) {
	cards := map[string]*Sales{"zero": {}}
	pricedCards(cards, "cheap", 200, 0.5)
	// Too few to grade apart, so they join the band below, down to the cheap one.
	pricedCards(cards, "mid", 10, 50)
	// A band of their own, selling a tenth as many copies.
	for k := range 200 {
		cards[fmt.Sprintf("rare%d-%d", k/10+1, k%10)] = &Sales{Copies: int32(k/10 + 1), Price: 500}
	}

	bands := grade(cards)
	want := []Band{{0, 300}, {300, 0}}
	if !slices.Equal(bands, want) {
		t.Fatalf("bands: got %v, want %v", bands, want)
	}
	for _, tc := range []struct {
		card string
		pace Pace
		band int8
	}{
		{"zero", PaceSlow, 0},
		// 210 cards, the mid ones among them: the fastest 21, the next 63,
		// down to the slowest 52.
		{"cheap180", PaceFastest, 0},
		{"cheap179", PaceFast, 0},
		{"cheap117", PaceFast, 0},
		{"cheap116", PaceSteady, 0},
		{"cheap44", PaceSteady, 0},
		{"cheap43", PaceSlow, 0},
		{"cheap1", PaceSlow, 0},
		{"mid10", PaceSlow, 0},
		// Twenty copies is slow for a cheap card, the fastest for a $500 one.
		{"cheap20", PaceSlow, 0},
		{"rare20-0", PaceFastest, 1},
		{"rare6-0", PaceSteady, 1},
		{"rare5-0", PaceSlow, 1},
	} {
		v := cards[tc.card]
		if v.Pace != tc.pace || v.Band != tc.band {
			t.Errorf("%s: got %v in band %d, want %v in band %d", tc.card, v.Pace, v.Band, tc.pace, tc.band)
		}
	}

	// A lowest band too small joins the one above it.
	cards = map[string]*Sales{}
	pricedCards(cards, "cheap", 10, 0.5)
	pricedCards(cards, "pricey", 200, 50)
	bands = grade(cards)
	if !slices.Equal(bands, []Band{{0, 0}}) {
		t.Errorf("one band: got %v", bands)
	}
}

// TestBandString names a band's prices for the details.
func TestBandString(t *testing.T) {
	for band, want := range map[Band]string{
		{0, 1}:      "under $1",
		{10, 30}:    "at $10–30",
		{300, 0}:    "at $300+",
		{0.5, 2.25}: "at $0.5–2.25",
		{0, 0}:      "",
	} {
		got := band.String()
		if got != want {
			t.Errorf("%v: got %q, want %q", band, got, want)
		}
	}
}

// TestRising flags a card selling well above its usual pace in the last week,
// in orders, asking more of one with few of them.
func TestRising(t *testing.T) {
	for _, tc := range []struct {
		desc                  string
		orders, recent, usual int32
		usualDays, span       int32
		want                  float64
	}{
		{"two and a half times its pace", 50, 35, 120, 0, 0, 2.5},
		{"just under it", 50, 34, 120, 0, 0, 0},
		{"four times with few orders", 29, 14, 30, 0, 0, 4},
		{"under four with few orders", 29, 13, 30, 0, 0, 0},
		{"enough orders to ask less", 30, 13, 30, 0, 0, 13.0 / 7 / 0.5},
		{"too few orders", 9, 9, 6, 0, 0, 0},
		{"usually sells nothing", 40, 40, 0, 0, 0, 0},
		{"out for part of the days before", 50, 35, 60, 30, 0, 2.5},
		{"counted over part of the window", 50, 35, 60, 0, 12, 0},
	} {
		v := Sales{Orders: tc.orders, RecentOrders: tc.recent, UsualOrders: tc.usual, UsualDays: tc.usualDays, Span: tc.span}
		if got := v.Rising(0); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.desc, got, tc.want)
		}
	}
	s := snapshotOf(map[string]*Sales{
		"up":    {Copies: 60, Orders: 50, RecentOrders: 35, UsualOrders: 120, Days: 20},
		"flat":  {Copies: 30, Orders: 30, RecentOrders: 7, UsualOrders: 60},
		"spike": {Copies: 30, Orders: 30, RecentOrders: 29, UsualOrders: 1, Days: 8},
	})
	// A quiet market asks no less of a card, a busy one as much more.
	for busy, want := range map[float64]float64{0.5: 2.5, 1: 2.5, 1.5: 0} {
		if got := s.Cards["up"].Rising(busy); got != want {
			t.Errorf("up in a market at %v: got %v, want %v", busy, got, want)
		}
	}
	if !s.Rising("up") || s.Rising("flat") || s.Rising("missing") || (*Snapshot)(nil).Rising("up") {
		t.Error("Snapshot.Rising disagrees with Sales.Rising")
	}
	_, detail, _ := s.View("up", currency.Display{})
	if !strings.Contains(detail, "|orders|50|7-day trend|2.5×") {
		t.Errorf("up: no trend ending the orders row: %q", detail)
	}
	_, detail, _ = s.View("flat", currency.Display{})
	if strings.Contains(detail, "7-day trend") {
		t.Errorf("flat: a trend line: %q", detail)
	}
	// One order in the 60 days before makes 249×, which the details cap.
	_, detail, _ = s.View("spike", currency.Display{})
	if !s.Rising("spike") || !strings.Contains(detail, "|7-day trend|over 10×") {
		t.Errorf("spike: got %q", detail)
	}

	for cardID, want := range map[string]string{"up": "2.5× · 2.0/day", "spike": "over 10× · 1.0/day", "flat": "", "missing": ""} {
		if got := s.TrendText(cardID); got != want {
			t.Errorf("%s: TrendText is %q, want %q", cardID, got, want)
		}
	}
}

// TestMarketTrend is the middle card's trend, whatever a few cards do, and
// nothing with too few of them.
func TestMarketTrend(t *testing.T) {
	cards := map[string]*Sales{"new": {Orders: 50, RecentOrders: 50, UsualOrders: 1, Span: 9}}
	for i := range minTrends - 1 {
		cards[fmt.Sprint(i)] = &Sales{Orders: 50, RecentOrders: 21, UsualOrders: 120}
	}
	if got := marketTrend(cards); got != 0 {
		t.Errorf("too few cards: got %v, want 0", got)
	}
	cards["spike"] = &Sales{Orders: 5000, RecentOrders: 5000, UsualOrders: 1}
	if got := marketTrend(cards); got != 1.5 {
		t.Errorf("got %v, want 1.5", got)
	}
}

// TestCountFromFirstSale counts a new card's sales over the days since its first
// sale, and any other's over the window, its usual pace over the days it was out.
func TestCountFromFirstSale(t *testing.T) {
	day := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		desc   string
		orders int32
		ago    int
		span   int32
		want   int32
		usual  int32
		isNew  bool
	}{
		{"first sold in the window", 5, 9, 0, 10, 0, true},
		{"out for less than a week", 5, 2, 0, 3, 0, true},
		{"first sold on the window's second day", 5, 28, 0, 29, 0, true},
		{"first sold on the window's first day", 5, 29, 0, 0, 23, false},
		{"out for part of the days before", 5, 65, 0, 0, 59, false},
		{"out for all of them", 5, 66, 0, 0, 0, false},
		{"sold before the window", 5, 200, 0, 0, 0, false},
		{"too few orders to tell", 4, 9, 0, 0, 3, false},
		{"not known over the whole window", 5, 9, 12, 12, 0, false},
	} {
		v := &Sales{Orders: tc.orders, Span: tc.span, FirstSale: day.AddDate(0, 0, -tc.ago)}
		countFromFirstSale(map[string]*Sales{"card": v}, day)
		if v.Span != tc.want || v.UsualDays != tc.usual || v.New != tc.isNew {
			t.Errorf("%s: got %d and %d days, new %v; want %d, %d, %v", tc.desc, v.Span, v.UsualDays, v.New, tc.want, tc.usual, tc.isNew)
		}
	}

	v := Sales{Copies: 24, RecentCopies: 14, Orders: 20, Days: 9, FirstSale: day.AddDate(0, 0, -9), Span: 10, New: true}
	rate, detail := text(v, Window, day, "", currency.Display{})
	if rate != "2.0/day" || detail != "|copies|24|days|9/10\n|orders|20\nfirst sold Dec 12, rate over the last 7 days" {
		t.Errorf("got %q, %q", rate, detail)
	}
	v = Sales{Copies: 24, RecentCopies: 24, Orders: 20, Days: 3, FirstSale: day.AddDate(0, 0, -2), Span: 3, New: true}
	rate, detail = text(v, Window, day, "", currency.Display{})
	if rate != "8.0/day" || detail != "|copies|24|days|3/3\n|orders|20\nfirst sold Dec 19" {
		t.Errorf("out for three days: got %q, %q", rate, detail)
	}
	rate, _ = text(Sales{Copies: 8, Orders: 6, Days: 2, FirstSale: day.AddDate(0, 0, -19), Span: 20, New: true}, Window, day, "", currency.Display{})
	if rate != "0/day" {
		t.Errorf("none in the last week: got %q, want 0/day", rate)
	}
}

// TestRisingTiers ranks a card at the least times its pace lowest and one at
// trendCap or past it highest, and leaves out the cards not rising.
func TestRisingTiers(t *testing.T) {
	// 600 orders in 60 days is 10 a day, so 70 a week keeps pace.
	at := func(recent int32) *Sales {
		return &Sales{Orders: 230 + recent, RecentOrders: recent, UsualOrders: 600}
	}
	s := snapshotOf(map[string]*Sales{
		"flat": at(70), "least": at(175), "five": at(350), "ten": at(700), "twenty": at(1400),
	})
	got := s.RisingTiers(7)
	want := map[string]int{"least": 1, "five": 4, "ten": 7, "twenty": 7}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if (*Snapshot)(nil).RisingTiers(7) != nil {
		t.Error("no sales loaded still ranked cards")
	}
}

// TestDue loads a sale day once, and retries a day whose load
// failed only after retryAfter.
func TestDue(t *testing.T) {
	day := time.Date(2026, 10, 12, 0, 0, 0, 0, time.UTC)
	prev := day.AddDate(0, 0, -1)
	now := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	loaded := func(d time.Time) *Snapshot { return &Snapshot{Day: d} }
	failed := func(d time.Time, ago time.Duration) *failure {
		return &failure{Day: d, At: now.Add(-ago)}
	}
	for _, tc := range []struct {
		desc    string
		current *Snapshot
		failed  *failure
		want    bool
	}{
		{"nothing loaded yet", nil, nil, true},
		{"the day is loaded", loaded(day), nil, false},
		{"a newer sale day landed", loaded(prev), nil, true},
		{"the day failed an hour ago", loaded(prev), failed(day, time.Hour), false},
		{"the day failed long enough ago", loaded(prev), failed(day, retryAfter), true},
		{"an older day failed", loaded(prev), failed(prev, time.Hour), true},
		{"the first load failed an hour ago", nil, failed(day, time.Hour), false},
	} {
		got := due(tc.current, tc.failed, day, now)
		if got != tc.want {
			t.Errorf("%s: due = %v, want %v", tc.desc, got, tc.want)
		}
	}
}

// TestFor answers a loaded card's sales, and nothing for a card
// not loaded or before any load.
func TestFor(t *testing.T) {
	s := snapshotOf(map[string]*Sales{"card": {Copies: 69, Orders: 31, Days: 18}})
	got, found := s.For("card")
	if !found || got != (Sales{Copies: 69, Orders: 31, Days: 18}) {
		t.Errorf("card: got %+v, %v", got, found)
	}
	_, found = s.For("missing")
	if found {
		t.Error("missing: found")
	}
	_, found = (*Snapshot)(nil).For("card")
	if found {
		t.Error("nothing loaded: found")
	}
}

// TestReport is the line the admin dashboard shows for a load.
func TestReport(t *testing.T) {
	snap := &Snapshot{
		Day:    time.Date(2026, 10, 12, 0, 0, 0, 0, time.UTC),
		Cards:  map[string]*Sales{"a": {Copies: 3}, "b": {Copies: 9}, "c": {}},
		Window: Window,
		Priced: 2,
	}
	got := report(snap, 7)
	want := "3 cards over the 30 days to 2026-10-12, 7 not matched, 2 with a last sale price"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	got = alreadyLoadedLine(snap)
	want = "3 cards over the 30 days to 2026-10-12, already loaded, 2 with a last sale price"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	note := `last sale prices unavailable: relation "tcgplayerlastsalemodel" does not exist`
	snap.Priced, snap.Note = 0, note
	got = alreadyLoadedLine(snap)
	want = "3 cards over the 30 days to 2026-10-12, already loaded, 0 with a last sale price; " + note
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	got = report(snap, 3)
	want = "3 cards over the 30 days to 2026-10-12, 3 not matched, 0 with a last sale price; " + note
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestOrdersUnavailable notes a missing table and a denied read, nothing else.
func TestOrdersUnavailable(t *testing.T) {
	absent := `relation "tcgplayerlastsalemodel" does not exist`
	for _, tc := range []struct {
		err  error
		want string
	}{
		{&pq.Error{Code: "42P01", Message: absent}, "last sale prices unavailable: " + absent},
		{&pq.Error{Code: "42501", Message: "denied"}, "last sale prices unavailable: denied"},
		{fmt.Errorf("x: %w", &pq.Error{Code: "42P01", Message: absent}), "last sale prices unavailable: " + absent},
		{fmt.Errorf("x: %w", &pq.Error{Code: "42501", Message: "denied"}), "last sale prices unavailable: denied"},
		{&pq.Error{Code: "57014"}, ""},
		{sql.ErrNoRows, ""},
		{nil, ""},
	} {
		if got := ordersUnavailable(tc.err); got != tc.want {
			t.Errorf("%v: got %q, want %q", tc.err, got, tc.want)
		}
	}
}

// TestOrdersOrNote keeps the orders, or loads without them on an absent table.
func TestOrdersOrNote(t *testing.T) {
	ctx := context.Background()
	rows := []orderRow{{ProductID: 1, Variant: "Normal", Price: 2.5}}
	got, note, err := ordersOrNote(ctx, rows, nil)
	if err != nil || note != "" || !slices.Equal(got, rows) {
		t.Errorf("rows: got %v, %q, %v", got, note, err)
	}
	// Rows read before the table went missing are dropped with it.
	absent := &pq.Error{Code: "42P01", Message: `relation "tcgplayerlastsalemodel" does not exist`}
	got, note, err = ordersOrNote(ctx, rows, absent)
	if err != nil || got != nil || note != `last sale prices unavailable: relation "tcgplayerlastsalemodel" does not exist` {
		t.Errorf("absent: got %v, %q, %v", got, note, err)
	}
	boom := errors.New("boom")
	got, note, err = ordersOrNote(ctx, nil, boom)
	if !errors.Is(err, boom) || got != nil || note != "" {
		t.Errorf("other: got %v, %q, %v", got, note, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	got, note, err = ordersOrNote(cancelled, nil, absent)
	if !errors.Is(err, absent) || got != nil || note != "" {
		t.Errorf("cancelled: got %v, %q, %v", got, note, err)
	}
}

// TestQueries keeps both queries bounded on both ends by the
// arguments and to one game's products.
func TestQueries(t *testing.T) {
	for name, query := range map[string]string{"window": WindowQuery, "lookback": LastQuery} {
		for _, part := range []string{
			"sale_date BETWEEN $1::date AND $2::date",
			"product_id IN (SELECT product_id FROM tcgplayerproductinfomodel WHERE game_name = $3)",
		} {
			if !strings.Contains(query, part) {
				t.Errorf("%s: missing %q", name, part)
			}
		}
	}
}

// TestLastOrderQuery reads one game's newest orders, whatever their date.
func TestLastOrderQuery(t *testing.T) {
	for _, part := range []string{
		"tcgplayerlastsalemodel",
		"ORDER BY product_id, variant",
		"product_id IN (SELECT product_id FROM tcgplayerproductinfomodel WHERE game_name = $1)",
	} {
		if !strings.Contains(LastOrderQuery, part) {
			t.Errorf("missing %q", part)
		}
	}
	if strings.Contains(LastOrderQuery, "BETWEEN") || strings.Contains(LastOrderQuery, "$2") {
		t.Error("the order query is bound by a date")
	}
}

// TestDayQueries keeps both day queries to an index walk over the window,
// and only the game's own to its products: the complete day is every game's.
func TestDayQueries(t *testing.T) {
	semiJoin := "SELECT product_id FROM tcgplayerproductinfomodel"
	for _, tc := range []struct {
		name, query, bound string
		ownGame            bool
	}{
		{"game", DayQuery, "sale_date > current_date - $2::int", true},
		{"global", GlobalDayQuery, "sale_date > current_date - $1::int", false},
	} {
		if !strings.Contains(tc.query, tc.bound) || !strings.Contains(tc.query, "ORDER BY sale_date DESC") {
			t.Errorf("%s: not a walk down the date index over the window", tc.name)
		}
		if strings.Contains(tc.query, "max(") {
			t.Errorf("%s: reads every row with a max()", tc.name)
		}
		if strings.Contains(tc.query, semiJoin) != tc.ownGame {
			t.Errorf("%s: keeps to one game %v, want %v", tc.name, !tc.ownGame, tc.ownGame)
		}
	}
}

// TestText words each state: a rate to one decimal, under a tenth, and
// zero with the last sale, the counts as pairs and the last sale after a rule.
func TestText(t *testing.T) {
	day := time.Date(2026, 10, 12, 0, 0, 0, 0, time.UTC)
	last := time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		desc         string
		v            Sales
		window       int
		trend        string
		rate, detail string
	}{
		{"a rate", Sales{Copies: 69, Orders: 31, Days: 18, LastSale: last}, 30, "", "2.3/day",
			"|copies|69|days|18/30\n|orders|31\n\n|last sale|Oct 11"},
		{"rounded to one decimal", Sales{Copies: 74, Orders: 60, Days: 25, LastSale: last}, 30, "", "2.5/day",
			"|copies|74|days|25/30\n|orders|60\n\n|last sale|Oct 11"},
		{"a whole number keeps its decimal", Sales{Copies: 60, Orders: 50, Days: 30, LastSale: last}, 30, "", "2.0/day",
			"|copies|60|days|30/30\n|orders|50\n\n|last sale|Oct 11"},
		{"a tenth", Sales{Copies: 3, Orders: 3, Days: 3, LastSale: last}, 30, "", "0.1/day",
			"|copies|3|days|3/30\n|orders|3\n\n|last sale|Oct 11"},
		{"under a tenth", Sales{Copies: 2, Orders: 2, Days: 1, LastSale: last}, 30, "", "<0.1/day",
			"|copies|2|days|1/30\n|orders|2\n\n|last sale|Oct 11"},
		{"a trend", Sales{Copies: 69, Orders: 31, Days: 18, LastSale: last}, 30, "|7-day trend|2.1×", "2.3/day",
			"|copies|69|days|18/30\n|orders|31|7-day trend|2.1×\n\n|last sale|Oct 11"},
		{"no last sale", Sales{Copies: 69, Orders: 31, Days: 18}, 30, "", "2.3/day",
			"|copies|69|days|18/30\n|orders|31"},
		{"zero", Sales{LastSale: time.Date(2026, 9, 2, 0, 0, 0, 0, time.UTC)}, 30, "", "0/day",
			"no sale in 30 days\n|last sale|Sep 2"},
		{"zero with no sale in the year", Sales{}, 30, "", "0/day", "no sale in 30 days"},
		{"a sale last year", Sales{LastSale: time.Date(2025, 11, 20, 0, 0, 0, 0, time.UTC)}, 30, "", "0/day",
			"no sale in 30 days\n|last sale|Nov 20, 2025"},
		{"a price and condition", Sales{Copies: 69, Orders: 31, Days: 18, LastSale: last, LastPrice: 12.34, LastCondition: "LP"}, 30, "", "2.3/day",
			"|copies|69|days|18/30\n|orders|31\n\n|last sale|$ 12.34 LP · Oct 11"},
		{"an approximate price", Sales{Copies: 69, Orders: 31, Days: 18, LastSale: last, LastPrice: 12.34, LastApprox: true, LastCondition: "LP"}, 30, "", "2.3/day",
			"|copies|69|days|18/30\n|orders|31\n\n|last sale|~$ 12.34 LP · Oct 11"},
		{"a price with no condition", Sales{Copies: 69, Orders: 31, Days: 18, LastSale: last, LastPrice: 12.34}, 30, "", "2.3/day",
			"|copies|69|days|18/30\n|orders|31\n\n|last sale|$ 12.34 · Oct 11"},
		{"a price under a dollar", Sales{Copies: 69, Orders: 31, Days: 18, LastSale: last, LastPrice: 0.5}, 30, "", "2.3/day",
			"|copies|69|days|18/30\n|orders|31\n\n|last sale|$ 0.50 · Oct 11"},
		{"zero with a price", Sales{LastSale: time.Date(2026, 8, 2, 0, 0, 0, 0, time.UTC), LastPrice: 12.34, LastCondition: "LP"}, 30, "", "0/day",
			"no sale in 30 days\n|last sale|$ 12.34 LP · Aug 2"},
		{"another window", Sales{Copies: 7, Orders: 7, Days: 5, LastSale: last}, 7, "", "1.0/day",
			"|copies|7|days|5/7\n|orders|7\n\n|last sale|Oct 11"},
	} {
		rate, detail := text(tc.v, tc.window, day, tc.trend, currency.Display{})
		if rate != tc.rate || detail != tc.detail {
			t.Errorf("%s: got %q, %q; want %q, %q", tc.desc, rate, detail, tc.rate, tc.detail)
		}
	}
}

// TestPaceNote names the band a graded card's pace was judged in, and
// leaves the details without it.
func TestPaceNote(t *testing.T) {
	last := time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC)
	s := snapshotOf(map[string]*Sales{
		"fastest":  {Copies: 69, Orders: 31, Days: 18, LastSale: last, Pace: PaceFastest, Band: 1},
		"fast":     {Copies: 9, Pace: PaceFast, Band: 1},
		"steady":   {Copies: 3, Pace: PaceSteady},
		"slow":     {Copies: 1, Pace: PaceSlow},
		"zero":     {LastSale: last, Pace: PaceSlow},
		"ungraded": {Copies: 1},
		"no band":  {Copies: 1, Pace: PaceSlow, Band: 2},
	})
	s.Bands = []Band{{0, 30}, {30, 100}}
	for card, want := range map[string]string{
		"fastest":  "Among the fastest $30–100 cards",
		"fast":     "Fast for a $30–100 card",
		"steady":   "Steady for a card under $30",
		"slow":     "Slow for a card under $30",
		"zero":     "",
		"ungraded": "",
		"no band":  "",
		"missing":  "",
	} {
		got := s.PaceNote(card)
		if got != want {
			t.Errorf("%s: got %q, want %q", card, got, want)
		}
	}
	s.Bands = []Band{{0, 30}, {30, 0}}
	got := s.PaceNote("fastest")
	if got != "Among the fastest $30+ cards" {
		t.Errorf("open band: got %q", got)
	}
	s.Bands = []Band{{}}
	got = s.PaceNote("slow")
	if got != "Slow for a card" {
		t.Errorf("one band: got %q", got)
	}
	s.Bands = []Band{{0, 30}, {30, 100}}
	_, detail, _ := s.View("fastest", currency.Display{})
	if detail != "|copies|69|days|18/30\n|orders|31\n\n|last sale|Oct 11" {
		t.Errorf("details: got %q", detail)
	}
	if s.Pace("fast") != PaceFast || s.Pace("missing") != PaceNone || (*Snapshot)(nil).Pace("card") != PaceNone {
		t.Error("a card's pace is not the one graded, or a card with no data has one")
	}
	if (*Snapshot)(nil).PaceNote("card") != "" {
		t.Error("nothing loaded: a note")
	}
}

// TestView words a loaded card and leaves a card with no data blank.
func TestView(t *testing.T) {
	v := Sales{Copies: 69, Orders: 31, Days: 18, LastSale: time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC)}
	s := snapshotOf(map[string]*Sales{"card": &v})
	wantRate, wantDetail := text(v, Window, s.Day, "", currency.Display{})
	rate, detail, _ := s.View("card", currency.Display{})
	if rate != wantRate || detail != wantDetail {
		t.Errorf("card: got %q, %q; want %q, %q", rate, detail, wantRate, wantDetail)
	}
	rate, detail, _ = s.View("missing", currency.Display{})
	if rate != "" || detail != "" {
		t.Errorf("missing: got %q, %q; want nothing", rate, detail)
	}
	rate, detail, _ = (*Snapshot)(nil).View("card", currency.Display{})
	if rate != "" || detail != "" {
		t.Errorf("nothing loaded: got %q, %q; want nothing", rate, detail)
	}
	if rates := (*Snapshot)(nil).Rates([]string{"card"}); len(rates) != 0 {
		t.Errorf("nothing loaded: got rates %v", rates)
	}
}

// TestViewNotable leaves out every rate that prints as 0.1/day or less.
func TestViewNotable(t *testing.T) {
	s := snapshotOf(map[string]*Sales{
		"zero":  {},
		"tenth": {Copies: 3},
		"round": {Copies: 4},
		"low":   {Copies: 5},
		"fast":  {Copies: 69},
	})
	for _, tc := range []struct {
		card, rate string
		notable    bool
	}{
		{"zero", "0/day", false},
		{"tenth", "0.1/day", false},
		{"round", "0.1/day", false},
		{"low", "0.2/day", true},
		{"fast", "2.3/day", true},
		{"missing", "", false},
	} {
		rate, _, notable := s.View(tc.card, currency.Display{})
		if rate != tc.rate || notable != tc.notable {
			t.Errorf("%s: got %q, %v; want %q, %v", tc.card, rate, notable, tc.rate, tc.notable)
		}
	}
}
