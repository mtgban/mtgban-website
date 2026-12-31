package main

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/timeseries"
	"golang.org/x/sync/singleflight"
)

type ScreenerMetric struct {
	Provider int16
	Name     string
}

// Is reports whether the metric is the one selected, for the template's select.
func (m ScreenerMetric) Is(selected int) bool { return int(m.Provider) == selected }

func screenerMetricList() []ScreenerMetric {
	datasets := Datasets()
	out := make([]ScreenerMetric, 0, len(datasets))
	seen := map[int16]bool{}
	for _, d := range datasets {
		if d.Provider == 0 || seen[d.Provider] {
			continue
		}
		seen[d.Provider] = true
		out = append(out, ScreenerMetric{Provider: d.Provider, Name: d.PublicName})
	}
	return out
}

type ScreenerWindow struct {
	Days  int
	Label string
}

var screenerWindows = []ScreenerWindow{
	{1, "1 day"},
	{7, "7 days"},
	{14, "14 days"},
	{30, "30 days"},
	{60, "60 days"},
	{90, "90 days"},
	{180, "6 months"},
	{365, "1 year"},
}

func validMetric(provider int) bool {
	for _, d := range Datasets() {
		if provider != 0 && int(d.Provider) == provider {
			return true
		}
	}
	return false
}

// screenerProvider reads the provider form value; the old "metric" index is ignored.
func screenerProvider(r *http.Request) int {
	p := atoiDefault(r.FormValue("provider"), int(timeseries.ProviderTCGLow))
	if !validMetric(p) {
		return int(timeseries.ProviderTCGLow)
	}
	return p
}

func validWindow(days int) bool {
	for _, w := range screenerWindows {
		if w.Days == days {
			return true
		}
	}
	return false
}

type ScreenerResult struct {
	UUID      string
	IsFoil    bool
	IsEtched  bool
	SetCode   string
	Edition   string
	Current   float64
	Prior     float64
	PctChange float64 // fraction: 0.20 == +20%
	AbsChange float64

	// The matcher id of the priced finish, and the copies of it sold per day,
	// Sold being whether there is a rate at all (resolveScreenerRows)
	CardID string
	PerDay float64
	Sold   bool
}

func (r ScreenerResult) FieldValue(name string) string {
	switch name {
	case "current", "prior", "pct", "abs":
		return strconv.FormatFloat(r.number(name), 'f', -1, 64)
	default:
		return ""
	}
}

// number is the named field as FieldValue formats it, 0 for an unknown name.
func (r ScreenerResult) number(name string) float64 {
	switch name {
	case "current":
		return r.Current
	case "prior":
		return r.Prior
	case "pct":
		return r.PctChange
	case "abs":
		return r.AbsChange
	case "velocity":
		return r.PerDay
	default:
		return 0
	}
}

type screenerFilter struct {
	Metric        int
	Window        int
	Kind          string  // singles | sealed | both
	Move          string  // up | down | either
	MinPrice      float64 // floor on current price
	MinPriorPrice float64 // floor on the prior ("was") price
	MinPct        float64 // whole percent, e.g. 20
	MaxPct        float64 // whole percent, 0 == off
}

func filterScreenerRows(rows []screenerRow, f screenerFilter) []ScreenerResult {
	type key struct {
		uuid   string
		foil   bool
		etched bool
	}
	seen := map[key]bool{}
	var out []ScreenerResult
	for _, row := range rows {
		switch f.Kind {
		case "sealed":
			if !row.Sealed {
				continue
			}
		case "singles":
			if row.Sealed {
				continue
			}
		}
		if row.Prior <= 0 || row.Current <= 0 {
			continue
		}
		if row.Current < f.MinPrice {
			continue
		}
		if row.Prior < f.MinPriorPrice {
			continue
		}
		pct := (row.Current - row.Prior) / row.Prior
		pctWhole := pct * 100
		switch f.Move {
		case "down":
			if pctWhole > -f.MinPct {
				continue
			}
		case "either":
			if abs(pctWhole) < f.MinPct {
				continue
			}
		default: // up
			if pctWhole < f.MinPct {
				continue
			}
		}
		if f.MaxPct > 0 && abs(pctWhole) > f.MaxPct {
			continue
		}
		k := key{row.MtgjsonUUID, row.IsFoil, row.IsEtched}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, ScreenerResult{
			UUID:      row.MtgjsonUUID,
			IsFoil:    row.IsFoil,
			IsEtched:  row.IsEtched,
			SetCode:   row.SetCode,
			Edition:   row.Edition,
			Current:   row.Current,
			Prior:     row.Prior,
			PctChange: pct,
			AbsChange: row.Current - row.Prior,
		})
	}
	return out
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

// resolveScreenerRows fills each row's matcher id and its rate in sales, nil
// for none loaded. The archive's uuid names no finish, which the id does.
func resolveScreenerRows(b *matcher.Backend, sales *salesvelocity.Snapshot, rows []ScreenerResult) {
	for i := range rows {
		cardID, err := b.MatchID(rows[i].UUID, rows[i].IsFoil, rows[i].IsEtched)
		if err != nil {
			cardID = rows[i].UUID
		}
		rows[i].CardID = cardID
		v, found := sales.For(cardID)
		if found {
			rows[i].PerDay, rows[i].Sold = v.PerDay(sales.Window), true
		}
	}
}

// sortScreenerRows orders rows by a column. By velocity, the ones with no rate
// go last either way, as having no data is not selling the least.
func sortScreenerRows(rows []ScreenerResult, field, dir string) {
	if field == "" {
		field = "pct"
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if field == "velocity" && rows[i].Sold != rows[j].Sold {
			return rows[i].Sold
		}
		a, b := rows[i].number(field), rows[j].number(field)
		if dir == "asc" {
			return a < b
		}
		return a > b
	})
}

type EditionFacet struct {
	Code  string
	Name  string
	Count int
}

func screenerEditions(results []ScreenerResult) []EditionFacet {
	counts := map[string]int{}
	names := map[string]string{}
	var order []string
	for _, r := range results {
		if r.SetCode == "" {
			continue
		}
		if _, ok := counts[r.SetCode]; !ok {
			order = append(order, r.SetCode)
			names[r.SetCode] = r.Edition
		}
		counts[r.SetCode]++
	}
	facets := make([]EditionFacet, 0, len(order))
	for _, code := range order {
		facets = append(facets, EditionFacet{Code: code, Name: names[code], Count: counts[code]})
	}
	sort.SliceStable(facets, func(i, j int) bool {
		if facets[i].Count != facets[j].Count {
			return facets[i].Count > facets[j].Count
		}
		return facets[i].Name < facets[j].Name
	})
	return facets
}

func filterByEditions(results []ScreenerResult, selected map[string]bool) []ScreenerResult {
	if len(selected) == 0 {
		return results
	}
	var out []ScreenerResult
	for _, r := range results {
		if selected[r.SetCode] {
			out = append(out, r)
		}
	}
	return out
}

var screenerPageSizes = []int{25, 50, 100}

func validPageSize(n int) int {
	for _, s := range screenerPageSizes {
		if s == n {
			return n
		}
	}
	return 25
}

type screenerRow struct {
	timeseries.MoverRow
	Sealed  bool
	SetCode string
	Edition string
}

type screenerCacheEntry struct {
	rows    []screenerRow
	fetched time.Time
}

const (
	screenerCacheTTL = 3 * time.Hour
	screenerCacheMax = 16
)

var (
	screenerCacheMu sync.Mutex
	screenerCache   = map[string]screenerCacheEntry{}
)

func screenerCacheKey(metric, window int, minPrice, minPriorPrice float64) string {
	return fmt.Sprintf("%d:%d:%.2f:%.2f", metric, window, minPrice, minPriorPrice)
}

// gameTCGCategory returns the TCGplayer category of the serving game, used to
// scope shared-archive reads to this site's rows. It comes from the catalog
// dump the game already loads at startup, which names its own category, so a
// new game site needs no case here - only its dump.
//
// The default game falls back to Magic when no catalog is loaded, since it
// predates the dumps and screens fine without one. Any other game without a
// catalog returns -1: its rows are indistinguishable from every other game's
// in the shared archive, and callers refuse to guess.
func gameTCGCategory() int {
	if id := GetTCGCategoryID(); id > 0 {
		return id
	}
	if Config().Game == DefaultGame {
		return timeseries.CategoryMagic
	}
	return -1
}

// overridable in tests
var screenerFetch = func(ctx context.Context, metric, window int, minPrice, minPriorPrice float64) ([]timeseries.MoverRow, error) {
	category := gameTCGCategory()
	if category < 0 {
		return nil, fmt.Errorf("screener: no TCGplayer category known for game %q", Config().Game)
	}
	return PricesArchiveDB.GetMoversLong(ctx, int16(metric), window, minPrice, minPriorPrice, category)
}

// moverCardID resolves a mover row to this game's uuid: Magic rows carry the
// matcher id they were filed under, or the mtgjson uuid where the matcher
// spells that id differently now, and non-Magic rows carry their TCGplayer
// product, resolved through the external id map with the sub-type naming the
// finish.
func moverCardID(b *matcher.Backend, row timeseries.MoverRow) (string, bool, bool) {
	if row.BanUUID != "" {
		id := magic.CurrentID(b, row.BanUUID)
		_, err := b.GetUUID(id)
		if err == nil {
			return id, row.IsFoil, true
		}
	}
	if row.MtgjsonUUID != "" {
		return magicFinishSearchID(b, row.MtgjsonUUID, row.IsFoil, row.IsEtched), row.IsFoil, true
	}
	if row.TCGProductID == 0 {
		return "", false, false
	}

	// One product covers every finish of a card, so the sub-type is where the
	// finish lives: Lorcana prices Cold Foil and Holofoil as two printings.
	uuid := tcgFinishID(b, row.TCGProductID, row.TCGSubType)
	if uuid == "" {
		return "", false, false
	}

	// The finish belongs to the printing that was resolved, not to the name of
	// the sub-type that led there.
	isFoil := false
	finished, err := b.GetUUID(uuid)
	if err == nil {
		isFoil = finished.Foil || finished.Etched
	}
	return uuid, isFoil, true
}

type screenerMeta struct {
	Sealed  bool
	SetCode string
	Edition string
}

// Classification is static, so resolve once at cache build, not per request; overridable in tests.
var screenerClassify = func(b *matcher.Backend, uuid string) (screenerMeta, bool) {
	co, err := b.GetUUID(uuid)
	if err != nil {
		return screenerMeta{}, false
	}
	return screenerMeta{Sealed: co.Sealed, SetCode: co.SetCode, Edition: co.Edition}, true
}

// screenerFlight collapses concurrent builds of the same key. The window
// between a cache entry expiring and the next one landing is a whole archive
// read plus a resolve pass over tens of thousands of rows, and every request
// that arrived during it used to run its own copy.
var screenerFlight singleflight.Group

// cachedScreenerRows returns a live cache entry, if there is one.
func cachedScreenerRows(key string) ([]screenerRow, bool) {
	screenerCacheMu.Lock()
	defer screenerCacheMu.Unlock()
	e, ok := screenerCache[key]
	return e.rows, ok && time.Since(e.fetched) < screenerCacheTTL
}

func cachedMovers(ctx context.Context, b *matcher.Backend, metric, window int, minPrice, minPriorPrice float64) ([]screenerRow, error) {
	key := screenerCacheKey(metric, window, minPrice, minPriorPrice)

	if rows, live := cachedScreenerRows(key); live {
		return rows, nil
	}

	// The flight's own context is the one that started it, so a caller that
	// goes away takes the build with it only if it was the one doing it -
	// the others get its error and can ask again.
	built, err, _ := screenerFlight.Do(key, func() (any, error) {
		// A build that just finished while this one queued is a hit now.
		if rows, live := cachedScreenerRows(key); live {
			return rows, nil
		}
		return buildMovers(ctx, b, key, metric, window, minPrice, minPriorPrice)
	})
	if err != nil {
		return nil, err
	}
	rows, ok := built.([]screenerRow)
	if !ok {
		return nil, fmt.Errorf("screener flight built %T, not rows", built)
	}
	return rows, nil
}

// buildMovers reads a page of movers, resolves every row to this game's uuid,
// and caches the result under key.
func buildMovers(ctx context.Context, b *matcher.Backend, key string, metric, window int, minPrice, minPriorPrice float64) ([]screenerRow, error) {
	raw, err := screenerFetch(ctx, metric, window, minPrice, minPriorPrice)
	if err != nil {
		return nil, err
	}
	rows := make([]screenerRow, 0, len(raw))
	for _, row := range raw {
		// Resolve non-Magic rows to this game's uuid so the rest of the
		// pipeline (classification, dedup keys, links) is id-uniform
		uuid, isFoil, ok := moverCardID(b, row)
		if !ok {
			continue
		}
		row.MtgjsonUUID = uuid
		row.IsFoil = isFoil
		if meta, ok := screenerClassify(b, row.MtgjsonUUID); ok {
			rows = append(rows, screenerRow{MoverRow: row, Sealed: meta.Sealed, SetCode: meta.SetCode, Edition: meta.Edition})
		}
	}

	screenerCacheMu.Lock()
	if _, exists := screenerCache[key]; !exists && len(screenerCache) >= screenerCacheMax {
		var oldestKey string
		var oldest time.Time
		first := true
		for k, v := range screenerCache {
			if first || v.fetched.Before(oldest) {
				oldestKey, oldest, first = k, v.fetched, false
			}
		}
		delete(screenerCache, oldestKey)
	}
	screenerCache[key] = screenerCacheEntry{rows: rows, fetched: time.Now()}
	screenerCacheMu.Unlock()

	return rows, nil
}

type ScreenerVars struct {
	Metrics       []ScreenerMetric
	Windows       []ScreenerWindow
	SelMetric     int
	SelWindow     int
	SelKind       string
	Move          string
	MinPrice      float64
	MinPriorPrice float64
	MinPct        float64
	MaxPct        float64
	Editions      []EditionFacet
	SelEditions   []string
	SelEditionSet map[string]bool
	PageSizes     []int
	SelSize       int
	Rows          []ScreenerResult

	// Deferred marks the shell rendered before the rows exist: the filters
	// paint, and the page asks for the rows itself.
	Deferred bool
}

func atoiDefault(s string, def int) int {
	if v, err := strconv.Atoi(s); err == nil {
		return v
	}
	return def
}

func (s *site) Screener(w http.ResponseWriter, r *http.Request) {
	ds := s.datastore()
	b := ds.backend
	p := s.prices()
	sig := verifiedSignature(r)

	pageVars := genPageNav(s, r, ExtraNavs["Screener"].Name, sig)
	pageVars.Title = "Price Movers Screener"

	if PricesArchiveDB == nil {
		pageVars.Title = "This feature is not enabled"
		pageVars.ErrorMessage = ErrMsgDenied
		render(w, "screener.html", pageVars)
		return
	}

	// Reuse the Newspaper access tier.
	if !newspaperTier(sig) {
		pageVars.Title = "This feature is BANned"
		pageVars.ErrorMessage = ErrMsgDenied
		render(w, "screener.html", pageVars)
		return
	}

	r.ParseForm()
	metric := screenerProvider(r)
	window := atoiDefault(r.FormValue("window"), 30)
	if !validWindow(window) {
		window = 30
	}
	move := r.FormValue("move")
	if move != "up" && move != "down" && move != "either" {
		move = "up"
	}
	kind := r.FormValue("kind")
	if kind != "sealed" && kind != "both" {
		kind = "singles"
	}
	minPrice, _ := strconv.ParseFloat(formDecimal(r.FormValue("min_price")), 64)
	minWas, _ := strconv.ParseFloat(formDecimal(r.FormValue("min_was")), 64)
	minPct, _ := strconv.ParseFloat(formDecimal(r.FormValue("min_pct")), 64)
	maxPct, _ := strconv.ParseFloat(formDecimal(r.FormValue("max_pct")), 64)
	size := validPageSize(atoiDefault(r.FormValue("size"), 25))
	selEditions := r.Form["edition"]
	editionSet := map[string]bool{}
	for _, code := range selEditions {
		editionSet[code] = true
	}
	sorting := r.FormValue("sort")
	dir := r.FormValue("dir")
	pageIndex, _ := strconv.Atoi(r.FormValue("index"))

	// Fresh load with no filter params: apply the landing defaults.
	if screenerLanding(r) {
		minPrice = screenerLandingMinPrice
		minPct = screenerLandingMinPct
	}

	preferFlavor := readSearchMiscOpts(r).has("preferFlavor")

	sv := &ScreenerVars{
		Metrics:       screenerMetricList(),
		Windows:       screenerWindows,
		SelMetric:     metric,
		SelWindow:     window,
		SelKind:       kind,
		Move:          move,
		MinPrice:      minPrice,
		MinPriorPrice: minWas,
		MinPct:        minPct,
		MaxPct:        maxPct,
		SelEditions:   selEditions,
		SelEditionSet: editionSet,
		PageSizes:     screenerPageSizes,
		SelSize:       size,
	}
	pageVars.Screener = sv
	filter := screenerFilter{
		Metric: metric, Window: window, Kind: kind, Move: move,
		MinPrice: minPrice, MinPriorPrice: minWas, MinPct: minPct, MaxPct: maxPct,
	}

	// Building the rows is an archive read plus a resolve pass over tens of
	// thousands of them, and the page used to spend that wait as a blank tab.
	// Paint what the wait does not depend on, and let the page ask for the
	// rest itself - the request it makes carries rows=1 and is answered in
	// full. A warm cache renders here as it always did, since a round trip to
	// ask for what is already in hand is a round trip wasted.
	if r.FormValue("rows") != "1" {
		_, warm := cachedScreenerRows(screenerCacheKey(metric, window, minPrice, minWas))
		if !warm {
			sv.Deferred = true
			render(w, "screener.html", pageVars)
			return
		}
	}

	rows, err := cachedMovers(r.Context(), b, metric, window, minPrice, minWas)
	if err != nil {
		pageVars.InfoMessage = "Screener data is temporarily unavailable, please try again shortly"
		render(w, "screener.html", pageVars)
		return
	}

	results := filterScreenerRows(rows, filter)

	// Facet the edition list before narrowing, then apply the edition filter.
	sv.Editions = screenerEditions(results)
	results = filterByEditions(results, editionSet)

	sales, _ := velocityFor(r)
	pageVars.HasVelocity = sales != nil
	if sorting == "" || (sorting == "velocity" && !pageVars.HasVelocity) {
		sorting = "pct"
		if dir == "" {
			dir = "desc"
		}
	}
	if sorting == "velocity" {
		resolveScreenerRows(b, sales, results)
	}
	sortScreenerRows(results, sorting, dir)
	pageVars.SortOption = sorting
	pageVars.SortDir = dir

	// Only the visible page needs its cards, unless the sort asked for them all.
	var paged []ScreenerResult
	paged, pageVars.Pagination = Paginate(results, pageIndex, size, len(results))
	if sorting != "velocity" {
		resolveScreenerRows(b, sales, paged)
	}
	sv.Rows = paged
	if countScreener(r) {
		observeFacts(r, p, screenerFacts(readScreenerRun(r, filter, len(selEditions), size, pageVars.Pagination.CurrentIndex, sorting, dir)))
	}

	since := time.Now().AddDate(0, 0, -window)
	for _, res := range paged {
		c := uuid2card(b, p, res.CardID, preferFlavor, nil)
		c.VelocityRow = velocityRow(sales, res.CardID, pageVars.Currency)
		c.Events = cardEvents(ds, res.CardID, since, res.PctChange < 0)
		pageVars.Cards = append(pageVars.Cards, c)
		pageVars.CardHashes = append(pageVars.CardHashes, res.CardID)
	}

	if len(paged) == 0 {
		pageVars.InfoMessage = "No cards match the current filters"
	}

	render(w, "screener.html", pageVars)
}
