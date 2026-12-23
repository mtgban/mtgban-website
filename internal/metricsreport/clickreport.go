package metricsreport

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/mtgban/mtgban-website/observability"
)

// ClickNames are the names a click report reads, the prices' two last.
func ClickNames() []string {
	return append(slices.Sorted(maps.Keys(clickNames)), ClicksPriced, ClicksCents)
}

// ClickRow is one line of a click report, its clicks by side and by kind and
// the prices behind those that had one.
type ClickRow struct {
	Label string
	N     int64

	Retail, Buylist, Cart   int64 // add up to N
	Singles, Sealed, Graded int64
	Unsorted                int64 // with the three kinds, adds up to N
	Priced                  int64 // clicks with a price
	Cents                   int64 // their prices' sum
}

func (r *ClickRow) add(c Click, n int64) {
	r.N += n
	switch c.Side {
	case SideRetail:
		r.Retail += n
	case SideBuylist:
		r.Buylist += n
	default:
		r.Cart += n
	}
	switch c.Kind {
	case KindSingles:
		r.Singles += n
	case KindSealed:
		r.Sealed += n
	case KindGraded:
		r.Graded += n
	default:
		r.Unsorted += n
	}
}

// Average is the mean price in cents of the clicks that had one.
func (r ClickRow) Average() int64 {
	if r.Priced == 0 {
		return 0
	}
	return (r.Cents + r.Priced/2) / r.Priced
}

// ClickFilter keeps the clicks of one side and one kind; "" keeps every one.
type ClickFilter struct {
	Side, Kind string
}

func (f ClickFilter) keeps(c Click) bool {
	return (f.Side == "" || f.Side == c.Side) && (f.Kind == "" || f.Kind == c.Kind)
}

// ClickRows are the counts of one site over one range.
type ClickRows struct {
	Site  string
	Days  []observability.DayTotal // one period a day
	Parts []observability.DayTotal // one period, by tier and device
}

// ClickReport is the clicks that left for a store over a range and its
// breakdowns, each largest first but Days, which is newest first and starts
// at the first day with a click.
type ClickReport struct {
	Total   ClickRow
	Sides   []ClickRow
	Stores  []ClickRow
	Places  []ClickRow
	Tiers   []ClickRow
	Devices []ClickRow
	Sites   []ClickRow
	Days    []ClickRow
	// TopStores are the first stores' clicks a day, oldest first like a chart.
	TopStores []ClickSeries
}

// ClickSeries is one store's clicks on each of a report's days, oldest first.
type ClickSeries struct {
	Label string
	Data  []int64
}

var sideLabels = map[string]string{SideRetail: "Retail", SideBuylist: "Buylist", "": "Cart buttons"}

// topStoreLines is how many stores a report follows by day.
const topStoreLines = 5

// Clicks sums each site's counts over the range ending on to. stores names a
// store by any of its shorthands and by its family's code; one it lacks goes
// by its shorthand without the kind.
func Clicks(sites []ClickRows, stores map[string]string, keep ClickFilter, to time.Time) ClickReport {
	var out ClickReport
	bySide, byStore, byPlace := map[string]*ClickRow{}, map[string]*ClickRow{}, map[string]*ClickRow{}
	byTier, byDevice, bySite := map[string]*ClickRow{}, map[string]*ClickRow{}, map[string]*ClickRow{}
	byDay := map[int]*ClickRow{}
	storeDays := map[string]map[int]int64{}
	for _, site := range sites {
		for _, t := range site.Parts {
			c, ok := reportClick(t)
			if !ok || !keep.keeps(c) {
				continue
			}
			out.Total.count(c, t)
			tallyClick(bySide, sideLabels[c.Side], c, t)
			tallyClick(byStore, clickStoreName(c.Store, stores), c, t)
			tallyClick(byPlace, clickPlaces[c.Place].label, c, t)
			tallyClick(byTier, t.Tier, c, t)
			tallyClick(byDevice, t.Device, c, t)
			tallyClick(bySite, site.Site, c, t)
		}
		for _, t := range site.Days {
			c, ok := reportClick(t)
			if !ok || !keep.keeps(c) {
				continue
			}
			tallyClick(byDay, t.Period, c, t)
			if t.Name == ClicksPriced || t.Name == ClicksCents {
				continue
			}
			name := clickStoreName(c.Store, stores)
			if storeDays[name] == nil {
				storeDays[name] = map[int]int64{}
			}
			storeDays[name][t.Period] += t.N
		}
	}
	out.Sides, out.Stores, out.Places = rankedClicks(bySide), rankedClicks(byStore), rankedClicks(byPlace)
	out.Tiers, out.Devices, out.Sites = rankedClicks(byTier), rankedClicks(byDevice), rankedClicks(bySite)
	if len(byDay) == 0 {
		return out
	}
	oldest := slices.Max(slices.Collect(maps.Keys(byDay)))
	for period := range oldest + 1 {
		row := ClickRow{}
		if byDay[period] != nil {
			row = *byDay[period]
		}
		row.Label = to.AddDate(0, 0, -period).Format(time.DateOnly)
		out.Days = append(out.Days, row)
	}
	for _, s := range out.Stores[:min(topStoreLines, len(out.Stores))] {
		line := ClickSeries{Label: s.Label, Data: make([]int64, oldest+1)}
		for period, n := range storeDays[s.Label] {
			line.Data[oldest-period] = n
		}
		out.TopStores = append(out.TopStores, line)
	}
	return out
}

// reportClick reads a row as the click it counts, or the one its price is of.
func reportClick(t observability.DayTotal) (Click, bool) {
	if t.Name == ClicksPriced || t.Name == ClicksCents {
		_, known := clickPlaces[t.Value]
		return placedClick(t.Value, t.Scope), known
	}
	return StoreClick(t.Name, t.Scope, t.Value)
}

// count adds t, a click count or its prices, to the row.
func (r *ClickRow) count(c Click, t observability.DayTotal) {
	switch t.Name {
	case ClicksPriced:
		r.Priced += t.N
	case ClicksCents:
		r.Cents += t.N
	default:
		r.add(c, t.N)
	}
}

func tallyClick[K comparable](rows map[K]*ClickRow, key K, c Click, t observability.DayTotal) {
	if rows[key] == nil {
		rows[key] = &ClickRow{}
	}
	rows[key].count(c, t)
}

// rankedClicks are the rows labelled by their keys, most clicks first.
func rankedClicks(rows map[string]*ClickRow) []ClickRow {
	out := make([]ClickRow, 0, len(rows))
	for label, row := range rows {
		row.Label = label
		out = append(out, *row)
	}
	slices.SortFunc(out, func(a, b ClickRow) int {
		return cmp.Or(cmp.Compare(b.N, a.N), strings.Compare(a.Label, b.Label))
	})
	return out
}

// clickStoreName is the store a click's code belongs to.
func clickStoreName(code string, stores map[string]string) string {
	if code == "other" {
		return "Not named"
	}
	base := strings.TrimSuffix(strings.TrimSuffix(code, "Sealed"), "Graded")
	return cmp.Or(stores[code], stores[base], base, code)
}
