package main

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/metricsreport"
	"github.com/mtgban/mtgban-website/observability"
)

// metricsClickWindows are the ranges the Stores view offers beside its two dates.
var metricsClickWindows = []int{7, 30, 90, 180, 365}

// metricsClickMaxDays is the longest range the Stores view reads, the most a day query takes.
const metricsClickMaxDays = 400

// metricsClicks is what the Stores view is asked for past the shared pickers.
type metricsClicks struct {
	AllSites bool
	From, To time.Time // the dates typed, zero for none
	metricsreport.ClickFilter
}

// readMetricsClicks validates the Stores view's own parameters.
func readMetricsClicks(get func(string) string) metricsClicks {
	c := metricsClicks{AllSites: get("sites") == "all"}
	// a date that does not parse is the zero time, as one not given
	c.From, _ = time.Parse(time.DateOnly, get("from"))
	c.To, _ = time.Parse(time.DateOnly, get("to"))
	if !c.From.IsZero() && !c.To.IsZero() && c.From.After(c.To) {
		c.From, c.To = c.To, c.From
	}
	if v := get("side"); slices.Contains([]string{metricsreport.SideRetail, metricsreport.SideBuylist}, v) {
		c.Side = v
	}
	if v := get("kind"); slices.Contains([]string{metricsreport.KindSingles, metricsreport.KindSealed, metricsreport.KindGraded}, v) {
		c.Kind = v
	}
	return c
}

// keep is the pairs a link carries to stay on the same clicks.
func (c metricsClicks) keep() []string {
	var out []string
	if c.AllSites {
		out = append(out, "sites", "all")
	}
	if !c.From.IsZero() {
		out = append(out, "from", metricsDate(c.From))
	}
	if !c.To.IsZero() {
		out = append(out, "to", metricsDate(c.To))
	}
	if c.Side != "" {
		out = append(out, "side", c.Side)
	}
	if c.Kind != "" {
		out = append(out, "kind", c.Kind)
	}
	return out
}

// span is the range to read: its last day, no later than day, the newest
// complete one, and its length, days where no first date was typed.
func (c metricsClicks) span(day time.Time, days int) (to time.Time, length int) {
	to = day
	if !c.To.IsZero() && c.To.Before(day) {
		to = c.To
	}
	if !c.From.IsZero() {
		days = int(to.Sub(c.From).Hours()/24) + 1
	}
	return to, min(max(days, 1), metricsClickMaxDays)
}

// MetricsStores is the Stores view: the clicks that left for a store.
type MetricsStores struct {
	metricsreport.ClickReport
	From, To  string // the range read, as the date boxes hold it; "" before a day is complete
	Newest    string // the last day a date box takes
	Hidden    []MetricsField
	SideLinks []MetricsLink // which clicks are counted, by side and by kind
	KindLinks []MetricsLink
	AllSites  bool
	Counted   bool // at least one site's counts were read on a complete day
	Read      MetricsRead
	LineID    string // the by-day chart, "" with no click
}

// stores builds the Stores view over the sites in v's picker, or the one picked.
func (l *metricsLoader) stores(v *MetricsView, names map[string]string, p metricsParams, day time.Time, folded bool) *MetricsStores {
	c := p.Clicks
	out := &MetricsStores{AllSites: c.AllSites, Read: metricsRead(v.FoldedKnown)}
	form := p
	form.Clicks.From, form.Clicks.To = time.Time{}, time.Time{}
	out.Hidden = metricsFields("stores", form.rest(form.keep()...))
	for _, side := range []MetricsLink{{Label: "Retail and buylist"}, {Label: "Retail", URL: metricsreport.SideRetail}, {Label: "Buylist", URL: metricsreport.SideBuylist}} {
		q := p
		q.Clicks.Side = side.URL
		out.SideLinks = append(out.SideLinks, MetricsLink{Label: side.Label, URL: q.link("stores", q.keep()...), Active: c.Side == side.URL})
	}
	for _, kind := range []MetricsLink{{Label: "Every kind"}, {Label: "Singles", URL: metricsreport.KindSingles}, {Label: "Sealed", URL: metricsreport.KindSealed}, {Label: "Graded", URL: metricsreport.KindGraded}} {
		q := p
		q.Clicks.Kind = kind.URL
		out.KindLinks = append(out.KindLinks, MetricsLink{Label: kind.Label, URL: q.link("stores", q.keep()...), Active: c.Kind == kind.URL})
	}
	if !folded {
		return out
	}
	to, days := c.span(day, p.Days)
	out.From, out.To, out.Newest = metricsDate(to.AddDate(0, 0, 1-days)), metricsDate(to), metricsDate(day)
	sites := []string{p.Instance}
	if c.AllSites {
		sites = l.instances()
	}
	var rows []metricsreport.ClickRows
	for _, site := range sites {
		q := observability.DayQuery{Instance: site, To: to, Days: days, Step: 1, Humans: !p.Bots, Names: metricsreport.ClickNames()}
		byDay, daysOK := l.days("clickdays", "", q)
		q.Step, q.ByTier, q.ByDevice = 0, true, true
		parts, partsOK := l.days("clicks", "", q)
		if daysOK && partsOK {
			rows = append(rows, metricsreport.ClickRows{Site: site, Days: byDay, Parts: parts})
		}
	}
	out.Counted, out.Read = len(rows) > 0, metricsRead(len(rows) > 0)
	out.ClickReport = metricsreport.Clicks(rows, names, c.ClickFilter, to)
	if len(out.Days) > 0 {
		out.LineID = "metrics-clicks"
		v.Charts = append(v.Charts, metricsClickChart(out.LineID, out.ClickReport))
	}
	return out
}

// metricsClickChart is every click a day, then the first stores' own.
func metricsClickChart(id string, r metricsreport.ClickReport) MetricsChart {
	all := MetricsSeries{Label: "All stores"}
	chart := MetricsChart{ID: id, Kind: "line"}
	for _, d := range slices.Backward(r.Days) {
		chart.Labels = append(chart.Labels, d.Label)
		all.Data = append(all.Data, d.N)
	}
	chart.Series = append(chart.Series, all)
	for _, s := range r.TopStores {
		chart.Series = append(chart.Series, MetricsSeries{Label: s.Label, Data: s.Data})
	}
	return chart
}

// metricsStoreNames names each loaded store by every shorthand it goes by and
// by its family's code, the singles, sealed and graded scrapers of one store alike.
func metricsStoreNames(p *prices) map[string]string {
	if p == nil {
		return nil
	}
	families := map[string]*StoreFamily{}
	add := func(info mtgban.ScraperInfo) {
		key := cmp.Or(info.Family, info.Shorthand)
		if families[key] == nil {
			families[key] = &StoreFamily{Key: key}
		}
		if !slices.Contains(families[key].Shorthands, info.Shorthand) {
			families[key].Shorthands = append(families[key].Shorthands, info.Shorthand)
		}
	}
	for _, seller := range p.sellers {
		add(seller.Info())
	}
	for _, vendor := range p.vendors {
		add(vendor.Info())
	}
	names := map[string]string{}
	for key, family := range families {
		slices.Sort(family.Shorthands)
		name := p.familyDisplayName(family)
		names[key] = name
		for _, shorthand := range family.Shorthands {
			names[shorthand] = name
		}
	}
	return names
}

// metricsFields are a GET form's hidden parameters for a view, in link's order.
func metricsFields(view string, rest map[string][]string) []MetricsField {
	out := []MetricsField{{"page", "metrics"}, {"view", view}}
	for _, k := range slices.Sorted(maps.Keys(rest)) {
		out = append(out, MetricsField{Key: k, Value: rest[k][0]})
	}
	return out
}

// Range is the days a view covers, in words.
func (v *MetricsView) Range() string {
	if v.Stores == nil {
		return fmt.Sprintf("last %d days", v.Days)
	}
	from, err := time.Parse(time.DateOnly, v.Stores.From)
	if err != nil {
		return ""
	}
	to, err := time.Parse(time.DateOnly, v.Stores.To)
	if err != nil {
		return ""
	}
	return from.Format("Jan 2, 2006") + " to " + to.Format("Jan 2, 2006")
}

// metricsClickCount is a click table's cell: empty for none, so a phone's card leaves it out.
func metricsClickCount(n int64) string {
	if n == 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

// metricsClickUSD is metricsClickCount for a sum of prices in cents.
func metricsClickUSD(cents int64) string {
	if cents == 0 {
		return ""
	}
	return formatUSD(cents)
}
