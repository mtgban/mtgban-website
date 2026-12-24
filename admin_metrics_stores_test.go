package main

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/metricsreport"
	"github.com/mtgban/mtgban-website/observability"
)

// clicksFixture is a store whose click queries answer clicks of every side and kind.
func clicksFixture() *fakeMetricsStore {
	f := newFakeMetrics()
	click := func(period int, name, scope, value string, n int64) observability.DayTotal {
		return observability.DayTotal{Period: period, Name: name, Scope: scope, Value: value, Tier: "Any", Device: "desktop", N: n}
	}
	rows := []observability.DayTotal{
		click(0, "ui.row.store", "seller", "CK", 40),
		click(1, "ui.row.store", "buyer", "CKSealed", 5),
		click(1, "ui.graded.ebay", "", "", 3),
		click(0, "ui.cart", "CK", "open", 2),
		click(0, "click.priced", "CK", "search_retail", 40),
		click(0, "click.cents", "CK", "search_retail", 150050),
	}
	f.named, f.byTier = rows, rows
	return f
}

func TestMetricsClicksSpan(t *testing.T) {
	day := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, from, to string
		wantTo         string
		wantDays       int
	}{
		{"no dates", "", "", "2026-11-10", 30},
		{"both", "2026-10-01", "2026-10-31", "2026-10-31", 31},
		{"one day", "2026-10-05", "2026-10-05", "2026-10-05", 1},
		{"swapped", "2026-10-31", "2026-10-01", "2026-10-31", 31},
		{"to alone", "", "2026-10-31", "2026-10-31", 30},
		{"from alone", "2026-11-01", "", "2026-11-10", 10},
		{"past the newest day", "2026-11-09", "2027-01-01", "2026-11-10", 2},
		{"all of it past", "2026-12-01", "2027-01-01", "2026-11-10", 1},
		{"longer than a query takes", "2020-01-01", "", "2026-11-10", metricsClickMaxDays},
		{"not a date", "x", "2026-13-01", "2026-11-10", 30},
	} {
		got := readMetricsClicks(url.Values{"from": {c.from}, "to": {c.to}}.Get)
		to, days := got.span(day, 30)
		if metricsDate(to) != c.wantTo || days != c.wantDays {
			t.Errorf("%s: %s over %d days, want %s over %d", c.name, metricsDate(to), days, c.wantTo, c.wantDays)
		}
	}
}

// The view reads every reader, on the site picked or on all of them, over the dates asked for.
func TestStoresViewQueries(t *testing.T) {
	withMetricsInstance(t, "magic")
	for _, c := range []struct {
		query string
		sites []string
	}{
		{"view=stores&from=2026-11-01&to=2026-11-05", []string{"magic", "magic"}},
		{"view=stores&from=2026-11-01&to=2026-11-05&instance=lorcana", []string{"lorcana", "lorcana"}},
		{"view=stores&from=2026-11-01&to=2026-11-05&instance=all", []string{"lorcana", "lorcana", "magic", "magic"}},
	} {
		store := clicksFixture()
		values, err := url.ParseQuery(c.query)
		if err != nil {
			t.Fatal(err)
		}
		v := loadTestView(t, store, testCache(store), observability.All(), readMetricsParams(values.Get, store.instances))
		var sites []string
		for _, q := range store.queries {
			sites = append(sites, q.Instance)
			if q.Signed || !q.Humans || q.Days != 5 || metricsDate(q.To) != "2026-11-05" || !slices.Equal(q.Names, metricsreport.ClickNames()) {
				t.Errorf("%s: query %+v", c.query, q)
			}
		}
		if !slices.Equal(sites, c.sites) {
			t.Errorf("%s: read %v, want %v", c.query, sites, c.sites)
		}
		if want := int64(50 * len(c.sites) / 2); v.Stores.Total.N != want {
			t.Errorf("%s: %d clicks, want %d", c.query, v.Stores.Total.N, want)
		}
	}
}

// A picker keeps the other choices: a preset range drops the typed dates, a
// site leaves all sites, and another view's tab carries none of it.
func TestStoresViewLinks(t *testing.T) {
	withMetricsInstance(t, "magic")
	store := clicksFixture()
	p := readMetricsParams(url.Values{"view": {"stores"}, "days": {"7"}, "instance": {"all"}, "from": {"2026-11-01"}, "side": {"buylist"}, "kind": {"nope"}}.Get, store.instances)
	v := loadTestView(t, store, testCache(store), observability.All(), p)
	link := func(links []MetricsLink, label string) MetricsLink {
		t.Helper()
		i := slices.IndexFunc(links, func(l MetricsLink) bool { return l.Label == label })
		if i < 0 {
			t.Fatalf("no link %q in %+v", label, links)
		}
		return links[i]
	}
	for _, c := range []struct {
		got  MetricsLink
		want MetricsLink
	}{
		{link(v.Windows, "365 days"), MetricsLink{"365 days", "?page=metrics&view=stores&days=365&instance=all&side=buylist", false}},
		{link(v.Windows, "7 days"), MetricsLink{"7 days", "?page=metrics&view=stores&days=7&instance=all&side=buylist", false}},
		{link(v.Instances, "All sites"), MetricsLink{"All sites", "?page=metrics&view=stores&days=7&from=2026-11-01&instance=all&side=buylist", true}},
		{link(v.Instances, "magic"), MetricsLink{"magic", "?page=metrics&view=stores&days=7&from=2026-11-01&side=buylist", false}},
		{link(v.Stores.KindLinks, "Sealed"), MetricsLink{"Sealed", "?page=metrics&view=stores&days=7&from=2026-11-01&instance=all&kind=sealed&side=buylist", false}},
		{link(v.Stores.KindLinks, "Every kind"), MetricsLink{"Every kind", "?page=metrics&view=stores&days=7&from=2026-11-01&instance=all&side=buylist", true}},
		{link(v.Views, "Explore"), MetricsLink{"Explore", "?page=metrics&view=explore&days=7&instance=all", false}},
	} {
		if c.got != c.want {
			t.Errorf("link = %+v, want %+v", c.got, c.want)
		}
	}
	if v.Stores.Total.N != 10 || v.Stores.Total.Retail != 0 {
		t.Errorf("buylist alone on two sites = %+v", v.Stores.Total)
	}
}

// The tab reopens on the view, site, range and filters, not on typed dates.
func TestStoresViewResume(t *testing.T) {
	withMetricsInstance(t, "magic")
	p := readMetricsParams(url.Values{"view": {"stores"}, "days": {"7"}, "instance": {"all"}, "from": {"2026-11-01"}, "to": {"2026-11-05"}, "side": {"buylist"}}.Get, []string{"magic"})
	if got, want := p.resume(), "view=stores&days=7&instance=all&side=buylist"; got != want {
		t.Errorf("resume = %q, want %q", got, want)
	}
	if p.Clicks.From.IsZero() {
		t.Error("resume dropped the dates of the view being drawn")
	}
}

func TestStoresViewRenders(t *testing.T) {
	v := renderView(t, clicksFixture(), renderViewRegistry(), metricsParams{View: "stores", Days: 30})
	html := metricsSection(t, v, false)
	wantAll(t, html, "the stores view", "<b>50</b> clicks to stores", "<b>$1,500.50</b> in prices clicked, $37.51 on average over 40 clicks",
		`<input type="date" name="from" value="2026-10-12" max="2026-11-10">`, `<input type="date" name="to" value="2026-11-10" max="2026-11-10">`,
		"<h2>By store</h2>", `<canvas id="metrics-clicks"`, "Oct 12, 2026 to Nov 10, 2026", `<th class="num">Sealed</th>`,
		`<th class="num">Unspecified</th>`, "Unspecified: cart buttons and stores listed as Not named don't say what kind of product it was.")
	wantNone(t, html, "the stores view", "Include anonymous", "<h2>By site</h2>")
	named := newFakeMetrics()
	named.named = clicksFixture().named[:3]
	named.byTier = named.named
	html = metricsSection(t, renderView(t, named, renderViewRegistry(), metricsParams{View: "stores", Days: 30}), false)
	wantAll(t, html, "a view whose clicks all say their kind", "<b>48</b> clicks to stores", `<th class="num">Sealed</th>`)
	wantNone(t, html, "a view whose clicks all say their kind", "Unspecified")
	if len(v.Charts) != 1 || len(v.Charts[0].Labels) != 2 || v.Charts[0].Series[0].Data[1] != 42 {
		t.Errorf("charts = %+v", v.Charts)
	}
	empty := metricsSection(t, renderView(t, newFakeMetrics(), renderViewRegistry(), metricsParams{View: "stores", Days: 30}), false)
	wantAll(t, empty, "an empty stores view", "No click left for a store in this range.")
	failed := newFakeMetrics()
	failed.err = errors.New("database down")
	broken := metricsSection(t, renderView(t, failed, renderViewRegistry(), metricsParams{View: "stores", Days: 30}), false)
	if strings.Contains(broken, "No click left") || !strings.Contains(broken, metricsReadFailedText) {
		t.Error("a failed read is shown as no clicks")
	}
}

// One name covers a store's singles, sealed and graded scrapers and its family's code.
func TestMetricsStoreNames(t *testing.T) {
	info := func(name, shorthand, family string) mtgban.Seller {
		return mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: name, Shorthand: shorthand, Family: family})
	}
	got := metricsStoreNames(newPrices(nil, []mtgban.Seller{
		info("TCG Direct", "TCGDirect", "TCG"), info("TCGplayer", "TCGPlayer", "TCG"),
		info("Zed Cards", "ZZ", "ZZ"), info("Zed Cards", "ZZSealed", "ZZ"), info("Alone", "AL", ""),
	}, nil, scraperIndex{}))
	if got["TCGPlayer"] == "" || got["TCGPlayer"] != got["TCG"] || got["TCGDirect"] != got["TCG"] {
		t.Errorf("TCG = %v", got)
	}
	if got["ZZSealed"] != "Zed Cards" || got["ZZ"] != "Zed Cards" || got["AL"] != "Alone" {
		t.Errorf("names = %v", got)
	}
	if metricsStoreNames(nil) != nil {
		t.Error("names without a snapshot")
	}
}
