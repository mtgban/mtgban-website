package main

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/internal/metricsreport"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
	"github.com/mtgban/mtgban-website/observability"
)

// metricsTemplateCache is the production cache, built by the first test that renders.
var metricsTemplateCache struct {
	mu    sync.Mutex
	cache map[string]*template.Template
}

// metricsCachedSet is the cached admin page, desktop or mobile; building it swaps DevMode for the test.
func metricsCachedSet(t *testing.T, mobile bool) *template.Template {
	t.Helper()
	metricsTemplateCache.mu.Lock()
	defer metricsTemplateCache.mu.Unlock()
	if metricsTemplateCache.cache == nil {
		saved := DevMode
		DevMode = false
		t.Cleanup(func() { DevMode = saved })
		built, err := buildTemplateCache()
		if err != nil {
			t.Fatalf("building the template cache: %v", err)
		}
		metricsTemplateCache.cache = built
	}
	cache := metricsTemplateCache.cache
	key := "admin.html"
	if mobile {
		key = "mobile/admin.html"
	}
	tmpl, ok := cache[key]
	if !ok {
		t.Fatalf("the cache has no %s", key)
	}
	return tmpl
}

// metricsPage renders the whole desktop admin page from the cache at the metrics tab.
func metricsPage(t *testing.T, v *MetricsView) string {
	t.Helper()
	tmpl := metricsCachedSet(t, false)
	var buf bytes.Buffer
	vars := PageVars{Title: "Admin", UserNav: &NavElem{}, Page: "metrics", AdminVars: AdminVars{Metrics: v}}
	if err := tmpl.ExecuteTemplate(&buf, tmpl.Name(), vars); err != nil {
		t.Fatalf("rendering admin.html: %v", err)
	}
	return lfOnly(buf.String())
}

// lfOnly is rendered HTML with CRLF line ends made LF, so a match does not depend on the checkout's.
func lfOnly(html string) string {
	return strings.ReplaceAll(html, "\r\n", "\n")
}

// metricsSection executes the shell alone, called with PageVars, from the desktop or mobile set.
func metricsSection(t *testing.T, v *MetricsView, mobile bool) string {
	t.Helper()
	var buf bytes.Buffer
	vars := PageVars{Page: "metrics", IsMobile: mobile, AdminVars: AdminVars{Metrics: v}}
	if err := metricsCachedSet(t, mobile).ExecuteTemplate(&buf, "admin-metrics", vars); err != nil {
		t.Fatalf("rendering admin-metrics (mobile=%v): %v", mobile, err)
	}
	return lfOnly(buf.String())
}

var metricsRenderDay = time.Date(2026, time.March, 4, 0, 0, 0, 0, time.UTC)

// metricsShellFor is a folded view's shell for view, as the loader builds it.
func metricsShellFor(view string) *MetricsView {
	p := metricsParams{View: view, Instance: observabilityInstance, Days: metricsDefaultDays}
	v := newMetricsView(p, []string{observabilityInstance})
	v.Folded, v.FoldedKnown, v.Through = true, true, metricsRenderDay
	return v
}

// hrefOf is how html/template prints a link the view built.
func hrefOf(u string) string {
	return `href="` + strings.ReplaceAll(u, "&", "&amp;") + `"`
}

func wantAll(t *testing.T, html, what string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(html, w) {
			t.Errorf("%s lacks %q", what, w)
		}
	}
}

func wantNone(t *testing.T, html, what string, nots ...string) {
	t.Helper()
	for _, w := range nots {
		if strings.Contains(html, w) {
			t.Errorf("%s holds %q", what, w)
		}
	}
}

func TestMetricsTabIsItsOwnPage(t *testing.T) {
	dash := renderAdminPage(t, PageVars{Page: "dashboard"})
	wantAll(t, dash, "the dashboard", "location.href='?page=metrics'", `id="panel-metrics"`)
	wantNone(t, dash, "the dashboard", "Feature metrics are off", `class="admin-metrics"`)
	off := metricsPage(t, nil)
	wantAll(t, off, "metrics with no store", "Feature metrics are off: this site has no instance_name, no observability database, or the feature tables could not be created.")
}

func TestMetricsShellLinksKeepWhatDiffers(t *testing.T) {
	withMetricsInstance(t, "magic")
	p := metricsParams{View: "remove", Instance: "lorcana", Days: 30, Anon: true}
	v := newMetricsView(p, []string{"magic", "lorcana"})
	v.Folded, v.FoldedKnown, v.Through, v.Remove = true, true, metricsRenderDay, &MetricsRemove{}
	html := metricsPage(t, v)

	for _, group := range [][]MetricsLink{v.Instances, v.Windows, v.Views} {
		for _, l := range group {
			wantAll(t, html, "the shell", hrefOf(l.URL))
		}
	}
	wantAll(t, html, "the shell",
		"lorcana &middot; last 30 days &middot; counts complete through Mar 4, 2026",
		// this site's instance and the default window drop out of the link
		hrefOf("?page=metrics&view=remove&anon=1&days=30"),
		hrefOf("?page=metrics&view=remove&anon=1&instance=lorcana"),
		// Signed in drops anon; Include bots adds bots and keeps the rest
		hrefOf("?page=metrics&view=remove&days=30&instance=lorcana")+`>Signed in</a>`,
		hrefOf("?page=metrics&view=remove&anon=1&bots=1&days=30&instance=lorcana")+`>Include bots</a>`,
		// the active choices link to the page as it is
		hrefOf("?page=metrics&view=remove&anon=1&days=30&instance=lorcana")+` class="active">Include anonymous</a>`,
		hrefOf("?page=metrics&view=remove&anon=1&days=30&instance=lorcana")+` class="active">Humans</a>`,
		hrefOf("?page=metrics&view=invest&anon=1&days=30&instance=lorcana")+`>Invest</a>`,
		`class="active" aria-current="page">Remove</a>`,
	)
	wantNone(t, html, "a folded shell", "No day has been folded yet", "A query did not answer")
}

func TestMetricsShellStates(t *testing.T) {
	v := metricsShellFor("invest")
	v.Folded, v.Through = false, time.Time{}
	v.Failed = true
	v.Notes = []string{"Controls: not measured yet.", "Settings: not measured yet."}
	v.Invest = &MetricsInvest{Sections: metricsSections(nil)}
	html := metricsPage(t, v)
	wantAll(t, html, "an unfolded, failed shell",
		"no complete day yet", "No complete day yet: the first nightly summary has not run.",
		"A query did not answer; what is below may be missing a part.",
		`<div class="admin-msg">Controls: not measured yet.</div>`,
		`<div class="admin-msg">Settings: not measured yet.</div>`)
	wantNone(t, html, "an unfolded shell", "through Jan 1, 0001")
	wantNone(t, metricsSection(t, v, false), "an unfolded section", "fold")
}

func TestOverviewRenders(t *testing.T) {
	v := metricsShellFor("overview")
	v.Notes = []string{"Controls: not measured yet."}
	v.Overview = &MetricsOverview{Live: true, LiveKnown: true, Counted: true, DaysData: 37, DigestReady: true, NothingChanged: metricsreport.NothingChanged,
		Remove: []MetricsCandidateRow{{Candidate: metricsreport.Candidate{Name: "search.sort", Value: "alpha", Class: metricsreport.ClassUnused,
			Area: "search", Help: "Sort order picked on search", RateText: "0.00% of requests", Denom: 300}, URL: "?page=metrics&view=feature&name=search.sort"}},
		Invest: []MetricsSignalRow{{Signal: metricsreport.Signal{Section: metricsreport.SectionFailures, Label: "Empty searches", Count: 30, Denom: 200,
			Help: "Searches that found nothing"}, RateText: "15.0%"},
			// a wall has a count and nothing to rate it against
			{Signal: metricsreport.Signal{Section: metricsreport.SectionWalls, Label: "Upload row cap", Count: 12}}},
		Areas:    []MetricsAreaRow{{Area: "search", Events: 1200, URL: "?page=metrics&view=feature&area=search"}},
		StockDay: metricsRenderDay,
		Stock: []MetricsStockGroup{{Name: "stock.pref", Help: "Saved preferences", Total: 40,
			Rows: []MetricsShare{{Label: "magic dark", N: 10, Share: 0.25}, {Label: "magic light", N: 30, Share: 0.75}}}},
		MoreRows: []MetricsMoreArea{{Area: "upload", Rows: 4}},
	}
	html := metricsPage(t, v)
	wantAll(t, html, "the overview",
		"Counters live", "37 days of data", "Controls: not measured yet.", metricsreport.NothingChanged,
		"last 7 days against the 7 before, signed-in",
		"Consider removing", "Consider investing", "search.sort", "alpha", "and 4 more in upload",
		`title="Sort order picked on search"`, "unused", "0.00% of requests",
		"Empty searches", "15.0%", `title="Searches that found nothing"`,
		"Upload row cap", `12 <span class="admin-metrics-dim">counted</span>`,
		hrefOf("?page=metrics&view=feature&area=search")+`>search</a>`,
		"Stored state, all sites", "counts from Mar 4, 2026", "<details>", "stock.pref", "Saved preferences",
		"magic dark", "25.0%", "75.0%",
		// the area number is counted events, said to be no ranking of use
		`<th class="num">Counted events</th>`, metricsAreasNoteStart, "not which area is used more")
	wantNone(t, html, "the overview", ">Uses<", "uses in the window")
}

// Each Overview block's empty line, in every state its counts can be in.
func TestOverviewEmptyBlocksSayWhy(t *testing.T) {
	const counted, notYet = "Nothing unused or rare in this window", "No complete day yet: the first nightly summary has not run."
	v := metricsShellFor("overview")
	v.Overview = &MetricsOverview{LiveKnown: true, Counted: true, NothingChanged: metricsreport.NothingChanged, RemoveEmpty: counted}
	html := metricsPage(t, v)
	wantAll(t, html, "counted and empty", counted, "Nothing to report in this window", "No area has rows in this window", "0 days of data",
		"Stored state: not measured.", ">not measured</span>", "The digest could not be built")
	wantNone(t, html, "counted and empty", notYet, metricsReadFailedText, metricsreport.NothingChanged)

	v.Folded, v.Through = false, time.Time{}
	v.Overview = &MetricsOverview{LiveKnown: true, NothingChanged: metricsreport.NothingChanged}
	html = metricsPage(t, v)
	wantAll(t, html, "nothing complete yet", notYet)
	wantNone(t, html, "nothing complete yet", counted, "days of data", metricsReadFailedText)

	v = metricsShellFor("overview")
	v.Overview = &MetricsOverview{LiveKnown: true, Read: metricsRead(false), StockRead: metricsRead(false)}
	html = metricsPage(t, v)
	wantAll(t, html, "a failed read", metricsReadFailedText, ">could not be read</span>")
	wantNone(t, html, "a failed read", counted, notYet, "days of data", "Stored state: not measured.", ">not measured</span>")

	v.Overview = &MetricsOverview{DigestReady: true, NothingChanged: metricsreport.NothingChanged,
		Changes: metricsreport.Digest{Sections: []metricsreport.DigestSection{{Title: "Moved most", Lines: []string{"search.sort: 4 to 12"}}}}}
	html = metricsPage(t, v)
	wantAll(t, html, "a digest with lines", "<h3>Moved most</h3>", "<li>search.sort: 4 to 12</li>")
	wantNone(t, html, "a digest with lines", metricsreport.NothingChanged)

	v.Overview = &MetricsOverview{LiveKnown: true, LastFlush: time.Date(2026, time.March, 4, 9, 30, 0, 0, time.UTC)}
	wantAll(t, metricsPage(t, v), "a stale counter", "Counters not saving, last saved Mar 4 09:30 UTC")
}

// renderRemoveRegistry has a count-measured option, a day-measured control, a page-list control and pages.
func renderRemoveRegistry() []observability.Name {
	return []observability.Name{
		{Name: "metrics.flush", Report: observability.ReportInternal},
		{Name: "page.view", Values: observability.ValuePage, Report: observability.ReportCandidate, Unit: observability.UnitValue, Kind: "page", Area: "site", Help: "Page views, by page."},
		{Name: "search.sort", Area: "search", Values: observability.ValueEnum, Enum: []string{"alpha", "price"}, Report: observability.ReportCandidate, Kind: "option", Page: "*", Help: "Order the results were sorted in."},
		{Name: "search.view", Area: "search", Values: observability.ValueEnum, Enum: []string{"grid"}, Report: observability.ReportCandidate, Kind: "control", Page: "search", Help: "Result layout picked."},
		{Name: "bot.cmd", Area: "bot", Values: observability.ValueEnum, Enum: []string{"price", "help"}, Report: observability.ReportCandidate, Kind: "control", Help: "Bot commands run."},
	}
}

// renderRemoveView builds the Remove view the way the loader does, from rows.
func renderRemoveView(t *testing.T) *MetricsView {
	t.Helper()
	return renderRemoveViewFor(t, metricsParams{View: "remove", Instance: observabilityInstance, Days: 90})
}

// renderRemoveViewFor is renderRemoveView for params p.
func renderRemoveViewFor(t *testing.T, p metricsParams) *MetricsView {
	t.Helper()
	rows := fullRows("metrics.flush", "", "", 1440, 3)
	rows = append(rows, fullRows("page.view", "", "sets", 100, 3)...)
	rows = append(rows, observability.DayTotal{Name: "page.view", Value: "search", N: 5, Days: 9, First: loaderTestDay.AddDate(0, 0, -8), Last: loaderTestDay})
	rows = append(rows, fullRows("search.sort", "", "alpha", 1, 3)[2])
	rows = append(rows, fullRows("bot.cmd", "", "price", 5, 3)...)
	reviews := []observability.Review{{Name: "bot.cmd", Value: "price", Verdict: "keep", Note: "used by the guide"}}
	v := metricsShellFor("remove")
	v.Remove = buildMetricsRemove(renderRemoveRegistry(), metricsTestLists, rows, nil, true, reviews, 60, p)
	v.Remove.Counted = true
	v.Remove.ReviewURL = p.link("remove")
	return v
}

func TestRemoveRenders(t *testing.T) {
	html := metricsPage(t, renderRemoveView(t))
	wantAll(t, html, "the remove view",
		// one line counts every area's rows; each area is a closed details whose summary counts its rows
		`<p class="admin-metrics-total">4 candidates: 3 unused, 1 rare. Open an area to see its rows.</p>`,
		"check when a control shipped before removing it",
		`<details class="admin-section admin-metrics-area">`+"\n"+`<summary class="admin-section-header"><h2>site</h2> <span class="count">1 unused</span></summary>`,
		`<summary class="admin-section-header"><h2>search</h2> <span class="count">1 unused, 1 rare</span></summary>`,
		`<summary class="admin-section-header"><h2>bot</h2> <span class="count">1 unused</span></summary>`,
		// Help is printed as text on every row (M3), not only as a tooltip
		`<span class="admin-metrics-help">Order the results were sorted in.</span>`,
		`<span class="admin-metrics-help">Bot commands run.</span>`,
		`<span class="admin-metrics-help">Result layout picked.</span>`,
		"search.sort</a>: price", `<td class="admin-metrics-class">unused</td>`, `<td class="admin-metrics-class">rare</td>`,
		// counted against page views: a rate and the count it is out of
		"<th>Out of</th>", "305 views of every page", "0.00% of requests", "0.32% of requests", "90 days; counted on views of every page",
		// counted on days: no rate, no count to be out of
		"no rate, measured in days", "90 days; counted on days the counter ran",
		`id="rm-search.sort----price"`, `id="rm-bot.cmd----help"`,
		"<td>not in the last 60 days</td>",
		// one name and every setting, none of which has sent a snapshot here
		fmt.Sprintf("Not measured (%d, %d of them settings)", 1+preferenceSettings(), preferenceSettings()), "9 days measured, 14 needed; counted on views of the search page",
		"Not measured yet: no browser has reported its settings on the upload page.",
		"Reviewed (1)", `<td class="admin-metrics-class">keep</td>`, "used by the guide",
		// each row and each reviewed row has a folded review form that posts to this view
		`<th>Review</th>`, `<details class="admin-metrics-review-box">`+"\n"+`<summary>Review</summary>`,
		`<summary>Marked keep</summary>`, `<form method="POST" action="/admin?page=metrics&amp;view=remove" class="admin-metrics-review">`,
		`name="reviewNote" maxlength="`+strconv.Itoa(observability.ReviewNoteMax)+`"`,
		`<option value="keep">keep</option>`, `<option value="remove">remove</option>`, `<option value="watch">watch</option>`,
		`<input type="hidden" name="reviewName" value="search.sort">`, `<input type="hidden" name="reviewValue" value="price">`,
		`>Mark reviewed</button>`, `<label>Verdict<span class="admin-metrics-hidden"> for search.sort price</span>`,
		// the reviewed row's form holds its verdict and note, and can clear the mark
		`<option value="keep" selected>keep</option>`, `<option value="clear">clear the mark</option>`,
		`value="used by the guide"`, `>Save the mark</button>`)
	wantNone(t, html, "the remove view", "too few to say", "0.0%", "Denominator", "ui.load", "flushed")
	section := metricsSection(t, renderRemoveView(t), false)
	wantNone(t, section, "the remove section", "onclick", "onsubmit", "<script", `admin-metrics-area" open`, `admin-metrics-review-box" open`)
	if n := strings.Count(section, `<details class="admin-metrics-review-box">`); n != 5 {
		t.Errorf("%d folded review forms, want 5", n)
	}
	if n := strings.Count(section, `<form method="POST" action="/admin?page=metrics&amp;view=remove"`); n != 5 {
		t.Errorf("%d review forms, want one on each of the 4 candidate rows and the reviewed row", n)
	}
	// name rows that are not measured come before the setting rows, even one named after state.set
	late := observability.Name{Name: "upload.late", Area: "search", Values: observability.ValueEnum, Enum: []string{"a"},
		Report: observability.ReportCandidate, Kind: "control", Page: "search", Help: "Named after the settings."}
	v := renderRemoveView(t)
	rows := append(fullRows("metrics.flush", "", "", 1440, 3),
		observability.DayTotal{Name: "page.view", Value: "search", N: 5, Days: 9, First: loaderTestDay.AddDate(0, 0, -8), Last: loaderTestDay})
	v.Remove = buildMetricsRemove(append(renderRemoveRegistry(), late), metricsTestLists, rows, nil, true, nil, 60,
		metricsParams{View: "remove", Instance: observabilityInstance, Days: 90})
	if v.Remove.NotMeasuredSettings != preferenceSettings() {
		t.Errorf("%d setting rows counted, want %d", v.Remove.NotMeasuredSettings, preferenceSettings())
	}
	for _, mobile := range []bool{false, true} {
		html := metricsSection(t, v, mobile)
		summary := fmt.Sprintf("Not measured (%d, %d of them settings)", len(v.Remove.NotMeasured), preferenceSettings())
		name := strings.Index(html, "Named after the settings.")
		setting := strings.Index(html, `id="rm-state.set--`)
		if !strings.Contains(html, summary) || name < 0 || setting < 0 || name > setting {
			t.Errorf("mobile %v: want %q and the name row (at %d) before the first setting row (at %d)", mobile, summary, name, setting)
		}
	}
}

// The note is the only free text stored: escaped where it is shown and where the form holds it.
func TestReviewNoteIsEscaped(t *testing.T) {
	const note = "<script>alert(\"x\")</script> it's a & b\nline"
	v := renderRemoveView(t)
	v.Remove.Reviewed[0].Note = note
	for _, mobile := range []bool{false, true} {
		html := metricsSection(t, v, mobile)
		esc := template.HTMLEscapeString(note)
		cell := `<td class="admin-metrics-wrap">`
		if mobile {
			cell = `<td class="admin-metrics-wrap" data-label="Note">`
		}
		wantAll(t, html, "a reviewed row", cell+esc+`</td>`, `value="`+esc+`"`)
		wantNone(t, html, "a reviewed row", "<script>alert", `it's`, `"x"`, " & b")
	}
}

// When the marks could not be read, no form is offered.
func TestReviewFormsNeedTheMarks(t *testing.T) {
	v := renderRemoveView(t)
	v.Remove.ReviewsFailed, v.Remove.Reviewed = true, nil
	html := metricsPage(t, v)
	wantAll(t, html, "reviews failed", "Review marks could not be read")
	wantNone(t, html, "reviews failed", "<form method=\"POST\"", "reviewNote", "<th>Review</th>")
}

// Each Remove group's empty line, in every state its counts can be in.
func TestRemoveEmptyStates(t *testing.T) {
	const notYet = "No complete day yet: the first nightly summary has not run."
	v := metricsShellFor("remove")
	v.Remove = &MetricsRemove{Counted: true, Empty: "Nothing is unused or rare in this window."}
	html := metricsPage(t, v)
	wantAll(t, html, "counted and empty", "Nothing is unused or rare in this window.",
		"Not measured (0)", "Every candidate is measured.", "Reviewed (0)", "Nothing has been reviewed.")
	wantNone(t, html, "counted and empty", notYet, metricsReadFailedText)

	v.Folded, v.Through = false, time.Time{}
	v.Remove = &MetricsRemove{Read: metricsRead(true)}
	html = metricsPage(t, v)
	wantAll(t, html, "nothing complete yet", notYet)
	wantNone(t, html, "nothing complete yet", "Nothing is unused or rare", "Every candidate is measured.", "Nothing has been reviewed.")

	v = metricsShellFor("remove")
	v.Remove = &MetricsRemove{Read: metricsRead(false)}
	html = metricsPage(t, v)
	wantAll(t, html, "a failed read", metricsReadFailedText)
	wantNone(t, html, "a failed read", "Nothing is unused or rare", "Every candidate is measured.", "Nothing has been reviewed.", notYet)

	v.Remove = &MetricsRemove{Counted: true, ReviewsFailed: true}
	html = metricsPage(t, v)
	wantAll(t, html, "reviews failed", "Review marks could not be read.", "Every candidate is measured.")
	wantNone(t, html, "reviews failed", "Nothing has been reviewed.")
}

// Each Invest section's empty line, in every state its counts can be in.
func TestInvestEmptyStates(t *testing.T) {
	v := metricsShellFor("invest")
	v.Invest = &MetricsInvest{Sections: metricsSections(nil), Counted: true}
	wantAll(t, metricsPage(t, v), "counted and empty", "Nothing to report")
	v.Invest = &MetricsInvest{Sections: metricsSections(nil)}
	html := metricsPage(t, v)
	wantAll(t, html, "nothing complete yet", "No complete day yet: the first nightly summary has not run.")
	wantNone(t, html, "nothing complete yet", "Nothing to report")
	v.Invest.Read = metricsRead(false)
	html = metricsPage(t, v)
	wantAll(t, html, "a failed read", metricsReadFailedText)
	wantNone(t, html, "a failed read", "Nothing to report", "No complete day yet")
}

func TestInvestRenders(t *testing.T) {
	v := metricsShellFor("invest")
	v.Invest = &MetricsInvest{Sections: metricsSections([]MetricsSignalRow{
		{Signal: metricsreport.Signal{Section: metricsreport.SectionWalls, Label: "Search hit the free cap", Name: "search.wall",
			Evidence: "Free 40", Count: 52, Denom: 3000, Previous: 30, Rate: 0.0173, Help: "A reader met a tier limit"},
			RateText: "1.7%", Tiers: "Any 12, Legacy 3", Trend: "up", PrevText: "30 in 30 counted days, up", URL: "?page=metrics&view=feature&name=search.wall"},
		{Signal: metricsreport.Signal{Section: metricsreport.SectionFailures, Label: "Script errors", NotMeasured: true}},
		{Signal: metricsreport.Signal{Section: metricsreport.SectionMobile, Label: "arbit", Count: 3, Denom: 5}},
	})}
	v.Invest.Counted = true
	html := metricsPage(t, v)
	wantAll(t, html, "the invest view",
		"<h2>Walls</h2>", "<h2>Failures</h2>", "<h2>Phones on desktop pages</h2>", "<h2>Growing</h2>", "<h2>New</h2>", "<h2>Depth, pages only</h2>",
		hrefOf("?page=metrics&view=feature&name=search.wall")+">Search hit the free cap</a>",
		`<span class="admin-metrics-help">A reader met a tier limit</span>`,
		"1.7%", "30 in 30 counted days, up", "Free 40", "Any 12, Legacy 3",
		"Script errors", ">not measured</td>",
		"too few to say",
		"Nothing to report",
		"Signed-in readers, from page hits over the last 30 complete days, whatever the window above; the toggles do not apply.")
	wantNone(t, html, "the invest view", "0.0%")
}

func TestMetricsTextIsEscaped(t *testing.T) {
	const evil = `x&y'"><script>alert(1)</script>`
	const escaped = `x&amp;y&#39;&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;`
	p := metricsParams{View: "remove", Instance: observabilityInstance, Days: 90}
	row := metricsCandidateRow(metricsreport.Candidate{Name: evil, Scope: evil, Value: evil, Area: evil, Kind: evil,
		Help: evil, Class: metricsreport.ClassUnused, RateText: evil, Basis: evil, On: metricsreport.CountedOn{Kind: metricsreport.OnDenom, Name: evil}, Denom: 5}, nil, 60, p)
	row.Tiers = evil
	notMeasured := row
	notMeasured.Class, notMeasured.Reason = metricsreport.ClassNotMeasured, evil
	reviewed := row
	reviewed.Class, reviewed.Verdict, reviewed.Note = metricsreport.ClassReviewed, evil, evil
	signal := MetricsSignalRow{Signal: metricsreport.Signal{Section: metricsreport.SectionWalls, Label: evil, Evidence: evil, Help: evil, Denom: 500},
		RateText: evil, Tiers: evil, Trend: evil}

	views := map[string]*MetricsView{}
	ov := metricsShellFor("overview")
	ov.Overview = &MetricsOverview{DigestReady: true, Counted: true, Remove: []MetricsCandidateRow{row},
		Invest: []MetricsSignalRow{signal}, Areas: []MetricsAreaRow{{Area: evil}}, StockDay: metricsRenderDay,
		Changes:  metricsreport.Digest{Sections: []metricsreport.DigestSection{{Title: evil, Lines: []string{evil}}}},
		Stock:    []MetricsStockGroup{{Name: evil, Help: evil, Rows: []MetricsShare{{Label: evil}}}},
		MoreRows: []MetricsMoreArea{{Area: evil, Rows: 1}}}
	views["overview"] = ov
	rm := metricsShellFor("remove")
	rm.Remove = &MetricsRemove{Counted: true, Areas: []MetricsRemoveArea{{Area: evil, Summary: evil, Kinds: []MetricsRemoveKind{{Kind: evil, Rows: []MetricsCandidateRow{row}}}}},
		NotMeasured: []MetricsCandidateRow{notMeasured}, Reviewed: []MetricsCandidateRow{reviewed}}
	views["remove"] = rm
	inv := metricsShellFor("invest")
	inv.Invest = &MetricsInvest{Counted: true, Sections: metricsSections([]MetricsSignalRow{signal})}
	views["invest"] = inv

	ids := regexp.MustCompile(`(?:id="|#)(rm-[^"]*)"`)
	safeID := regexp.MustCompile(`^rm-[a-z0-9_.-]*$`)
	for name, v := range views {
		q := p
		q.Instance = evil
		v.Instance, v.Notes = evil, []string{evil}
		v.Instances = []MetricsLink{{Label: evil, URL: q.link(name)}}
		html := metricsPage(t, v)
		wantNone(t, html, name, "<script>alert(1)", `"><script`, `'"><`)
		// in a text node, in a title attribute, and in a link's query string
		wantAll(t, html, name, ">"+escaped+"<", hrefOf(q.link(name)))
		if name == "overview" {
			wantAll(t, html, name, `title="`+escaped+`"`)
		}
		if name == "invest" {
			wantAll(t, html, name, `<tr title="`+escaped+`">`)
		}
		found := ids.FindAllStringSubmatch(html, -1)
		if name != "invest" && len(found) == 0 {
			t.Errorf("%s: no row id or row link", name)
		}
		for _, id := range found {
			if !safeID.MatchString(id[1]) {
				t.Errorf("%s: row id %q holds more than [a-z0-9_.-]", name, id[1])
			}
		}
	}
}

// The shell and each view execute from the desktop and the mobile set, called with PageVars.
func TestMetricsPartialsRenderOnMobileAndDesktop(t *testing.T) {
	ov := metricsShellFor("overview")
	ov.Overview = &MetricsOverview{}
	rm := metricsShellFor("remove")
	rm.Remove = &MetricsRemove{}
	inv := metricsShellFor("invest")
	inv.Invest = &MetricsInvest{Sections: metricsSections(nil)}
	withMetricsInstance(t, "magic")
	feature := func(p metricsParams) *MetricsView {
		p.View = "feature"
		return renderView(t, areaFixture(), renderViewRegistry(), p)
	}
	cases := []struct {
		v    *MetricsView
		want string
	}{
		{nil, "Feature metrics are off"},
		{ov, "Consider removing"},
		{rm, "Not measured (0)"},
		{inv, "Depth, pages only"},
		{feature(metricsParams{}), "Other areas"},
		{feature(metricsParams{Area: "search"}), "0.50% of results page views"},
		{renderView(t, nameFixture(), renderViewRegistry(), metricsParams{View: "feature", Name: "search.sort"}), "The numbers by day"},
		{renderView(t, healthyStore(), renderViewRegistry(), metricsParams{View: "health"}), "No problems found."},
		{renderView(t, newFakeMetrics(), renderViewRegistry(), metricsParams{View: "explore", Name: "auth.refuse"}), "Every metric"},
	}
	for _, mobile := range []bool{false, true} {
		for _, c := range cases {
			html := metricsSection(t, c.v, mobile)
			wantAll(t, html, "the section", c.want)
			if mobile {
				wantNone(t, html, "the mobile section", "<canvas")
			}
		}
	}
}

// -dev parses per request through the same file list; it must render what the cache does.
func TestMetricsDevRenderMatchesTheCache(t *testing.T) {
	v := metricsShellFor("remove")
	v.Remove = &MetricsRemove{}
	dev := lfOnly(renderAdminPage(t, PageVars{Page: "metrics", AdminVars: AdminVars{Metrics: v}}))
	if cached := metricsPage(t, v); dev != cached {
		t.Error("the dev render and the cached render differ")
	}
}

func TestMetricsShellSaysWhenTheFoldedDayIsUnknown(t *testing.T) {
	v := metricsShellFor("remove")
	v.Folded, v.FoldedKnown, v.Through, v.Failed = false, false, time.Time{}, true
	v.Remove = &MetricsRemove{Read: metricsRead(false)}
	html := metricsPage(t, v)
	wantAll(t, html, "an unknown folded day", "The newest complete day could not be read, so the counts that need it are empty.", metricsReadFailedText)
	wantNone(t, html, "an unknown folded day", "No complete day yet", "no complete day yet")

	v.FoldedKnown, v.Remove = true, &MetricsRemove{}
	html = metricsPage(t, v)
	wantAll(t, html, "a known unfolded day", "No complete day yet: the first nightly summary has not run.", "no complete day yet")
	wantNone(t, html, "a known unfolded day", "could not be read")
}

func TestOverviewSaysWhenHealthIsUnknown(t *testing.T) {
	v := metricsShellFor("overview")
	v.Overview = &MetricsOverview{NothingChanged: metricsreport.NothingChanged}
	html := metricsPage(t, v)
	wantAll(t, html, "unknown health", "Counter health could not be read")
	wantNone(t, html, "unknown health", "Counters live", "Counters not saving")

	v.Overview.LiveKnown = true
	html = metricsPage(t, v)
	wantAll(t, html, "known health", "Counters not saving")
	wantNone(t, html, "known health", "Counter health could not be read")
	v.Overview.Live = true
	wantAll(t, metricsPage(t, v), "live health", "Counters live")

	v.Folded, v.FoldedKnown = false, false
	v.Overview.Read = metricsRead(false)
	html = metricsPage(t, v)
	wantAll(t, html, "an overview with an unknown fold", "The digest could not be built", metricsReadFailedText)
	wantNone(t, html, "an overview with an unknown fold", "No complete day yet")
}

func TestPagesNoteIsShownOnlyWhenSet(t *testing.T) {
	const note = "Pages with no views are not listed for another site: a hidden page and an unused page look the same from here."
	ov := metricsShellFor("overview")
	ov.Overview = &MetricsOverview{LiveKnown: true}
	rm := metricsShellFor("remove")
	rm.Remove = &MetricsRemove{}
	for name, v := range map[string]*MetricsView{"overview": ov, "remove": rm} {
		wantNone(t, metricsPage(t, v), name+" without a note", "Pages with no views")
		v.PagesNote = note
		wantAll(t, metricsPage(t, v), name+" with a note", note)
	}
}

func TestReviewsFailedIsSaid(t *testing.T) {
	const said = "Review marks could not be read, so rows already reviewed may appear again."
	ov := metricsShellFor("overview")
	ov.Overview = &MetricsOverview{LiveKnown: true, NothingChanged: metricsreport.NothingChanged}
	rm := metricsShellFor("remove")
	rm.Remove = &MetricsRemove{}
	wantNone(t, metricsPage(t, ov), "an overview with reviews", said)
	wantNone(t, metricsPage(t, rm), "a remove view with reviews", said)

	ov.Overview.ReviewsFailed = true
	html := metricsPage(t, ov)
	wantAll(t, html, "an overview without reviews", said, "The digest could not be built: the review marks could not be read.")
	wantNone(t, html, "an overview without reviews", metricsreport.NothingChanged)
	rm.Remove.ReviewsFailed = true
	wantAll(t, metricsPage(t, rm), "a remove view without reviews", said)
}

func TestOverviewMoreRows(t *testing.T) {
	v := metricsShellFor("overview")
	v.Overview = &MetricsOverview{LiveKnown: true, MoreRows: []MetricsMoreArea{{Area: "upload", Rows: 4}, {Area: "", Rows: 2}}}
	html := metricsPage(t, v)
	wantAll(t, html, "more rows", "<li>and 4 more in upload</li>", "<li>and 2 more in no area</li>")
	v.Overview.MoreRows = nil
	wantNone(t, metricsPage(t, v), "no more rows", "admin-metrics-more")
}

// Areas start closed; the one the page was asked for with area= starts open.
func TestRemoveAreasStartClosedUnlessAsked(t *testing.T) {
	section := metricsSection(t, renderRemoveViewFor(t, metricsParams{View: "remove", Instance: observabilityInstance, Days: 90, Area: "search"}), false)
	wantAll(t, section, "area=search",
		`<details class="admin-section admin-metrics-area" open>`+"\n"+`<summary class="admin-section-header"><h2>search</h2>`,
		`<details class="admin-section admin-metrics-area">`+"\n"+`<summary class="admin-section-header"><h2>site</h2>`,
		`<details class="admin-section admin-metrics-area">`+"\n"+`<summary class="admin-section-header"><h2>bot</h2>`)
	if n := strings.Count(section, `admin-metrics-area" open`); n != 1 {
		t.Errorf("%d open areas, want only search", n)
	}
	// the area is read through the validated params: an unknown one opens nothing
	p := readMetricsParams(url.Values{"view": {"remove"}, "area": {"<b>x</b>"}}.Get, nil)
	if p.Area != "" {
		t.Errorf("area %q from an unknown value", p.Area)
	}
	wantNone(t, metricsSection(t, renderRemoveViewFor(t, p), false), "an unknown area", `admin-metrics-area" open`, "&lt;b&gt;")
	// the picker and tab links do not carry the area
	v := newMetricsView(metricsParams{View: "remove", Instance: observabilityInstance, Days: 90, Area: "search"}, []string{observabilityInstance})
	for _, l := range append(append(v.Windows, v.Views...), v.AnonLink, v.BotsLink) {
		if strings.Contains(l.URL, "area=") {
			t.Errorf("link %q carries the area", l.URL)
		}
	}
}

// The Overview's "what this counts" link lands on the Remove row of the same candidate.
func TestOverviewRowsLinkToTheirRemoveRow(t *testing.T) {
	remove := renderRemoveView(t)
	var top []MetricsCandidateRow
	for _, a := range remove.Remove.Areas {
		for _, k := range a.Kinds {
			top = append(top, k.Rows...)
		}
	}
	ov := metricsShellFor("overview")
	ov.Overview = &MetricsOverview{LiveKnown: true, Counted: true, Remove: top}
	overview := metricsPage(t, ov)
	frags := regexp.MustCompile(`href="\?page=metrics&amp;view=remove&amp;area=([a-z]+)#([^"]+)">what this counts</a>`).FindAllStringSubmatch(overview, -1)
	if len(frags) != len(top) || len(top) == 0 {
		t.Fatalf("%d what-this-counts links for %d rows", len(frags), len(top))
	}
	for _, f := range frags {
		// the link opens the row's area, and the row is inside it
		section := metricsSection(t, renderRemoveViewFor(t, metricsParams{View: "remove", Instance: observabilityInstance, Days: 90, Area: f[1]}), false)
		i := strings.Index(section, `admin-metrics-area" open>`+"\n"+`<summary class="admin-section-header"><h2>`+f[1]+`</h2>`)
		row := strings.Index(section, `id="`+f[2]+`"`)
		end := strings.Index(section[max(i, 0)+1:], `<details class="admin-section`)
		if end < 0 {
			end = len(section)
		}
		if i < 0 || row < i || row > i+1+end {
			t.Errorf("the link to %s#%s does not land in an open area holding its row", f[1], f[2])
		}
	}
}

// Every column has a header, a link-only column a hidden one.
func TestMetricsTablesHaveAHeaderPerColumn(t *testing.T) {
	ov := metricsShellFor("overview")
	ov.Overview = &MetricsOverview{LiveKnown: true, Counted: true}
	inv := metricsShellFor("invest")
	inv.Invest = &MetricsInvest{Counted: true, Sections: metricsSections([]MetricsSignalRow{
		{Signal: metricsreport.Signal{Section: metricsreport.SectionWalls, Label: "Search hit the free cap", Count: 3, Denom: 60}, RateText: "5.0%"}})}
	head := regexp.MustCompile(`<thead><tr>(.*?)</tr></thead>`)
	withMetricsInstance(t, "magic")
	explore := newFakeMetrics()
	explore.named = []observability.DayTotal{{Period: 0, Name: "auth.refuse", Scope: "search", Value: "no_access", N: 10, Days: 1}}
	beacon := healthyStore()
	beacon.client = []observability.DayTotal{{Name: "metrics.client", Value: "unknown", N: 50}}
	beacon.totals = []observability.DayTotal{{Period: 0, Name: "page.view", Value: "reverse", N: 5, Days: 3}}
	for name, v := range map[string]*MetricsView{"overview": ov, "remove": renderRemoveView(t), "invest": inv,
		"feature index": renderView(t, areaFixture(), renderViewRegistry(), metricsParams{View: "feature"}),
		"feature area":  renderView(t, areaFixture(), renderViewRegistry(), metricsParams{View: "feature", Area: "search"}),
		"feature name":  renderView(t, nameFixture(), renderViewRegistry(), metricsParams{View: "feature", Name: "search.sort"}),
		"health":        renderView(t, beacon, beaconTestRegistry(), metricsParams{View: "health"}),
		"explore":       renderView(t, explore, renderViewRegistry(), metricsParams{View: "explore", Name: "auth.refuse"}),
	} {
		html := metricsSection(t, v, false)
		heads := head.FindAllStringSubmatch(html, -1)
		if len(heads) == 0 {
			t.Errorf("%s: no table headers", name)
		}
		for _, h := range heads {
			if strings.Contains(h[1], "<th></th>") || strings.Contains(h[1], `"></th>`) {
				t.Errorf("%s: an empty header in %s", name, h[1])
			}
		}
	}
}

// A column empty in every row of its table is left out, header and cells together.
func TestEmptyColumnsAreLeftOut(t *testing.T) {
	v := renderRemoveView(t)
	for _, a := range v.Remove.Areas {
		for _, k := range a.Kinds {
			if k.HasTiers {
				t.Errorf("%s %s: tiers column with no tier line", a.Area, k.Kind)
			}
			want := slices.ContainsFunc(k.Rows, func(r MetricsCandidateRow) bool { return r.OutOf != "" })
			if k.HasOutOf != want {
				t.Errorf("%s %s: HasOutOf %v, want %v", a.Area, k.Kind, k.HasOutOf, want)
			}
		}
	}
	section := metricsSection(t, v, false)
	wantNone(t, section, "no tier lines", "<th>Tiers</th>")
	// search's option is counted on views and keeps Out of; bot's control is counted on days and drops it
	if got := strings.Count(section, "<th>Out of</th>"); got != 1 {
		t.Errorf("%d Out of headers, want 1", got)
	}
	v.Remove.Areas[0].Kinds[0].Rows[0].Tiers = "Any 3"
	v.Remove.Areas[0].Kinds[0].HasTiers = true
	wantAll(t, metricsSection(t, v, false), "a tier line", "<th>Tiers</th>", "<td class=\"admin-metrics-wrap\">Any 3</td>")

	rows := []MetricsSignalRow{
		{Signal: metricsreport.Signal{Section: metricsreport.SectionWalls, Label: "wall", Count: 3, Denom: 60, Previous: 2, Evidence: "seen twice"}, Tiers: "Any 3", Trend: "up", PrevText: "2 in 30 counted days, up"},
		{Signal: metricsreport.Signal{Section: metricsreport.SectionFailures, Label: "failure", Count: 1, Denom: 60}},
		{Signal: metricsreport.Signal{Section: metricsreport.SectionFailures, Label: "unmeasured", NotMeasured: true, Evidence: "ignored"}},
	}
	sections := metricsSections(rows)
	walls, failures := sections[0], sections[1]
	if !walls.HasTiers || !walls.HasPrevious || !walls.HasEvidence || walls.Span != 6 {
		t.Errorf("walls %+v", walls)
	}
	if failures.HasTiers || failures.HasPrevious || failures.HasEvidence || failures.Span != 3 {
		t.Errorf("failures %+v", failures)
	}
	inv := metricsShellFor("invest")
	inv.Invest = &MetricsInvest{Counted: true, Sections: sections}
	html := metricsSection(t, inv, false)
	for _, th := range []string{"<th>Tiers</th>", "<th>Previous</th>", "<th>Evidence</th>"} {
		if got := strings.Count(html, th); got != 1 {
			t.Errorf("%d %s on invest, want only the walls one", got, th)
		}
	}
	wantAll(t, html, "a not-measured row", `<td colspan="3" class="admin-metrics-dim">not measured</td>`)

	ov := metricsShellFor("overview")
	ov.Overview = &MetricsOverview{LiveKnown: true, Counted: true, Invest: rows[1:2]}
	wantNone(t, metricsSection(t, ov, false), "no evidence", "<th>Evidence</th>")
	ov.Overview.Invest, ov.Overview.InvestEvidence = rows[:1], true
	wantAll(t, metricsSection(t, ov, false), "evidence", "<th>Evidence</th>", "seen twice")
}

// preferenceSettings is how many settings Remove lists a row for.
func preferenceSettings() int {
	n := 0
	for _, s := range observability.Settings() {
		if observability.IsSetting(s.Name) {
			n++
		}
	}
	return n
}

// settingRemoveView is the Remove view with one rare upload setting among name rows.
func settingRemoveView(t *testing.T) *MetricsView {
	t.Helper()
	p := metricsParams{View: "remove", Instance: observabilityInstance, Days: 90}
	names := append(renderRemoveRegistry(), observability.Name{Name: "upload.unpack", Area: "upload", Report: observability.ReportCandidate, Kind: "control", Help: "An upload opened its sealed rows."})
	rows := fullRows("metrics.flush", "", "", 1440, 3)
	rows = append(rows, fullRows("page.view", "", "sets", 100, 3)...)
	rows = append(rows, fullRows("state.reader", "upload", "", 300, 3)...)
	rows = append(rows, fullRows("upload.value_set", "", "maxqty", 31, 1)...)
	rows = append(rows, observability.DayTotal{Name: "state.set", Scope: "UploadMaxQty", Value: "set", N: 2, Days: 2, First: loaderTestDay.AddDate(0, 0, -89), Last: loaderTestDay})
	v := metricsShellFor("remove")
	v.Remove = buildMetricsRemove(names, metricsTestLists, rows, nil, true, nil, 60, p)
	v.Remove.Counted = true
	v.Remove.ReviewURL = p.link("remove")
	return v
}

// rowHTML is the rendered table row with that anchor.
func rowHTML(t *testing.T, html, anchor string) string {
	t.Helper()
	_, after, ok := strings.Cut(html, `<tr id="`+anchor+`">`)
	if !ok {
		t.Fatalf("no row %s", anchor)
	}
	row, _, _ := strings.Cut(after, "</tr>")
	return row
}

func TestRemoveRendersTheThreeNumbers(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		html := metricsSection(t, settingRemoveView(t), mobile)
		what := fmt.Sprintf("the remove view (mobile %v)", mobile)
		maxQty := rowHTML(t, html, "rm-state.set--uploadmaxqty--")
		wantAll(t, maxQty, what+": UploadMaxQty",
			`state.set</a> on UploadMaxQty`, `<span class="admin-metrics-help">kept in a cookie, read on the upload page</span>`,
			`<span class="admin-metrics-help">off default 2 of 900 reader-days; changes not counted; ran in 31 requests</span>`,
			"0.22% of reader-days", "900 browsers that reported their settings that day, on the upload page",
			"90 days; counted on browsers that reported their settings that day, on the upload page", ">rare<")
		// a setting with no fact counts neither its changes nor its requests
		alt := rowHTML(t, html, "rm-state.set--uploadaltprice--")
		if n := strings.Count(alt, "not counted"); n != 2 {
			t.Errorf("%s: UploadAltPrice says not counted %d times, want 2: %s", what, n, alt)
		}
		wantAll(t, alt, what+": UploadAltPrice", "off default 0 of 900 reader-days", ">unused<")
		// a root setting with no snapshot yet is not measured, and says so in words
		notMeasured := rowHTML(t, html, "rm-state.set--searchdefaultsort--")
		wantAll(t, notMeasured, what+": SearchDefaultSort", "0 days measured; changes not counted; ran in 0 requests",
			"Not measured yet: no browser has reported its settings on any page.")
		// a row of another kind has none of the three
		for _, anchor := range []string{"rm-page.view----alerts", "rm-upload.unpack----"} {
			wantNone(t, rowHTML(t, html, anchor), what+": "+anchor, "reader-days", "not counted", "ran in", "browsers that reported")
		}
		if mobile {
			wantAll(t, maxQty, what, `data-label="Out of"`, `data-label="Rate"`, `data-label="Measured"`)
		}
		wantNone(t, html, what, "nothing named")
	}
	page := metricsPage(t, settingRemoveView(t))
	wantAll(t, page, "the remove page", `<summary class="admin-section-header"><h2>upload</h2>`)
}

func TestRemoveViewDecoratesASettingRow(t *testing.T) {
	v := settingRemoveView(t).Remove
	var upload *MetricsRemoveArea
	for i := range v.Areas {
		if v.Areas[i].Area == "upload" {
			upload = &v.Areas[i]
		}
	}
	if upload == nil || len(upload.Kinds) == 0 || upload.Kinds[0].Kind != "setting" {
		t.Fatalf("upload area = %+v: its setting kind comes first", upload)
	}
	var row *MetricsCandidateRow
	for i, r := range upload.Kinds[0].Rows {
		if r.Scope == "UploadMaxQty" {
			row = &upload.Kinds[0].Rows[i]
		}
	}
	if row == nil {
		t.Fatal("no UploadMaxQty row")
	}
	if row.RateText != "0.22% of reader-days" || row.Key != "state.set|UploadMaxQty|" || row.URL != "?page=metrics&view=feature&name=state.set" ||
		row.Class != metricsreport.ClassRare || row.Anchor != "rm-state.set--uploadmaxqty--" || row.Reason != "" {
		t.Errorf("row = %+v", row)
	}
	if !slices.Equal(row.Numbers, []string{"off default 2 of 900 reader-days", "changes not counted", "ran in 31 requests"}) {
		t.Errorf("numbers = %q", row.Numbers)
	}
	for _, r := range v.NotMeasured {
		if r.Name == "state.set" && r.Scope == "SleepersSellersList" {
			if r.Reason != "Not measured yet: no browser has reported its settings on the sleepers page." {
				t.Errorf("reason %q", r.Reason)
			}
		}
		if r.Name != "state.set" && r.Numbers != nil {
			t.Errorf("a name's row has numbers: %+v", r)
		}
	}
	// some days measured, too few: the days and the words
	c := metricsreport.Candidate{Name: "state.set", Scope: "SleepersSellersList", Class: metricsreport.ClassNotMeasured, DaysMeasured: 10,
		On: metricsreport.CountedOn{Kind: metricsreport.OnReaders, Pages: "sleepers"}, Changes: 3, Requests: -1}
	if got := metricsReason(c); got != "10 days measured, 14 needed; counted on browsers that reported their settings that day, on the sleepers page" {
		t.Errorf("reason %q", got)
	}
	if got := metricsSettingNumbers(c); !slices.Equal(got, []string{"10 days measured", "changed 3", "requests not counted"}) {
		t.Errorf("numbers %q", got)
	}
}

// renderViewRegistry is featureTestRegistry with an area whose only name is not counted in Areas.
func renderViewRegistry() []observability.Name {
	return append(featureTestRegistry(),
		observability.Name{Name: "site.build", Area: "ops", Report: observability.ReportContext, Help: "The build the site runs."})
}

// renderView loads a view the way the admin page does, from a fake store's rows.
func renderView(t *testing.T, store *fakeMetricsStore, names []observability.Name, p metricsParams) *MetricsView {
	t.Helper()
	if p.Instance == "" {
		p.Instance = "magic"
	}
	if p.Days == 0 {
		p.Days = 30
	}
	return loadTestView(t, store, testCache(store), names, p)
}

const metricsNotYet = "No complete day yet: the first nightly summary has not run."

// metricsAreasNoteStart opens the line that says what an Areas number is.
const metricsAreasNoteStart = "Each number is a sum of everything counted in the area."

func TestFeatureIndexRenders(t *testing.T) {
	withMetricsInstance(t, "magic")
	store := newFakeMetrics()
	store.totals = []observability.DayTotal{{Period: 0, Name: "search.sort", Value: "alpha", N: 7, Days: 3}}
	v := renderView(t, store, renderViewRegistry(), metricsParams{View: "feature"})
	html := metricsPage(t, v)
	wantAll(t, html, "a counted index", `<th class="num">Counted events</th>`, `<td class="num admin-mono">7</td>`, metricsAreasNoteStart,
		hrefOf(v.Feature.Areas[0].URL)+">search</a>", "<h2>Other areas</h2>", hrefOf("?page=metrics&view=feature&area=ops&days=30")+">ops</a>",
		"events counted in the window")
	wantNone(t, html, "a counted index", metricsNotYet, metricsReadFailedText)

	store = newFakeMetrics()
	store.folded, store.through = false, time.Time{}
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), metricsParams{View: "feature"}))
	wantAll(t, html, "an index before a fold", metricsNotYet, ">search</a>")
	wantNone(t, html, "an index before a fold", "Counted events</th>", `<td class="num admin-mono">0</td>`, "events counted in the window")

	store = newFakeMetrics()
	store.totalsErr = errors.New("down")
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), metricsParams{View: "feature"}))
	wantAll(t, html, "an index that could not be read", metricsReadFailedText, ">search</a>")
	wantNone(t, html, "an index that could not be read", "Counted events</th>", metricsNotYet)
}

// areaFixture is the search area's counts and lines, and the account area's stored state.
func areaFixture() *fakeMetricsStore {
	store := newFakeMetrics()
	store.totals = []observability.DayTotal{
		{Period: 0, Name: "search.sort", Value: "alpha", N: 5, Days: 20},
		{Period: 0, Name: "search.result", Value: "found", N: 1000, Days: 30},
	}
	store.named = []observability.DayTotal{
		{Period: 0, Name: "search.sort", Value: "alpha", N: 3, Days: 1},
		{Period: 2, Name: "search.sort", Value: "alpha", N: 2, Days: 1},
	}
	store.stock = stockFixture()
	return store
}

func TestFeatureAreaRenders(t *testing.T) {
	withMetricsInstance(t, "magic")
	v := renderView(t, areaFixture(), renderViewRegistry(), metricsParams{View: "feature", Area: "search"})
	html := metricsPage(t, v)
	wantAll(t, html, "a counted area", "<h2>search</h2>", "3 metrics",
		hrefOf(v.Feature.Names[0].URL)+` class="admin-mono">search.sort</a>`,
		`<span class="admin-metrics-help">Order the results were sorted in.</span>`,
		"Server, option", "0.50% of results page views",
		// search.filter is counted against page views, which had none; search.result on days
		"no rate: what it is counted against had no rows in this window", "no rate, measured in days",
		`<canvas id="metrics-spark-0"`, "<th>Last 30 days</th>",
		// the numbers behind each line, as a table
		`<span class="admin-mono">search.sort</span> <span class="admin-metrics-dim">by day, 30 days</span>`,
		`<tr><td class="admin-mono">2026-11-10</td><td class="num admin-mono">3</td></tr>`)
	wantNone(t, html, "a counted area", "0.0%", metricsNotYet, metricsReadFailedText, "too few to say")
	if mobile := metricsSection(t, v, true); strings.Contains(mobile, "<canvas") || !strings.Contains(mobile, "2026-11-10") {
		t.Error("the mobile area page draws a canvas or lacks the table")
	}

	// A stored-state name is its standing count on the newest day, never a sum.
	html = metricsPage(t, renderView(t, areaFixture(), renderViewRegistry(), metricsParams{View: "feature", Area: "account"}))
	wantAll(t, html, "a stored-state row", `<td class="num admin-mono">400</td>`, "standing count on Nov 10, 2026, not a sum", "Stored state")

	store := areaFixture()
	store.folded, store.through = false, time.Time{}
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), metricsParams{View: "feature", Area: "search"}))
	wantAll(t, html, "an area before a fold", metricsNotYet, "no complete day yet</span>")
	wantNone(t, html, "an area before a fold", `<td class="num admin-mono">0</td>`, "0.50%", "no rate", "<canvas", metricsReadFailedText)

	store = areaFixture()
	store.totalsErr = errors.New("down")
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), metricsParams{View: "feature", Area: "search"}))
	wantAll(t, html, "an area that could not be read", metricsReadFailedText, "could not be read</span>")
	wantNone(t, html, "an area that could not be read", `<td class="num admin-mono">0</td>`, "no rate", metricsNotYet)
}

// nameFixture is search.sort's rows and splits.
func nameFixture() *fakeMetricsStore {
	store := newFakeMetrics()
	store.named = []observability.DayTotal{
		{Period: 0, Name: "search.sort", Scope: "search", Value: "alpha", N: 30, Days: 1, First: loaderTestDay, Last: loaderTestDay},
		{Period: 3, Name: "search.sort", Scope: "sets", Value: "alpha", N: 10, Days: 1},
	}
	store.byTier = []observability.DayTotal{{Name: "search.sort", Tier: "Any", N: 30}, {Name: "search.sort", Tier: "Legacy", N: 10}}
	store.byDevice = []observability.DayTotal{{Name: "search.sort", Device: "desktop", N: 40}}
	return store
}

func TestFeatureNameRenders(t *testing.T) {
	withMetricsInstance(t, "magic")
	p := metricsParams{View: "feature", Name: "search.sort"}
	v := renderView(t, nameFixture(), renderViewRegistry(), p)
	html := metricsPage(t, v)
	wantAll(t, html, "a counted name",
		`<h2 class="admin-mono">search.sort</h2>`, "Server, option",
		`<p class="admin-metrics-lead">Order the results were sorted in.</p>`,
		hrefOf(v.Feature.AreaURL)+">Area: search</a>", hrefOf(v.Feature.ExploreURL)+">Explore every scope and value</a>",
		`Total in the last 30 days through Nov 10, 2026: <span class="admin-mono">40</span>`,
		`<canvas id="metrics-days"`, "The numbers by day (30 days)",
		`<tr><td class="admin-mono">2026-11-07</td><td class="num admin-mono">10</td></tr>`,
		"<h2>By value</h2>", "<h2>By scope</h2>", "<h2>By reader tier</h2>", "<h2>By device</h2>",
		`<td class="admin-metrics-name">alpha</td><td class="num admin-mono">40</td><td class="num admin-mono">100.0%</td>`,
		`<td class="admin-metrics-name">price</td><td class="num admin-mono">0</td>`,
		`<td class="admin-metrics-name">Any</td><td class="num admin-mono">30</td><td class="num admin-mono">75.0%</td>`)
	wantNone(t, html, "a counted name", metricsNotYet, metricsReadFailedText, "standing count")
	if mobile := metricsSection(t, v, true); strings.Contains(mobile, "<canvas") || !strings.Contains(mobile, "2026-11-07") {
		t.Error("the mobile name page draws a canvas or lacks the table")
	}

	html = metricsPage(t, renderView(t, newFakeMetrics(), renderViewRegistry(), p))
	wantAll(t, html, "a counted name with no rows", "No rows for this metric in the last 30 days.")
	wantNone(t, html, "a counted name with no rows", "Total in", "<h2>By value</h2>", "0.0%")

	store := nameFixture()
	store.folded, store.through = false, time.Time{}
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), p))
	wantAll(t, html, "a name before a fold", metricsNotYet, "Order the results were sorted in.")
	wantNone(t, html, "a name before a fold", "Total in", "No rows", "<h2>By value</h2>", "<canvas")

	store = nameFixture()
	store.totalsErr = errors.New("down")
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), p))
	wantAll(t, html, "a name that could not be read", metricsReadFailedText)
	wantNone(t, html, "a name that could not be read", "Total in", "No rows", "<h2>By value</h2>", metricsNotYet)
}

func TestFeatureStoredStateNameRenders(t *testing.T) {
	withMetricsInstance(t, "magic")
	store := newFakeMetrics()
	store.stock = stockFixture()
	p := metricsParams{View: "feature", Instance: "lorcana", Name: "stock.rows"}
	html := metricsPage(t, renderView(t, store, renderViewRegistry(), p))
	wantAll(t, html, "a stored-state name",
		`Standing count on Nov 10, 2026: <span class="admin-mono">400</span>`,
		"It is not a sum over the window", "standing count each night", "Stored state",
		"Stored-state counts are not split by reader tier or device.",
		`<td class="admin-metrics-name">magic</td><td class="num admin-mono">300</td><td class="num admin-mono">75.0%</td>`)
	wantNone(t, html, "a stored-state name", "Total in the last", "<h2>By reader tier</h2>", "pokemon")

	html = metricsPage(t, renderView(t, newFakeMetrics(), renderViewRegistry(), p))
	wantAll(t, html, "a stored-state name with no row", "No row of this metric on the newest stored-state day.")
	wantNone(t, html, "a stored-state name with no row", "Standing count on", "<canvas")
}

// An unknown name says so and never echoes what was asked for.
func TestUnknownMetricNameRenders(t *testing.T) {
	withMetricsInstance(t, "magic")
	const asked = `nope&"><b>x</b>`
	for _, view := range []string{"feature", "explore"} {
		p := readMetricsParams(url.Values{"view": {view}, "name": {asked}}.Get, []string{"magic"})
		html := metricsPage(t, renderView(t, newFakeMetrics(), renderViewRegistry(), p))
		wantAll(t, html, view, "No such metric: the name asked for is not in this site's list of metrics.")
		wantNone(t, html, view, "nope", "<b>x</b>", "&lt;b&gt;")
	}
}

// healthyStore is every counter, job and check fine.
func healthyStore() *fakeMetricsStore {
	store := newFakeMetrics()
	store.health = []observability.InstanceHealth{{Instance: "magic", LastFlush: loaderTestNow.Add(-time.Minute), Rows: 1200, Rejected: 2}}
	for _, job := range []string{"fold", "stock", "events_rollup"} {
		store.jobs = append(store.jobs, observability.JobRun{Instance: "magic", Job: job, Result: "ok", At: loaderTestNow.Add(-time.Hour)})
	}
	return store
}

func TestHealthRenders(t *testing.T) {
	withMetricsInstance(t, "magic")
	p := metricsParams{View: "health"}
	v := renderView(t, healthyStore(), renderViewRegistry(), p)
	if !v.Health.Checked || len(v.Health.Problems) != 0 {
		t.Fatalf("health = %+v", v.Health)
	}
	html := metricsPage(t, v)
	wantAll(t, html, "a healthy view",
		"Health always covers every reader and bot, and the window, reader and bot settings do not change it.",
		"<h2>Problems for magic</h2>", "<p>No problems found.</p>", "none found",
		`<th class="num">Rows yesterday</th>`, "Rows are yesterday's only.",
		`<td class="admin-metrics-name">magic <span class="admin-metrics-dim">(this view)</span></td>`, "<td>live</td>",
		`<td class="admin-mono">Nov 11 11:59</td>`, `<td class="num admin-mono">1200</td>`,
		`<td class="admin-mono">fold</td>`, "ran on time", "Nov 11 11:00, succeeded on magic",
		// L10
		"Scheduled only where the user-state database is configured.",
		// both every-view counts are quiet: their pages had no views
		"Missing, and their pages had no views", hrefOf("?page=metrics&view=feature&name=news.report")+` class="admin-mono">news.report</a>`,
		"Client: not measured.", "Script errors: not measured.")
	wantNone(t, html, "a healthy view", "could not be fully checked", "Missing although their pages had views", "<canvas",
		// the window, reader and bot settings do nothing here, so they are not offered
		`aria-label="Window"`, `aria-label="Readers"`, `aria-label="Bots"`, "Include bots", "last 30 days")
	wantAll(t, html, "a healthy view", `aria-label="Site"`)

	// Nothing complete yet: no claim that nothing is wrong.
	store := healthyStore()
	store.folded, store.through = false, time.Time{}
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), p))
	wantAll(t, html, "health before a fold", "Health could not be fully checked:", "not fully checked",
		"<li>Missing counts are checked only after the first nightly summary has run.</li>", metricsNotYet)
	wantNone(t, html, "health before a fold", "No problems found", "none found", "Every count checked has rows")

	// Counters unread: neither tables nor a clean bill.
	store = healthyStore()
	store.healthErr = errors.New("down")
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), p))
	wantAll(t, html, "unread counters", "<li>Counters and job runs could not be read.</li>", metricsReadFailedText)
	wantNone(t, html, "unread counters", "No problems found", "ran on time", "(this view)", "This build has no metrics jobs")

	// The missing-counts read failed, and the problems found are still listed.
	store = healthyStore()
	store.totalsErr = errors.New("down")
	store.health[0].Dropped = 3
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), p))
	wantAll(t, html, "a failed silent read", "<li>Counters: 3 events dropped since yesterday</li>",
		"Health could not be fully checked, so there may be more:", "<li>Missing counts could not be read.</li>")
	wantNone(t, html, "a failed silent read", "No problems found", "Every count checked has rows")

	// A broken count, read on a complete day.
	store = healthyStore()
	store.totals = []observability.DayTotal{{Period: 0, Name: "page.view", Value: "reverse", N: 5, Days: 3}}
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), p))
	wantAll(t, html, "a broken count", "Missing although their pages had views", "An arbit page view.",
		"<li>1 count missing for 30 days although its pages were used</li>")
	wantNone(t, html, "a broken count", "No problems found")
}

func TestHealthShowsScriptErrors(t *testing.T) {
	build := strings.Repeat("ab", 20)
	day := metricsRenderDay
	block := func(e *MetricsScriptErrors, read MetricsRead) *MetricsView {
		v := metricsShellFor("health")
		v.Health = &MetricsHealth{ScriptErrors: e, ScriptErrorsRead: read, Checked: true}
		return v
	}
	full := &MetricsScriptErrors{Build: build, RowsToday: 200, Cap: 200, Rows: []MetricsScriptError{
		{Script: "navbar.js", Line: 42, Class: "TypeError", N: 31, Desktop: 27, Mobile: 4, FirstSeen: day, LastSeen: day},
		{Script: "other", Class: "ScriptError", N: 9, Desktop: 9, FirstSeen: day, LastSeen: day},
	}}
	limits := []string{"Errors thrown before the page finished loading its scripts are not counted.", "Bots are not counted here.",
		"Errors from pages an earlier build served, as during a deploy, are not kept."}
	capProblem := fmt.Sprintf(metricsErrorCapProblem, 200)
	for _, mobile := range []bool{false, true} {
		v := block(full, MetricsRead{})
		v.Health.Problems = []string{capProblem}
		html := metricsSection(t, v, mobile)
		wantAll(t, html, "a full day", append([]string{"navbar.js", "build abababa", "TypeError", "2026-03-04",
			"200 of 200 rows used today: errors in new places are not recorded until midnight UTC. Counts by script and type are still kept.",
			`class="admin-msg admin-msg-error"`, "1 found", "<li>" + template.HTMLEscapeString(capProblem) + "</li>"}, limits...)...)
		wantNone(t, html, "a full day", "Script errors: not measured", "No script errors recorded", "not collected here", "No problems found")
		if mobile {
			wantAll(t, html, "a full day on a phone", "admin-metrics-stack", `data-label="First seen"`)
		}
	}

	quiet := &MetricsScriptErrors{Build: build, RowsToday: 3, Cap: 200}
	html := metricsSection(t, block(quiet, MetricsRead{}), false)
	wantAll(t, html, "no rows", "No script errors recorded for this build.", "3 of 200 rows used today", "build abababa")
	wantNone(t, html, "no rows", "not recorded until midnight", "<th>First seen</th>")

	html = metricsSection(t, block(&MetricsScriptErrors{Cap: 200, Unstamped: true}, MetricsRead{}), false)
	wantAll(t, html, "an unstamped build", "Script errors are not collected here: this build has no version stamp")
	wantNone(t, html, "an unstamped build", "No script errors recorded", "rows used today", "Script errors: not measured", "The rows below")

	html = metricsSection(t, block(&MetricsScriptErrors{Cap: 200}, MetricsRead{}), false)
	wantAll(t, html, "another site with none", "No script errors recorded for this site in any build.")

	html = metricsSection(t, block(nil, metricsRead(false)), false)
	wantAll(t, html, "a failed read", metricsReadFailedText)
	wantNone(t, html, "a failed read", "Script errors: not measured", "rows used today")

	html = metricsSection(t, block(nil, MetricsRead{}), false)
	wantAll(t, html, "not measured", "Script errors: not measured.")
}

func TestHealthJobAndCounterRowsRender(t *testing.T) {
	withMetricsInstance(t, "magic")
	savedCounter := FeatureCounter
	FeatureCounter = nil
	t.Cleanup(func() { FeatureCounter = savedCounter })
	store := newFakeMetrics()
	store.health = []observability.InstanceHealth{{Instance: "pokemon", LastFlush: loaderTestNow.Add(-time.Hour), Dropped: 4, FlushFailed: 1}}
	store.jobs = []observability.JobRun{
		{Instance: "magic", Job: "fold", Result: "ok", At: loaderTestNow.Add(-time.Hour)},
		{Instance: "lorcana", Job: "stock", Result: "ok", At: loaderTestNow.Add(-50 * time.Hour)},
		{Instance: "lorcana", Job: "stock", Result: "fail", At: loaderTestNow.Add(-2 * time.Hour)},
	}
	v := renderView(t, store, renderViewRegistry(), metricsParams{View: "health", Instance: "lorcana"})
	if len(v.Health.Jobs) != 3 || v.Health.Jobs[1].Problem == "" || v.Health.Jobs[2].Problem == "" {
		t.Fatalf("jobs = %+v", v.Health.Jobs)
	}
	html := metricsPage(t, v)
	wantAll(t, html, "health rows",
		// rows with nothing written print their reason, not zeros
		`<td colspan="6" class="admin-metrics-wrap">No counts received since the start of yesterday.</td>`,
		`<td colspan="6" class="admin-metrics-wrap">The counter is not running on this site.</td>`,
		`lorcana <span class="admin-metrics-dim">(this view)</span>`,
		"<td>not saving</td>", `<td class="num admin-mono">4</td>`,
		"ran on time", "last run failed", "no run in the last 14 days",
		"Nov 11 10:00, failed on lorcana", `<td class="admin-metrics-wrap">Nov 9 10:00</td>`,
		`<td class="admin-metrics-wrap">none in 14 days</td>`,
		// a job's problem is said once, in the problems list, not again in its row
		"<li>"+v.Health.Jobs[1].Problem+"</li>", "<li>"+v.Health.Jobs[2].Problem+"</li>",
		`<span class="admin-metrics-dim">Scheduled only where the user-state database is configured.</span>`)
	wantNone(t, html, "health rows", "<td class=\"admin-metrics-wrap\">"+v.Health.Jobs[1].Problem, ">never<", "flush")
	// events_rollup never ran: both its last run and its last success say so
	if n := strings.Count(html, `<td class="admin-metrics-wrap">none in 14 days</td>`); n != 2 {
		t.Errorf("none in 14 days %d times, want 2", n)
	}
	if strings.Count(html, v.Health.Jobs[1].Problem) != 1 {
		t.Errorf("the stock job's problem is said %d times", strings.Count(html, v.Health.Jobs[1].Problem))
	}

	store.jobs = []observability.JobRun{{Instance: "magic", Job: "fold", Result: "ok", At: loaderTestNow.Add(-40 * time.Hour)}}
	wantAll(t, metricsPage(t, renderView(t, store, renderViewRegistry(), metricsParams{View: "health"})), "an overdue job",
		"overdue: no successful run in 36 hours")

	var noJobs []observability.Name
	for _, n := range renderViewRegistry() {
		if n.Name != "job.run" {
			noJobs = append(noJobs, n)
		}
	}
	wantAll(t, metricsPage(t, renderView(t, store, noJobs, metricsParams{View: "health"})), "no job.run",
		"This build has no metrics jobs.")
}

func TestHealthClientRenders(t *testing.T) {
	withMetricsInstance(t, "magic")
	store := healthyStore()
	store.client = []observability.DayTotal{{Name: "metrics.client", Value: "unknown", N: 50}, {Name: "metrics.client", Value: "accepted", N: 950}}
	html := metricsPage(t, renderView(t, store, beaconTestRegistry(), metricsParams{View: "health"}))
	wantAll(t, html, "client rows", `<td class="admin-metrics-wrap">unknown</td><td class="num admin-mono">50</td><td class="num admin-mono">5.0%</td>`,
		`<span class="admin-metrics-help">Client counts, by outcome.</span>`, "<p>No problems found.</p>")
	wantNone(t, html, "client rows", "Client: not measured")

	store.client = nil
	wantAll(t, metricsPage(t, renderView(t, store, beaconTestRegistry(), metricsParams{View: "health"})), "no client rows",
		"<p>No reports in the last 7 complete days.</p>")

	store = healthyStore()
	store.folded, store.through = false, time.Time{}
	html = metricsPage(t, renderView(t, store, beaconTestRegistry(), metricsParams{View: "health"}))
	wantAll(t, html, "client before a fold", "<li>Browser report outcomes are checked only after the first nightly summary has run.</li>")
	wantNone(t, html, "client before a fold", "No reports in", "No problems found")
}

func TestExploreRenders(t *testing.T) {
	withMetricsInstance(t, "magic")
	p := metricsParams{View: "explore", Instance: "lorcana", Days: 90, Bots: true}
	v := renderView(t, newFakeMetrics(), renderViewRegistry(), p)
	html := metricsPage(t, v)
	wantAll(t, html, "the picker",
		`<form method="GET" action="/admin" class="admin-metrics-picker">`,
		`<input type="hidden" name="page" value="metrics">`, `<input type="hidden" name="view" value="explore">`,
		`<input type="hidden" name="bots" value="1">`, `<input type="hidden" name="instance" value="lorcana">`,
		`<select id="metrics-explore-name" name="name">`, `<optgroup label="Server: search">`,
		`<option value="search.sort">search.sort</option>`, "<h2>Every metric</h2>",
		`<summary>Stored state: account <span class="admin-metrics-dim">1</span></summary>`)
	wantNone(t, html, "the picker", `name="days"`, `name="hourly"`, "No such metric", "<canvas")
	for _, g := range v.Explore.Groups {
		for _, n := range g.Names {
			wantAll(t, html, "the picker", hrefOf(n.URL)+` class="admin-mono">`+n.Label+"</a>")
		}
	}

	store := newFakeMetrics()
	store.named = []observability.DayTotal{
		{Period: 0, Name: "auth.refuse", Scope: "search", Value: "no_access", N: 10, Days: 1},
		{Period: 5, Name: "auth.refuse", Scope: "search", Value: "no_access", N: 20, Days: 1},
		{Period: 1, Name: "auth.refuse", Scope: "arbit", Value: "", N: 10, Days: 1},
	}
	p = metricsParams{View: "explore", Days: 90, Name: "auth.refuse"}
	v = renderView(t, store, renderViewRegistry(), p)
	html = metricsPage(t, v)
	wantAll(t, html, "one name by day",
		`<option value="auth.refuse" selected>auth.refuse</option>`,
		`<h2 class="admin-mono">auth.refuse</h2>`, "last 90 days through Nov 10, 2026",
		`<p class="admin-metrics-lead">Requests refused at the door.</p>`,
		hrefOf(v.Explore.FeatureURL)+">Feature page</a>", hrefOf(v.Explore.HourlyLink.URL)+">By hour, last 14 days</a>",
		`Total: <span class="admin-mono">40</span>`, "By scope and value (2)",
		`<td class="admin-metrics-wrap">search</td><td class="admin-metrics-wrap">no_access</td><td class="num admin-mono">30</td><td class="num admin-mono">75.0%</td>`,
		`<span class="admin-metrics-dim">no value</span>`,
		`<canvas id="metrics-explore"`, "The numbers by day (90 days)", "<th>Day</th>")
	if mobile := metricsSection(t, v, true); strings.Contains(mobile, "<canvas") || !strings.Contains(mobile, "The numbers by day") {
		t.Error("the mobile explore page draws a canvas or lacks the table")
	}

	html = metricsPage(t, renderView(t, newFakeMetrics(), renderViewRegistry(), p))
	wantAll(t, html, "a name with no rows", "No rows for this metric in the last 90 days.")
	wantNone(t, html, "a name with no rows", "Total:", "0.0%")

	store = newFakeMetrics()
	store.folded, store.through = false, time.Time{}
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), p))
	wantAll(t, html, "a name before a fold", metricsNotYet)
	wantNone(t, html, "a name before a fold", "Total:", "No rows")

	store = newFakeMetrics()
	store.totalsErr = errors.New("down")
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), p))
	wantAll(t, html, "a name that could not be read", metricsReadFailedText)
	wantNone(t, html, "a name that could not be read", "Total:", "No rows", metricsNotYet)
}

func TestExploreHourlyRenders(t *testing.T) {
	withMetricsInstance(t, "magic")
	store := newFakeMetrics()
	since := time.Date(2026, 10, 28, 13, 0, 0, 0, time.UTC)
	store.hours = []observability.HourTotal{{Hour: since, Scope: "search", Value: "no_access", N: 3}}
	p := metricsParams{View: "explore", Days: 90, Name: "auth.refuse", Hourly: true}
	v := renderView(t, store, renderViewRegistry(), p)
	if v.Explore.HourlyLink.URL != "?page=metrics&view=explore&name=auth.refuse" {
		t.Errorf("the by-day link is %q", v.Explore.HourlyLink.URL)
	}
	html := metricsPage(t, v)
	wantAll(t, html, "the hourly view",
		"by hour since Oct 28 13:00 UTC", "showing by hour, last 14 days; <a "+hrefOf(v.Explore.HourlyLink.URL)+">show by day</a>",
		"does not wait for the nightly summary", `<input type="hidden" name="hourly" value="1">`,
		"<h2>By hour</h2>", "The numbers by hour (336 hours, UTC)", "<th>Hour</th>",
		`<tr><td class="admin-mono">2026-10-28 13:00</td><td class="num admin-mono">3</td></tr>`,
		// a group link keeps the hourly view, except for a stored-state name, which has none
		hrefOf("?page=metrics&view=explore&hourly=1&name=search.sort"), hrefOf("?page=metrics&view=explore&name=stock.rows"))
	wantNone(t, html, "the hourly view", ">By hour, last 14 days</a>", "last 90 days through")

	store = newFakeMetrics()
	store.stock = stockFixture()
	html = metricsPage(t, renderView(t, store, renderViewRegistry(), metricsParams{View: "explore", Days: 90, Name: "stock.rows", Hourly: true}))
	wantAll(t, html, "a stored-state name", "standing count on Nov 10, 2026", "not a sum over the window", "standing count each night",
		`<td class="admin-metrics-wrap">magic</td>`)
	wantNone(t, html, "a stored-state name", "By hour, last 14 days", "pokemon")
}

func TestMetricsViewsTextIsEscaped(t *testing.T) {
	const evil = `x&y'"><script>alert(1)</script>`
	const escaped = `x&amp;y&#39;&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;`
	views := map[string]*MetricsView{}

	area := metricsShellFor("feature")
	area.Feature = &MetricsFeature{Area: evil, Counted: true, Names: []MetricsNameRow{
		{Name: evil, Kind: evil, Help: evil, Family: evil, Counted: true, Count: 3, RateText: evil, SparkID: evil, URL: "?page=metrics&view=feature&name=" + url.QueryEscape(evil)},
		{Name: "b", Counted: true, NoRate: evil}}}
	area.Charts = []MetricsChart{{ID: evil, Labels: []string{evil}, Series: []MetricsSeries{{Data: []int64{1}}}}}
	views["feature area"] = area

	name := metricsShellFor("feature")
	n := observability.Name{Name: evil, Help: evil, Kind: evil, Area: evil}
	name.Feature = &MetricsFeature{Name: &n, Family: evil, Counted: true, HasRows: true, Total: 1, DaysID: evil,
		AreaURL: "?page=metrics&view=feature&area=" + url.QueryEscape(evil), ExploreURL: "?x",
		Values: []MetricsShare{{Label: evil, N: 1, Share: 1}}, Tiers: []MetricsShare{{Label: evil, N: 1, Share: 1}}}
	views["feature name"] = name

	index := metricsShellFor("feature")
	index.Feature = &MetricsFeature{Counted: true, Areas: []MetricsAreaRow{{Area: evil, URL: "?a"}}, OtherAreas: []MetricsAreaRow{{Area: evil, URL: "?b"}}}
	views["feature index"] = index

	health := metricsShellFor("health")
	health.Health = &MetricsHealth{Problems: []string{evil}, Unchecked: []string{evil},
		Counters:      []MetricsCounterRow{{Instance: evil, Current: true}, {Instance: "b", NoRows: true, Reason: evil}},
		Jobs:          []MetricsJobRow{{Job: evil, StatusText: evil, Instance: evil, Result: "fail", At: metricsRenderDay, Runners: []string{evil}, Problem: evil, Note: evil}},
		SilentCounted: true, Broken: []MetricsNameLink{{Name: evil, Help: evil, URL: "?c"}},
		ClientMeasured: true, ClientCounted: true, Client: []MetricsClientRow{{Name: evil, Reason: evil, Help: evil, N: 1, Share: 1}}}
	views["health"] = health

	explore := metricsShellFor("explore")
	explore.Explore = &MetricsExplore{Name: evil, Help: evil, Counted: true, Total: 1, LineID: evil, FeatureURL: "?d",
		Hidden:     []MetricsField{{Key: evil, Value: evil}},
		Groups:     []MetricsNameGroup{{Label: evil, Names: []MetricsLink{{Label: evil, URL: "?e"}}}},
		Rows:       []MetricsExploreRow{{Scope: evil, Value: evil, N: 1, Share: 1}},
		HourlyLink: MetricsLink{Label: evil, URL: "?f"}}
	explore.Charts = []MetricsChart{{ID: evil, Labels: []string{evil}, Series: []MetricsSeries{{Data: []int64{1}}}}}
	views["explore"] = explore

	attrs := map[string][]string{
		"feature area": {`id="` + escaped + `"`, `aria-label="` + escaped + ` by day"`, hrefOf(area.Feature.Names[0].URL)},
		"feature name": {`id="` + escaped + `"`, hrefOf(name.Feature.AreaURL)},
		"health":       {`<tr title="` + escaped + `">`},
		"explore": {`id="` + escaped + `"`, `<optgroup label="` + escaped + `">`, `<option value="` + escaped + `">`,
			`name="` + escaped + `" value="` + escaped + `"`},
	}
	for label, v := range views {
		html := metricsPage(t, v)
		wantNone(t, html, label, "<script>alert(1)", `"><script`, `'"><`)
		wantAll(t, html, label, ">"+escaped+"<")
		wantAll(t, html, label, attrs[label]...)
	}
}

// A view the shell does not know renders the shell and nothing else.
func TestMetricsShellIgnoresAnUnknownView(t *testing.T) {
	v := metricsShellFor("overview")
	v.View = "trends"
	html := metricsSection(t, v, false)
	wantAll(t, html, "an unknown view", `class="admin-metrics"`)
	wantNone(t, html, "an unknown view", "admin-section")
}

// -dev parses per request through the same file list; the new views render what the cache does.
func TestMetricsNewViewsDevRenderMatchesTheCache(t *testing.T) {
	withMetricsInstance(t, "magic")
	for _, v := range []*MetricsView{
		renderView(t, nameFixture(), renderViewRegistry(), metricsParams{View: "feature", Name: "search.sort"}),
		renderView(t, healthyStore(), renderViewRegistry(), metricsParams{View: "health"}),
		renderView(t, newFakeMetrics(), renderViewRegistry(), metricsParams{View: "explore", Name: "auth.refuse"}),
	} {
		dev := lfOnly(renderAdminPage(t, PageVars{Page: "metrics", AdminVars: AdminVars{Metrics: v}}))
		if cached := metricsPage(t, v); dev != cached {
			t.Errorf("%s: the dev render and the cached render differ", v.View)
		}
	}
}

// A counter that saved today with no rows yesterday does not read as a live 0, and the legend explains two columns.
func TestHealthCounterRowsSayWhatTheyCover(t *testing.T) {
	withMetricsInstance(t, "magic")
	store := healthyStore()
	store.health[0].Rows = 0
	names := append(renderViewRegistry(),
		observability.Name{Name: "metrics.dropped", Report: observability.ReportInternal, Help: "Counts dropped because the counter was full."},
		observability.Name{Name: "metrics.rejected", Report: observability.ReportInternal, Help: "Counts the registry refused to store."})
	html := metricsPage(t, renderView(t, store, names, metricsParams{View: "health"}))
	wantAll(t, html, "a counter started today",
		`<td class="num admin-mono"><span class="admin-metrics-dim">none yesterday; saved today</span></td>`,
		"<li>Dropped: Counts dropped because the counter was full.</li>", "<li>Rejected: Counts the registry refused to store.</li>")
	wantNone(t, html, "a counter started today", `<td class="num admin-mono">0</td><td class="num admin-mono">0</td><td class="num admin-mono">0</td><td class="num admin-mono">2</td>`)
	wantNone(t, metricsPage(t, renderView(t, healthyStore(), renderViewRegistry(), metricsParams{View: "health"})), "no registry help", "<li>Dropped:")
}

// Each share table heads its first column with what its rows are.
func TestShareTablesNameTheirRows(t *testing.T) {
	withMetricsInstance(t, "magic")
	html := metricsPage(t, renderView(t, nameFixture(), renderViewRegistry(), metricsParams{View: "feature", Name: "search.sort"}))
	wantAll(t, html, "the name page", "<th>Value</th>", "<th>Scope</th>", "<th>Tier</th>", "<th>Device</th>")
	wantNone(t, html, "the name page", "<th>Part</th>")
}

// One metric reads the same on every view: a missing rate gives the package's reason on Remove and the Overview.
func TestRemoveAndOverviewSayWhyARateIsMissing(t *testing.T) {
	names := append(renderRemoveRegistry(),
		observability.Name{Name: "upload.extra", Area: "upload", Values: observability.ValueEnum, Enum: []string{"on"}, Report: observability.ReportCandidate, Kind: "option", Denom: "upload.mode", Help: "An upload extra."},
		observability.Name{Name: "upload.mode", Area: "upload", Values: observability.ValueEnum, Enum: []string{"buy"}, Report: observability.ReportSignal, Help: "Upload views."})
	rows := fullRows("metrics.flush", "", "", 1440, 3)
	rows = append(rows, fullRows("page.view", "", "sets", 100, 3)...)
	rows = append(rows, fullRows("bot.cmd", "", "price", 5, 3)...)
	// the base of upload.extra was measured on every day and counted nothing
	rows = append(rows, fullRows("upload.mode", "", "buy", 0, 3)...)
	p := metricsParams{View: "remove", Instance: observabilityInstance, Days: 90}
	remove := metricsShellFor("remove")
	remove.Remove = buildMetricsRemove(names, metricsTestLists, rows, nil, true, nil, 60, p)
	remove.Remove.Counted = true
	var top []MetricsCandidateRow
	byName := map[string]string{}
	for _, a := range remove.Remove.Areas {
		for _, k := range a.Kinds {
			top = append(top, k.Rows...)
			for _, r := range k.Rows {
				byName[r.Name] = r.NoRate
			}
		}
	}
	if byName["upload.extra"] != metricsreport.NoRateEmpty || byName["bot.cmd"] != metricsreport.NoRateDays {
		t.Fatalf("no rate = %v", byName)
	}
	ov := metricsShellFor("overview")
	ov.Overview = &MetricsOverview{LiveKnown: true, Counted: true, Remove: top}
	for label, v := range map[string]*MetricsView{"remove": remove, "overview": ov} {
		html := metricsPage(t, v)
		wantAll(t, html, label, `<span class="admin-metrics-dim">`+metricsreport.NoRateEmpty+`</span>`, `<span class="admin-metrics-dim">`+metricsreport.NoRateDays+`</span>`)
	}
	// the Feature area page gives upload.extra the same words
	withMetricsInstance(t, observabilityInstance)
	store := newFakeMetrics()
	store.totals = rows
	area := renderView(t, store, names, metricsParams{View: "feature", Instance: observabilityInstance, Area: "upload", Days: 90})
	if len(area.Feature.Names) == 0 || area.Feature.Names[0].NoRate != byName["upload.extra"] {
		t.Errorf("feature rows = %+v", area.Feature.Names)
	}
}

// The snapshot's names and the server setting names, shown as context, open a Feature page on both layouts.
func TestFeatureRendersTheSettingNames(t *testing.T) {
	withMetricsInstance(t, "magic")
	for _, name := range []string{"state.set", "state.reader", "search.view", "search.misc", "search.store_factors", "search.custom_buylist", "upload.value_set", "sleepers.lists"} {
		v := renderView(t, newFakeMetrics(), observability.All(), metricsParams{View: "feature", Name: name})
		if v.Feature == nil {
			t.Fatalf("%s: no feature view", name)
		}
		wantAll(t, metricsPage(t, v), name+" on desktop", `<h2 class="admin-mono">`+name+`</h2>`)
		wantAll(t, metricsSection(t, v, true), name+" on mobile", `<h2 class="admin-mono">`+name+`</h2>`)
	}
}

// renderMobileAdminPage renders the mobile admin page from the production cache.
func renderMobileAdminPage(t *testing.T, vars PageVars) string {
	t.Helper()
	tmpl := metricsCachedSet(t, true)
	vars.Title, vars.IsMobile, vars.UserNav = "Admin", true, &NavElem{}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, tmpl.Name(), vars); err != nil {
		t.Fatalf("rendering the mobile admin: %v", err)
	}
	return lfOnly(buf.String())
}

// renderMobileAdminDev renders the mobile admin page the way -dev parses it, per request.
func renderMobileAdminDev(t *testing.T, vars PageVars) string {
	t.Helper()
	baseName, files := renderTemplateFiles("admin.html", true)
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatalf("parsing the mobile admin: %v", err)
	}
	vars.Title, vars.IsMobile, vars.UserNav = "Admin", true, &NavElem{}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, baseName, vars); err != nil {
		t.Fatalf("rendering the mobile admin: %v", err)
	}
	return lfOnly(buf.String())
}

// mobileMetricsViews is one view of each kind, with rows, as the loader builds them.
func mobileMetricsViews(t *testing.T) map[string]*MetricsView {
	t.Helper()
	withMetricsInstance(t, "magic")
	ov := metricsShellFor("overview")
	ov.Overview = &MetricsOverview{LiveKnown: true, Live: true, Counted: true}
	inv := metricsShellFor("invest")
	inv.Invest = &MetricsInvest{Counted: true, Sections: metricsSections([]MetricsSignalRow{
		{Signal: metricsreport.Signal{Section: metricsreport.SectionWalls, Label: "Search hit the free cap", Count: 3, Denom: 60}, RateText: "5.0%", Tiers: "Any 3"}})}
	explore := newFakeMetrics()
	explore.named = []observability.DayTotal{{Period: 0, Name: "auth.refuse", Scope: "search", Value: "no_access", N: 10, Days: 1}}
	health := healthyStore()
	health.client = []observability.DayTotal{{Name: "metrics.client", Value: "unknown", N: 50}}
	return map[string]*MetricsView{
		"overview":      ov,
		"remove":        renderRemoveView(t),
		"invest":        inv,
		"feature index": renderView(t, areaFixture(), renderViewRegistry(), metricsParams{View: "feature"}),
		"feature area":  renderView(t, areaFixture(), renderViewRegistry(), metricsParams{View: "feature", Area: "search"}),
		"feature name":  renderView(t, nameFixture(), renderViewRegistry(), metricsParams{View: "feature", Name: "search.sort"}),
		"health":        renderView(t, health, beaconTestRegistry(), metricsParams{View: "health"}),
		"explore":       renderView(t, explore, renderViewRegistry(), metricsParams{View: "explore", Name: "auth.refuse"}),
		"stores":        renderView(t, clicksFixture(), renderViewRegistry(), metricsParams{View: "stores", Days: 30}),
	}
}

// What the chart scripts would put on a page; none of it belongs on a phone.
var mobileChartMarks = []string{"<canvas", "chart.umd.min.js", "admin-metrics.js", "BAN_ADMIN_METRICS", "admin-metrics-chart", "admin-metrics-spark"}

func TestMobileAdminLinksToMetrics(t *testing.T) {
	html := renderMobileAdminPage(t, PageVars{Page: ""})
	if !strings.Contains(html, `<a class="m-admin-tool-btn" href="?page=metrics">Open metrics</a>`) {
		t.Error("the mobile admin does not link to metrics")
	}
	wantNone(t, html, "the mobile admin off the metrics page", "Feature metrics are off", `class="admin-metrics"`)
}

func TestMobileMetricsHasTablesAndNoCharts(t *testing.T) {
	v := &MetricsView{View: "feature", Instance: "magic", Days: 90, Folded: true, FoldedKnown: true,
		Views:  []MetricsLink{{Label: "Remove", URL: "?page=metrics&view=remove"}},
		Charts: []MetricsChart{{ID: "metrics-days", Kind: "line", Labels: []string{"11-10"}, Series: []MetricsSeries{{Label: "search.sort", Data: []int64{12}}}}},
		Feature: &MetricsFeature{Name: &observability.Name{Name: "search.sort", Help: "the sort a search ran with"}, Counted: true, HasRows: true, Total: 12,
			Values: []MetricsShare{{Label: "alpha", N: 12, Share: 1}}, DaysID: "metrics-days"}}
	html := renderMobileAdminPage(t, PageVars{Page: "metrics", AdminVars: AdminVars{Metrics: v}})
	wantAll(t, html, "the mobile metrics page", "<h2>Metrics</h2>", "search.sort", "the sort a search ran with", "alpha",
		"?page=metrics&amp;view=remove", "The numbers by day (1 days)", `<td class="admin-mono">11-10</td>`)
	wantNone(t, html, "the mobile metrics page", mobileChartMarks...)
	wantNone(t, html, "the mobile metrics page", "Open metrics")
}

// Every view renders inside the mobile page, through the cache and the -dev parse alike.
func TestMobileAdminRendersEveryMetricsView(t *testing.T) {
	scripts := strings.Count(renderMobileAdminPage(t, PageVars{Page: ""}), "<script")
	views := mobileMetricsViews(t)
	views["off"] = nil
	for name, v := range views {
		vars := PageVars{Page: "metrics", AdminVars: AdminVars{Metrics: v}}
		html := renderMobileAdminPage(t, vars)
		if v == nil {
			wantAll(t, html, name, "Feature metrics are off")
		} else {
			wantAll(t, html, name, `<div class="admin-metrics">`, `aria-label="Views"`)
		}
		wantNone(t, html, name, mobileChartMarks...)
		if n := strings.Count(html, "<script"); n != scripts {
			t.Errorf("%s: %d script tags, the page without metrics has %d", name, n, scripts)
		}
		if dev := renderMobileAdminDev(t, vars); dev != html {
			t.Errorf("%s: the -dev render and the cached render differ", name)
		}
	}
}

// Mobile admin prints no WarningMessage, so a refused review is said by the section (L6).
func TestMobileMetricsShowsTheMessage(t *testing.T) {
	v := renderRemoveView(t)
	v.Message = `That mark was refused <b>&</b>.`
	html := renderMobileAdminPage(t, PageVars{Page: "metrics", WarningMessage: "a warning", AdminVars: AdminVars{Metrics: v}})
	wantAll(t, html, "the mobile metrics page", `<div class="admin-msg admin-msg-error">That mark was refused &lt;b&gt;&amp;&lt;/b&gt;.</div>`)
	wantNone(t, html, "the mobile metrics page", "<b>&</b>")
}

func TestMobileRemoveKeepsTheReviewForm(t *testing.T) {
	html := renderMobileAdminPage(t, PageVars{Page: "metrics", AdminVars: AdminVars{Metrics: renderRemoveView(t)}})
	wantAll(t, html, "the mobile remove view", `name="reviewVerdict"`, `method="POST"`, `name="reviewNote"`,
		`<form method="POST" action="/admin?page=metrics&amp;view=remove" class="admin-metrics-review">`,
		// the wide tables become cards, each value labelled with its column's fixed header
		`<table class="table-data admin-table admin-metrics-remove admin-metrics-stack">`,
		`<td class="admin-metrics-class" data-label="Class">unused</td>`, `<td data-label="Last seen">not in the last 60 days</td>`,
		`<td class="admin-metrics-class" data-label="Verdict">keep</td>`, `<td class="admin-metrics-wrap" data-label="Note">used by the guide</td>`)
	if n := strings.Count(html, `class="admin-metrics-review"`); n != 5 {
		t.Errorf("%d review forms on mobile, want 5", n)
	}
}

// A data-label holds the column's header word, never a value read from a row.
func TestMobileCardLabelsAreFixedHeaderWords(t *testing.T) {
	label := regexp.MustCompile(`data-label="([^"]*)"`)
	head := regexp.MustCompile(`<th[^>]*>([^<]*)</th>`)
	stacked := map[string]bool{}
	for name, v := range mobileMetricsViews(t) {
		html := metricsSection(t, v, true)
		stacked[name] = strings.Contains(html, "admin-metrics-stack")
		heads := map[string]bool{}
		for _, m := range head.FindAllStringSubmatch(html, -1) {
			heads[m[1]] = true
		}
		for _, m := range label.FindAllStringSubmatch(html, -1) {
			if !heads[m[1]] {
				t.Errorf("%s: data-label %q is not a header of the page", name, m[1])
			}
		}
		if stacked[name] != strings.Contains(html, "data-label=") {
			t.Errorf("%s: a stacked table without labels, or labels without a stacked table", name)
		}
	}
	for _, name := range []string{"remove", "invest", "health", "stores"} {
		if !stacked[name] {
			t.Errorf("%s: no stacked table on mobile", name)
		}
	}
}

// stripTags is s without its tags.
func stripTags(s string) string {
	return regexp.MustCompile(`<[^>]*>`).ReplaceAllString(s, "")
}

// Each card cell's label is its own column's header: the Nth cell carries the Nth header's text.
func TestMobileCardLabelsMatchTheirColumn(t *testing.T) {
	table := regexp.MustCompile(`(?s)<table class="[^"]*admin-metrics-stack[^"]*">(.*?)</table>`)
	head := regexp.MustCompile(`(?s)<th[^>]*>(.*?)</th>`)
	row := regexp.MustCompile(`(?s)<tbody>.*?</tbody>`)
	tr := regexp.MustCompile(`(?s)<tr[^>]*>(.*?)</tr>`)
	td := regexp.MustCompile(`<td([^>]*)>`)
	label := regexp.MustCompile(`data-label="([^"]*)"`)
	unlabelled := map[string]bool{"Feature page": true, "Review": true}
	checked := 0
	for name, v := range mobileMetricsViews(t) {
		for _, tb := range table.FindAllStringSubmatch(metricsSection(t, v, true), -1) {
			var heads []string
			for _, h := range head.FindAllStringSubmatch(tb[1], -1) {
				heads = append(heads, strings.TrimSpace(stripTags(h[1])))
			}
			for _, r := range tr.FindAllStringSubmatch(row.FindString(tb[1]), -1) {
				cells := td.FindAllStringSubmatch(r[1], -1)
				if strings.Contains(r[1], "colspan=") {
					continue
				}
				if len(cells) != len(heads) {
					t.Errorf("%s: %d cells under %d headers %q", name, len(cells), len(heads), heads)
					continue
				}
				for i, c := range cells {
					m := label.FindStringSubmatch(c[1])
					switch {
					case m != nil && m[1] != heads[i]:
						t.Errorf("%s: cell %d is labelled %q under the header %q", name, i, m[1], heads[i])
					case m == nil && i > 0 && !unlabelled[heads[i]]:
						t.Errorf("%s: cell %d under %q has no label", name, i, heads[i])
					case m != nil:
						checked++
					}
				}
			}
		}
	}
	if checked < 20 {
		t.Errorf("only %d labelled cells checked", checked)
	}
}

// The card hooks are mobile only: desktop prints neither, and no desktop rule reads them.
func TestDesktopMetricsCarryNoMobileHooks(t *testing.T) {
	// every literal the partials print only under IsMobile, so a hook moved outside its guard is caught
	guarded := regexp.MustCompile(`(?s)\{\{if \$\.IsMobile\}\}(.*?)\{\{end\}\}`)
	files, err := filepath.Glob("templates/partials/admin-metrics*.html")
	if err != nil || len(files) == 0 {
		t.Fatalf("listing the partials: %v", err)
	}
	hooks := []string{"data-label", "admin-metrics-stack"}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("reading %s: %v", f, err)
		}
		for _, m := range guarded.FindAllStringSubmatch(string(src), -1) {
			if !strings.Contains(m[1], "{{") {
				hooks = append(hooks, m[1])
			}
		}
	}
	if len(hooks) < 20 {
		t.Fatalf("only %d mobile hooks found in the partials", len(hooks))
	}
	for name, v := range mobileMetricsViews(t) {
		wantNone(t, metricsSection(t, v, false), "desktop "+name, hooks...)
	}
	for _, f := range []string{"css/admin.css", "css/main.css"} {
		css, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("reading %s: %v", f, err)
		}
		if bytes.Contains(css, []byte("data-label")) || bytes.Contains(css, []byte("admin-metrics-stack")) {
			t.Errorf("%s styles a mobile card hook", f)
		}
	}
}

// Classes the partials print that need no rule in admin-mobile.css.
var mobileUnstyledClasses = map[string]string{
	// printed only inside {{if not $.IsMobile}}: the chart boxes never reach a phone
	"admin-metrics-chart": "desktop only",
	"admin-metrics-spark": "desktop only",
	// row stripes and cell padding come from main.css, which the mobile base loads
	"table-data": "main.css",
	// hooks naming a block for tests and readers; admin.css gives them no rule either
	"admin-metrics-feature": "hook",
	"admin-metrics-invest":  "hook",
	"admin-metrics-names":   "hook",
	"admin-metrics-remove":  "hook",
	"admin-metrics-rows":    "hook",
	"admin-metrics-splits":  "hook",
}

// Mobile admin loads admin-mobile.css and not admin.css, so it styles every class the section prints (L6).
func TestMobileStylesheetCoversTheMetricsClasses(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("reading %s: %v", f, err)
		}
		return regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(b), "")
	}
	mobile, desktop, mainCSS := read("css/admin-mobile.css"), read("css/admin.css"), read("css/main.css")
	files, err := filepath.Glob("templates/partials/admin-metrics*.html")
	if err != nil || len(files) < 7 {
		t.Fatalf("listing the metrics partials: %v, %d files", err, len(files))
	}
	attr := regexp.MustCompile(`class="([^"]*)"`)
	action := regexp.MustCompile(`\{\{.*?\}\}`)
	classes := map[string]bool{}
	for _, f := range files {
		for _, m := range attr.FindAllStringSubmatch(read(f), -1) {
			for _, c := range strings.Fields(action.ReplaceAllString(m[1], " ")) {
				classes[c] = true
			}
		}
	}
	ruled := func(css, class string) bool {
		return regexp.MustCompile(`\.` + regexp.QuoteMeta(class) + `(?:[^-_a-zA-Z0-9]|$)`).MatchString(css)
	}
	var names []string
	for c := range classes {
		names = append(names, c)
	}
	sort.Strings(names)
	for _, c := range names {
		why, allowed := mobileUnstyledClasses[c]
		switch {
		case !allowed && !ruled(mobile, c):
			t.Errorf("class %q has no rule in css/admin-mobile.css", c)
		case why == "hook" && ruled(desktop, c):
			t.Errorf("class %q is listed as a bare hook but admin.css styles it", c)
		case why == "main.css" && !ruled(mainCSS, c):
			t.Errorf("class %q is listed as styled by main.css but is not", c)
		}
	}
	for c := range mobileUnstyledClasses {
		if !classes[c] {
			t.Errorf("class %q is allowed unstyled but no partial prints it", c)
		}
	}
}
