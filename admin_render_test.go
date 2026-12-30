package main

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/dsreload"
	"github.com/mtgban/mtgban-website/internal/sessionstore"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
	"github.com/mtgban/mtgban-website/observability"
)

// TestAdminPageReportsTheReload renders the admin page in each state the
// datastore reload can be in. renderAdmin fills DatastoreReload by hand, the
// way Admin's own handler does from s.reloads.Status(), since this
// test drives the template directly rather than through the handler.
func TestAdminPageReportsTheReload(t *testing.T) {
	for _, tt := range []struct {
		desc       string
		work       func() error
		hold       bool
		queue      bool
		wantShown  []string
		wantAbsent []string
	}{
		{
			desc:       "a running reload says so and holds the action back",
			hold:       true,
			wantShown:  []string{"Datastore update in progress", "updating,", "Already running"},
			wantAbsent: []string{`name="tool" value="datastore"`},
		},
		{
			desc:       "a reload asked for meanwhile is said to follow it",
			hold:       true,
			queue:      true,
			wantShown:  []string{"Datastore update in progress", "Another reload is queued to follow it."},
			wantAbsent: []string{`name="tool" value="datastore"`},
		},
		{
			desc:       "a failed one says why",
			work:       func() error { return errTest },
			wantShown:  []string{"bucket said no"},
			wantAbsent: []string{"Datastore update in progress"},
		},
		{
			desc:       "a quiet one says neither",
			work:       func() error { return nil },
			wantAbsent: []string{"Datastore update in progress", "bucket said no"},
		},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			var reloads dsreload.Tracker
			release := make(chan struct{})
			started := make(chan struct{})
			if tt.hold {
				reloads.Start("api", "allprintings5.json.xz", func() error {
					close(started)
					<-release
					return nil
				})
				<-started
				if tt.queue {
					reloads.Start("api", "allprintings5.json.xz", func() error { return nil })
				}
			} else {
				reloads.Start("api", "allprintings5.json.xz", tt.work)
				waitForReload(t, &reloads)
			}

			page := renderAdmin(t, &reloads)

			if tt.hold {
				close(release)
				waitForReload(t, &reloads)
			}

			for _, want := range tt.wantShown {
				if !strings.Contains(page, want) {
					t.Errorf("the page does not contain %q", want)
				}
			}
			for _, absent := range tt.wantAbsent {
				if strings.Contains(page, absent) {
					t.Errorf("the page still contains %q", absent)
				}
			}
		})
	}
}

// Every editable file sits under the one Files tab: a file's ?page= opens the
// tab with that file showing and marked in the column, and any other page
// leaves the tab closed with the first file ready behind it.
func TestAdminFilesColumn(t *testing.T) {
	activeTab := regexp.MustCompile(`class="admin-tab active"[^>]*>([^<]+)<`)
	activePanel := regexp.MustCompile(`class="admin-panel[^"]* active" id="panel-([a-z]+)"`)
	activeFile := regexp.MustCompile(`class="admin-file active" id="file-([a-z]+)"`)
	allFiles := regexp.MustCompile(`class="admin-file[^"]*" id="file-([a-z]+)"`)
	activeLink := regexp.MustCompile(`class="admin-file-link active" data-file="([a-z]+)"`)
	allLinks := regexp.MustCompile(`class="admin-file-link[^"]*" data-file="([a-z]+)"`)

	tests := []struct {
		page, tab, panel, file string
	}{
		{"config", "Files", "files", "config"},
		{"checkpoints", "Files", "files", "checkpoints"},
		{"acl", "Files", "files", "acl"},
		{"affiliates", "Files", "files", "affiliates"},
		{"datasets", "Files", "files", "datasets"},
		{"infrastructure", "Files", "files", "infrastructure"},
		{"overrides", "Files", "files", "overrides"},
		{"", "Dashboard", "dashboard", "config"},
		{"tools", "Tools", "tools", "config"},
	}
	for _, tt := range tests {
		t.Run("page="+tt.page, func(t *testing.T) {
			pv := PageVars{UserNav: &NavElem{Short: "b"}, Page: tt.page, AdminVars: AdminVars{ACLText: "{}"}}
			out := renderPage(t, "admin.html", false, pv)
			if out == "" {
				t.Fatal("the page rendered empty")
			}

			got := activeTab.FindAllStringSubmatch(out, -1)
			if len(got) != 1 || got[0][1] != tt.tab {
				t.Errorf("active tabs %v, want %s", got, tt.tab)
			}
			got = activePanel.FindAllStringSubmatch(out, -1)
			if len(got) != 1 || got[0][1] != tt.panel {
				t.Errorf("active panels %v, want %s", got, tt.panel)
			}
			got = activeFile.FindAllStringSubmatch(out, -1)
			if len(got) != 1 || got[0][1] != tt.file {
				t.Errorf("active files %v, want %s", got, tt.file)
			}
			got = activeLink.FindAllStringSubmatch(out, -1)
			if len(got) != 1 || got[0][1] != tt.file {
				t.Errorf("marked in the column %v, want %s", got, tt.file)
			}

			// The column lists exactly the files on the page, in their order.
			links := allLinks.FindAllStringSubmatch(out, -1)
			files := allFiles.FindAllStringSubmatch(out, -1)
			if len(links) != len(files) {
				t.Fatalf("column lists %v, the page holds %v", links, files)
			}
			for i := range files {
				if links[i][1] != files[i][1] {
					t.Errorf("link %d is %s, file %d is %s", i, links[i][1], i, files[i][1])
				}
			}
		})
	}
}

// The People panel's grants table edits in place: render the exact row shape
// Admin() builds (index 3 of Tables, six columns) to confirm each cell is a
// field of its row's save form, the row's tier is the one selected, and the
// quick-add form still carries the overrides field.
func TestAdminGrantRowsEditInPlace(t *testing.T) {
	pv := PageVars{
		UserNav: &NavElem{Short: "b"},
		Tiers:   []string{"Modern", "Pioneer"},
		AdminVars: AdminVars{
			Tables: [][][]string{
				{}, // dashboard tables 0-2, unused by this test
				{},
				{},
				{ // grants table (Tables index 3)
					{"1", "cat", "person@example.com", "Person", "Pioneer", `{"Search":{"SearchOfflineMode":"true"}}`},
					{"2", "", "plain@example.com", "Plain", "Modern", ""},
					{"3", "", "gone@example.com", "Gone", "Pauper", ""},
				},
			},
		},
	}

	out := renderPage(t, "admin.html", false, pv)

	for _, want := range []string{
		`name="grantOverrides" placeholder=`,
		"<th>Overrides</th>",
		`<form method="POST" action="admin?page=people" id="admin-grant-1">`,
		`<input type="hidden" name="updateEmail" value="person@example.com">`,
		`<input form="admin-grant-1" type="email" name="grantEmail" value="person@example.com"`,
		`<input form="admin-grant-1" type="text" name="grantOverrides" value="{&#34;Search&#34;:{&#34;SearchOfflineMode&#34;:&#34;true&#34;}}"`,
		`<input form="admin-grant-2" type="text" name="grantName" value="Plain"`,
		`<input type="hidden" name="revokeEmail" value="plain@example.com">`,
		`src="/js/admin-people.js?hash=`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the page is missing %s", want)
		}
	}
	// The quick-add form's fields run in the table's column order.
	form := out[strings.Index(out, `class="admin-grant-form"`):strings.Index(out, `class="table-data admin-table admin-grants"`)]
	last := -1
	for _, field := range []string{"grantCategory", "grantEmail", "grantName", "grantTier", "grantOverrides"} {
		at := strings.Index(form, `name="`+field+`"`)
		if at < last {
			t.Errorf("%s is out of the table's column order in the quick-add form", field)
		}
		last = at
	}
	// Row 1 is a Pioneer, row 2 a Modern: each select opens on its own tier.
	if got := strings.Count(out, `<option value="Pioneer" selected>`); got != 1 {
		t.Errorf("%d Pioneer options selected, want row 1's alone", got)
	}
	if got := strings.Count(out, `<option value="Modern" selected>`); got != 1 {
		t.Errorf("%d Modern options selected, want row 2's alone", got)
	}
	// Row 3's tier is not in the ACL: its select opens on that tier all the
	// same, not on the first one listed.
	if !strings.Contains(out, `<option value="Pauper" selected>Pauper (not in ACL)</option>`) {
		t.Error("row 3's select does not open on its own tier")
	}
	if got := strings.Count(out, ` selected>`); got != 3 {
		t.Errorf("%d options selected, want one per row", got)
	}
}

// The scraper tables sort on a header click, the way the arbit tables do,
// and say so in the markup the script hangs off: which tables, and which
// column reads as a number rather than a name.
func TestAdminScraperTablesSort(t *testing.T) {
	pv := PageVars{
		UserNav: &NavElem{Short: "b"},
		AdminVars: AdminVars{
			Tables: [][][]string{
				{{"Card Kingdom", "CK", "CK", "2026-09-06T10:00:00Z", "12345", "👍", "ok", "", "", ""}},
				{{"Card Kingdom", "CK", "CK", "2026-09-06T10:00:00Z", "6789", "👍", "ok", "", "", ""}},
			},
		},
	}
	out := renderPage(t, "admin.html", false, pv)

	if got := strings.Count(out, `class="table-data admin-table" data-sortable`); got != 2 {
		t.Errorf("%d tables sort, want the two scraper tables", got)
	}
	if got := strings.Count(out, `<th data-sort="number">Entries</th>`); got != 2 {
		t.Errorf("%d Entries headers read as a number, want 2", got)
	}
	sorter, err := os.ReadFile("js/admin.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `<script src="/js/admin.js`) || !strings.Contains(string(sorter), `table.admin-table[data-sortable]`) {
		t.Error("the page carries no sorter for the tables it marked")
	}
}

// The server actions are buttons posting a form, on both layouts, and none
// is a link.
func TestAdminServerActionsPost(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		out := renderPage(t, "admin.html", mobile, PageVars{UserNav: &NavElem{Short: "b"}})
		if strings.Contains(out, `href="?tool=`) {
			t.Errorf("mobile %v: a server action is still a link", mobile)
		}
		for _, tool := range []string{"datastore", "config", "checkpoints", "snapshot", "metricsfold", "server", "newKey", "demokey", "endlogins"} {
			if !strings.Contains(out, `name="tool" value="`+tool+`"`) {
				t.Errorf("mobile %v: no %s button or field", mobile, tool)
			}
		}
		if strings.Count(out, `method="POST" action="admin"`)+strings.Count(out, `action="admin" method="POST"`) < 3 {
			t.Errorf("mobile %v: the server actions and key forms do not all post", mobile)
		}
	}
}

// The Usage panel is filled only when it is the tab being asked for, so its
// button has to reach the server instead of revealing a panel the response
// never carried. Rendering both states pins that pairing together.
func TestAdminUsagePanelOnlyOnItsOwnPage(t *testing.T) {
	dash := &UsageDashboard{
		Instance: "magic",
		TopPages: []observability.PathAgg{{Path: "sleepers/gap", Hits: 405, Uniques: 19}},
		SubViews: []observability.PathAgg{{Path: "sleepers/gap", Hits: 405, Uniques: 19}},
	}

	onUsage := renderAdminPage(t, PageVars{Page: "usage", AdminVars: AdminVars{UsageStats: dash}})
	for _, want := range []string{"sleepers/gap", "Top pages", "sleepers sub-views", `href="/sleepers?page=gap"`} {
		if !strings.Contains(onUsage, want) {
			t.Errorf("the usage tab does not contain %q", want)
		}
	}

	// Nothing was loaded here, and the panel's own empty state reads
	// "telemetry is not enabled" - true of a missing database, a lie about one
	// that simply was not asked. Leave the panel out rather than say it.
	onDashboard := renderAdminPage(t, PageVars{Page: "dashboard"})
	for _, absent := range []string{"Top pages", "Observability telemetry is not enabled"} {
		if strings.Contains(onDashboard, absent) {
			t.Errorf("the dashboard tab still contains %q", absent)
		}
	}

	if !strings.Contains(onDashboard, "location.href='?page=usage'") {
		t.Error("the Usage tab does not navigate to ?page=usage")
	}
}

func renderAdminPage(t *testing.T, vars PageVars) string {
	t.Helper()
	baseName, files := renderTemplateFiles("admin.html", false)
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatalf("parsing admin.html: %v", err)
	}
	vars.Title = "Admin"
	vars.UserNav = &NavElem{}
	var buf bytes.Buffer
	err = tmpl.ExecuteTemplate(&buf, baseName, vars)
	if err != nil {
		t.Fatalf("rendering admin.html: %v", err)
	}
	return buf.String()
}

// Path links reverse NormalizePath for top pages, device split, and sub-views.
func TestAdminUsagePathLinks(t *testing.T) {
	dash := &UsageDashboard{
		Instance: "magic",
		TopPages: []observability.PathAgg{{Path: "newspaper/syp", Hits: 21, Uniques: 11}},
		ByDevice: []observability.DeviceAgg{{Path: "search", Device: "desktop", Hits: 10, Uniques: 2}},
		SubViews: []observability.PathAgg{{Path: "newspaper/syp", Hits: 21, Uniques: 11}},
	}
	html := renderAdminPage(t, PageVars{Page: "usage", AdminVars: AdminVars{UsageStats: dash}})
	for _, want := range []string{
		`href="/newspaper?page=syp"`,
		`href="/search"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("usage panel missing %q", want)
		}
	}

	home := &UsageDashboard{
		Instance: "magic",
		TopPages: []observability.PathAgg{{Path: "home", Hits: 5, Uniques: 1}},
	}
	html = renderAdminPage(t, PageVars{Page: "usage", AdminVars: AdminVars{UsageStats: home}})
	if !strings.Contains(html, `href="/"`) {
		t.Error("home path should link to /")
	}
}

func TestAdminUsageShowsRecorderLoss(t *testing.T) {
	lossy := &UsageDashboard{Instance: "magic", Dropped: 3, Failed: 5}
	html := renderAdminPage(t, PageVars{Page: "usage", AdminVars: AdminVars{UsageStats: lossy}})
	for _, want := range []string{"3 events dropped", "5 not written"} {
		if !strings.Contains(html, want) {
			t.Errorf("usage panel missing %q", want)
		}
	}

	clean := &UsageDashboard{Instance: "magic"}
	html = renderAdminPage(t, PageVars{Page: "usage", AdminVars: AdminVars{UsageStats: clean}})
	for _, absent := range []string{"events dropped", "not written"} {
		if strings.Contains(html, absent) {
			t.Errorf("usage panel contains %q with nothing lost", absent)
		}
	}
}

// The "other" bucket is no page: it shows as text, not a link to /other.
func TestAdminUsageOtherIsNotALink(t *testing.T) {
	row := []observability.PathAgg{{Path: "other", Hits: 3, Uniques: 1}}
	dash := &UsageDashboard{
		Instance: "magic",
		TopPages: row,
		ByDevice: []observability.DeviceAgg{{Path: "other", Device: "desktop", Hits: 3, Uniques: 1}},
		SubViews: row,
	}
	html := renderAdminPage(t, PageVars{Page: "usage", AdminVars: AdminVars{UsageStats: dash}})
	if strings.Contains(html, `href="/other"`) || strings.Contains(html, `href=""`) {
		t.Error("the usage panel links the other bucket")
	}
	if !strings.Contains(html, ">other<") {
		t.Error("the usage panel does not show other")
	}
}

// A store the public does not see carries a lock before its name saying why,
// each side by its own block list; a public one carries nothing.
func TestAdminScraperRowsLockHiddenStores(t *testing.T) {
	withConfigCopy(t)
	Config().Stores = StoresConfig{
		SearchRetailBlockList:  []string{"ZZHID"},
		SearchBuylistBlockList: []string{"ZZHIDBL"},
		APIOnlyStores:          []string{"ZZAPI"},
	}
	now := time.Now()
	withPrices(t,
		[]mtgban.Seller{inventoryOf("ZZHID", 1, now), inventoryOf("ZZAPI", 1, now), inventoryOf("ZZHIDBL", 1, now), auctionSellerOf("uuid-0", now)},
		[]mtgban.Vendor{buylistOf("ZZHID", 1, now), buylistOf("ZZAPI", 1, now), buylistOf("ZZHIDBL", 1, now)})

	pv := PageVars{UserNav: &NavElem{Short: "b"}}
	adminScraperTable(currentPrices(), sessionstore.Retail, now, &pv)
	adminScraperTable(currentPrices(), sessionstore.Buylist, now, &pv)

	want := []map[string]string{
		{"ZZHID": "Hidden from public search", "ZZAPI": "Served only by the price API", "ZZHIDBL": "", auctionShorthand: "Shown only with Live Auctions access"},
		{"ZZHID": "", "ZZAPI": "Served only by the price API", "ZZHIDBL": "Hidden from public search"},
	}
	for i, table := range pv.Tables {
		if len(table) != len(want[i]) {
			t.Errorf("table %d has %d rows, want %d", i, len(table), len(want[i]))
		}
		for _, row := range table {
			if row[9] != want[i][row[1]] {
				t.Errorf("table %d, %s: lock reason %q, want %q", i, row[1], row[9], want[i][row[1]])
			}
		}
	}

	out := renderPage(t, "admin.html", false, pv)
	if got := strings.Count(out, `data-lock="🔒"`); got != 3 {
		t.Errorf("%d hidden stores drawn with a lock, want 3", got)
	}
	if got := strings.Count(out, `title="Served only by the price API" data-lock="🔐"`); got != 2 {
		t.Errorf("%d API-only stores drawn with their own lock, want 2", got)
	}
	if got := strings.Count(out, `class="admin-store-lock"></span>`); got != 2 {
		t.Errorf("%d public stores keep the empty slot, want 2", got)
	}
}

// The dashboard keeps the auction row, but never calls it stale by a store's
// rule, and its time is the crawl's last sighting.
func TestAdminRowOfAnAuctionSellerIsNotStale(t *testing.T) {
	now := time.Now()
	old := now.Add(-3 * 24 * time.Hour)
	withPrices(t, []mtgban.Seller{inventoryOf("ZZSTALE", 1, old), auctionSellerOf("uuid-0", old)}, nil)

	var pv PageVars
	adminScraperTable(currentPrices(), sessionstore.Retail, now, &pv)
	rows := map[string][]string{}
	for _, row := range pv.Tables[0] {
		rows[row[1]] = row
	}
	if got := rows["ZZSTALE"]; got == nil || got[8] != "stale 3d" {
		t.Errorf("store row %q, want it marked stale 3d", got)
	}
	got := rows[auctionShorthand]
	if got == nil {
		t.Fatal("the auction row is gone from the dashboard")
	}
	if got[8] != "" {
		t.Errorf("auction row badge %q, want none", got[8])
	}
	if want := old.UTC().Format(time.RFC3339); got[3] != want {
		t.Errorf("auction row time %q, want the last sighting %q", got[3], want)
	}
}
