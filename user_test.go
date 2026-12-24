package main

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bwmarrin/discordgo"
	"github.com/mtgban/mtgban-website/internal/access"
	"github.com/mtgban/mtgban-website/internal/alerts"
	"github.com/mtgban/mtgban-website/internal/infrastructure"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
	"github.com/mtgban/mtgban-website/userstate"
)

// The live table's shape: Any, the four Patreon tiers, a retired one and
// a staff one, with the flags the pages read.
func fixtureACL() access.Table {
	return access.Table{
		"Any":     {"Search": {"SearchBackpackMax": "10"}, "API": {}},
		"Pioneer": {"Search": {"SearchBackpackMax": "100", "SearchChartLoopback": "720", "SearchSales": "true"}, "Upload": {}},
		"Modern": {
			"Search":    {},
			"Upload":    {"UploadChangeStoresEnabled": "true"},
			"Newspaper": {"NewsEnabled": "3day"},
			"Global":    {},
		},
		"Legacy": {
			"Search":    {"SearchBackpackMax": "250", "SearchBackpackTabs": "3", "SearchChartLoopback": "3650", "SearchSales": "true"},
			"Upload":    {"UploadOptimizer": "true", "UploadBuylistEnabled": "true", "UploadChangeStoresEnabled": "true", "SomethingNew": "true"},
			"Newspaper": {"NewsEnabled": "1day"},
			"Sleepers":  {},
			"Global":    {"AnyEnabled": "true"},
			"Bogus":     {},
		},
		"Vintage": {
			"Search":    {"SearchDownloadCSV": "true"},
			"Upload":    {"UploadNoLimit": "true"},
			"Newspaper": {"NewsEnabled": "1day", "NewsLarge": "true"},
			"Sleepers":  {"SleepersCYOA": "true"},
			"Global":    {"AnyEnabled": "true", "AnySpread": "true"},
			"Alerts":    {"AlertsMax": "5", "AlertChannels": "discord,email"},
		},
		"Lost Boys": {"Search": {}},
		"Admin":     {"Admin": {}},
	}
}

func tierNames(tiers []TierSummary) []string {
	var names []string
	for _, t := range tiers {
		names = append(names, t.Name)
	}
	return names
}

func TestTierSummariesFollowTheACL(t *testing.T) {
	showNavs(t, "Newspaper", "Alerts")
	tiers := tierSummaries(newSite(), fixtureACL(), "legacy")

	want := []string{"Everyone", "Pioneer", "Modern", "Legacy", "Vintage"}
	if got := tierNames(tiers); !slices.Equal(got, want) {
		t.Fatalf("tiers %v, want %v", got, want)
	}

	everyone := tiers[0]
	if everyone.Key != "" || everyone.Current {
		t.Fatalf("Everyone row %+v", everyone)
	}
	if got := pageNames(everyone.Pages); !slices.Equal(got, []string{"Search", "API"}) {
		t.Fatalf("Everyone pages %v", got)
	}
	// A reader with no signature gets Search's defaults, never Any's flags
	defaults := []string{"Backpack of 100 cards", "Price charts back 1 month"}
	if !slices.Equal(perkLabels(everyone.Pages[0].Perks), defaults) {
		t.Fatalf("Everyone Search perks %v, want %v", perkLabels(everyone.Pages[0].Perks), defaults)
	}
	// Pioneer has the sales by their own flag, and no Newspaper
	wantPioneer := []string{"Backpack of 100 cards", "Price charts back 2 years", "Last sales"}
	if !slices.Equal(perkLabels(tiers[1].Pages[0].Perks), wantPioneer) {
		t.Fatalf("Pioneer Search perks %v, want %v", perkLabels(tiers[1].Pages[0].Perks), wantPioneer)
	}
	// Modern sets none of Search's flags and gets the same defaults, with the
	// velocity its Newspaper brings
	wantModern := append(slices.Clone(defaults), "Sales velocity")
	if !slices.Equal(perkLabels(tiers[2].Pages[0].Perks), wantModern) {
		t.Fatalf("Modern Search perks %v, want %v", perkLabels(tiers[2].Pages[0].Perks), wantModern)
	}

	legacy := tiers[3]
	if !legacy.Current || legacy.Key != "legacy" {
		t.Fatalf("Legacy not marked current: %+v", legacy)
	}
	// Bogus is not a page; the others follow OrderNav.
	if got := pageNames(legacy.Pages); !slices.Equal(got, []string{"Search", "Newspaper", "Sleepers", "Upload", "Global"}) {
		t.Fatalf("Legacy pages %v", got)
	}
	upload := legacy.Pages[3]
	if upload.Description != ExtraNavs["Upload"].Description {
		t.Fatalf("Upload description %q", upload.Description)
	}
	// Sorted by flag name; the unknown flag adds nothing.
	wantPerks := []string{"Show Buylist prices", "Choose which stores to price", "Access the Optimizer", "Lists up to 1,000 rows"}
	if !slices.Equal(perkLabels(upload.Perks), wantPerks) {
		t.Fatalf("Upload perks %v, want %v", perkLabels(upload.Perks), wantPerks)
	}
	wantSearch := []string{"Backpack of 250 cards", "Up to 3 backpacks", "Price charts back 10 years", "Last sales", "Sales velocity"}
	if !slices.Equal(perkLabels(legacy.Pages[0].Perks), wantSearch) {
		t.Fatalf("Legacy Search perks %v, want %v", perkLabels(legacy.Pages[0].Perks), wantSearch)
	}
	if got := perkLabels(legacy.Pages[1].Perks); !slices.Equal(got, []string{"Data one day behind"}) {
		t.Fatalf("Newspaper perks %v", got)
	}

	for _, tier := range tiers {
		if tier.Name != "Legacy" && tier.Current {
			t.Fatalf("%s marked current", tier.Name)
		}
	}
}

// perkLabels is the pills a card shows for perks.
func perkLabels(perks []TierPerk) []string {
	var labels []string
	for _, p := range perks {
		if p.Label != "" {
			labels = append(labels, p.Label)
		}
	}
	return labels
}

func pageNames(pages []TierPage) []string {
	var names []string
	for _, p := range pages {
		names = append(names, p.Name)
	}
	return names
}

func TestTierSummariesSkipMissingTiersAndEmptyAny(t *testing.T) {
	s := newSite()
	table := access.Table{"Modern": {"Search": {}}, "Any": {}}
	tiers := tierSummaries(s, table, "")
	if got := tierNames(tiers); !slices.Equal(got, []string{"Modern"}) {
		t.Fatalf("tiers %v", got)
	}
	if tierSummaries(s, nil, "Modern") != nil {
		t.Fatal("nil table gave tiers")
	}
}

// A page the site hides (Alerts with no store, Newspaper with no data)
// leaves the tier table too; the grant alone does not advertise it.
func TestTierSummariesSkipHiddenPages(t *testing.T) {
	s := newSite()
	if s.alerts.Store() != nil {
		t.Fatal("fresh site has an alerts store")
	}
	table := access.Table{
		"Any":     {"Search": {}},
		"Vintage": {"Search": {}, "Newspaper": {"NewsEnabled": "1day"}, "Alerts": {"AlertsMax": "5"}},
	}
	vintage := tierSummaries(s, table, "")[1]
	if got := pageNames(vintage.Pages); !slices.Equal(got, []string{"Search"}) {
		t.Fatalf("hidden pages listed: %v", got)
	}

	showNavs(t, "Alerts")
	vintage = tierSummaries(s, table, "")[1]
	if got := pageNames(vintage.Pages); !slices.Equal(got, []string{"Search", "Alerts"}) {
		t.Fatalf("with Alerts shown: %v", got)
	}
	if got := perkLabels(vintage.Pages[1].Perks); !slices.Equal(got, []string{"Up to 5 alerts"}) {
		t.Fatalf("Alerts perks %v", got)
	}
}

func TestACLFlagLabels(t *testing.T) {
	cases := []struct {
		flag, value, want string
		ok                bool
	}{
		{"UploadBuylistEnabled", "true", "Show Buylist prices", true},
		{"UploadBuylistEnabled", "false", "", false},
		{"UploadBuylistEnabled", "", "", false},
		{"UploadChangeStoresEnabled", "true", "Choose which stores to price", true},
		{"UploadOptimizer", "true", "Access the Optimizer", true},
		{"UploadRows", "350", "Lists up to 350 rows", true},
		{"UploadRows", "15000", "Lists up to 15,000 rows", true},
		{"UploadCustom", "true", "Import custom searches", true},
		{"UploadPublish", "true", "Publish an upload as a store", true},
		{"NewsEnabled", "0day", "Same-day data", true},
		{"NewsEnabled", "1day", "Data one day behind", true},
		{"NewsEnabled", "3day", "Data three days behind", true},
		{"NewsEnabled", "7day", "", false},
		{"NewsLarge", "true", "50 entries per page", true},
		{"NewsLarge", "", "", true},
		{"SearchDownloadCSV", "true", "CSV download of results", true},
		{"SearchChartLoopback", "90", "Price charts back 3 months", true},
		{"SearchChartLoopback", "0", "", false},
		{"SearchChartLoopback", "lots", "", false},
		{"SearchOfflineMode", "true", "Offline mode", true},
		{"SearchSales", "true", "Last sales", true},
		{"SearchSales", "false", "", false},
		{"SearchVelocity", "true", "Sales velocity", true},
		{"SearchDisabled", "NONE", "Every retail store shown", true},
		{"SearchDisabled", "CK,SCG", "Some retail stores hidden", true},
		{"SearchDisabled", "", "", false},
		{"SearchBuylistDisabled", "NONE", "Every buylist shown", true},
		{"SearchBuylistDisabled", "CK", "Some buylists hidden", true},
		{"ArbitEnabled", "ALL", "Every store", true},
		{"ArbitEnabled", "CK,SCG,TCG", "3 stores", true},
		{"ArbitEnabled", "CK", "1 store", true},
		{"ArbitEnabled", "", "", false},
		{"ArbitDisabledVendors", "CK", "Some vendors excluded", true},
		{"ArbitDisabledVendors", "", "", false},
		{"AnyEnabled", "true", "Expanded store selection", true},
		{"AnyExperimentsEnabled", "true", "Experimental stores included", true},
		{"AnySpread", "true", "Spreads down to 50%", true},
		{"AnySpread", "", "", true},
		{"SleepersCYOA", "true", "Pick your own store pairing", true},
		{"SearchBackpackTabs", "3", "Up to 3 backpacks", true},
		{"SearchBackpackTabs", "1", "", true},
		{"SearchBackpackTabs", "0", "", false},
		{"UploadCustomMax", "5", "Up to 5 custom buylist rules each for singles and sealed", true},
		{"UploadCustomMax", "1", "Up to 1 custom buylist rule each for singles and sealed", true},
		{"UploadCustomMax", "50", "Up to 10 custom buylist rules each for singles and sealed", true},
		{"UploadCustomMax", "0", "", false},
		{"AlertsMax", "5", "Up to 5 alerts", true},
		{"AlertsMax", "1", "Up to 1 alert", true},
		{"AlertsMax", "0", "", false},
		{"AlertsMax", "many", "", false},
		{"AlertChannels", "discord,email", "Delivered by Discord and email", true},
		{"AlertChannels", "email", "Delivered by email", true},
		{"AlertChannels", "pigeon", "", false},
		{"APImode", "retail,buylist", "Price API modes: retail, buylist", true},
		{"APImode", "", "", false},
		{"SearchChartDelete", "true", "", false},
		{"NeverHeardOfIt", "true", "", false},
	}
	for _, c := range cases {
		got, ok := aclFlagPerk(c.flag, c.value)
		if got.Label != c.want || ok != c.ok {
			t.Errorf("aclFlagPerk(%q, %q) = %q, %v; want %q, %v", c.flag, c.value, got.Label, ok, c.want, c.ok)
		}
	}
}

// A flag's row and cell name it in the comparison: a check for one that is
// on or off, the value for one that counts or chooses.
func TestACLFlagRowsAndCells(t *testing.T) {
	cases := []struct{ flag, value, row, cell string }{
		{"UploadBuylistEnabled", "true", "Show Buylist prices", "✓"},
		{"NewsEnabled", "0day", "Data delay", "Same day"},
		{"NewsEnabled", "3day", "Data delay", "3 days"},
		{"SearchChartLoopback", "1", "Price chart history", "1 day"},
		{"SearchChartLoopback", "30", "Price chart history", "1 month"},
		{"SearchChartLoopback", "500", "Price chart history", "16 months"},
		{"SearchChartLoopback", "355", "Price chart history", "1 year"},
		{"SearchChartLoopback", "745", "Price chart history", "2 years"},
		{"SearchChartLoopback", "1800", "Price chart history", "5 years"},
		{"SearchChartLoopback", "720", "Price chart history", "2 years"},
		{"SearchBackpackMax", "250", "Backpack size", "250 cards"},
		{"SearchBackpackTabs", "3", "Number of available backpacks", "3"},
		{"SearchBackpackTabs", "1", "Number of available backpacks", "1"},
		{"SearchDisabled", "NONE", "Retail stores", "All"},
		{"SearchBuylistDisabled", "CK", "Buylists", "Some hidden"},
		{"ArbitEnabled", "ALL", "Stores", "All"},
		{"ArbitEnabled", "CK,SCG", "Stores", "2"},
		{"ArbitDisabledVendors", "CK", "Vendors", "Some excluded"},
		{"NewsLarge", "true", "Entries per page", "50"},
		{"NewsLarge", "", "Entries per page", "25"},
		{"AnySpread", "true", "Lowest spread", "50%"},
		{"AnySpread", "false", "Lowest spread", "200%"},
		{"UploadRows", "1000", "Maximum list size", "1,000 rows"},
		{"UploadCustomMax", "50", "Custom buylist rules", "10"},
		{"AlertsMax", "5", "Alerts", "5"},
		{"AlertChannels", "discord,email", "Delivery", "Discord and email"},
		{"APImode", "retail,buylist", "Price API modes", "retail, buylist"},
	}
	for _, c := range cases {
		got, ok := aclFlagPerk(c.flag, c.value)
		if !ok || got.Row != c.row || got.Cell != c.cell {
			t.Errorf("aclFlagPerk(%q, %q) = %q / %q, %v; want %q / %q", c.flag, c.value, got.Row, got.Cell, ok, c.row, c.cell)
		}
	}
}

// The comparison is the cards side by side: a group per page some tier
// grants, in nav order, and each perk one row whose cells line up with
// the tiers.
func TestTierComparisonLinesUpTheCards(t *testing.T) {
	showNavs(t, "Newspaper", "Alerts")
	tiers := tierSummaries(newSite(), fixtureACL(), "")
	groups := tierComparison(tiers)

	var names []string
	for _, g := range groups {
		names = append(names, g.Name)
	}
	if want := []string{"Search", "Newspaper", "Sleepers", "Upload", "Global", "Alerts", "API"}; !slices.Equal(names, want) {
		t.Fatalf("groups %v, want %v", names, want)
	}

	// Everyone, Pioneer, Modern, Legacy, Vintage
	upload := groups[3]
	if want := []bool{false, true, true, true, true}; !slices.Equal(upload.Granted, want) {
		t.Errorf("Upload granted %v, want %v", upload.Granted, want)
	}
	if upload.Description != ExtraNavs["Upload"].Description {
		t.Errorf("Upload description %q", upload.Description)
	}
	rows := map[string][]string{}
	var order []string
	for _, r := range upload.Rows {
		rows[r.Name] = r.Cells
		order = append(order, r.Name)
	}
	// From the most tiers to the fewest, then in flag order, the list size last
	if want := []string{"Choose which stores to price", "Show Buylist prices", "Access the Optimizer", "Maximum list size"}; !slices.Equal(order, want) {
		t.Errorf("Upload rows %v, want %v", order, want)
	}
	if want := []string{"", "", "✓", "✓", ""}; !slices.Equal(rows["Choose which stores to price"], want) {
		t.Errorf("store choice cells %v, want %v", rows["Choose which stores to price"], want)
	}

	// Every tier with Upload shows the rows its flags allow
	if want := []string{"", "350 rows", "350 rows", "1,000 rows", "15,000 rows"}; !slices.Equal(rows["Maximum list size"], want) {
		t.Errorf("list size cells %v, want %v", rows["Maximum list size"], want)
	}

	// Every tier has a backpack, and keeps one where its card says nothing
	search := map[string][]string{}
	for _, r := range groups[0].Rows {
		search[r.Name] = r.Cells
	}
	if want := []string{"100 cards", "100 cards", "100 cards", "250 cards", "100 cards"}; !slices.Equal(search["Backpack size"], want) {
		t.Errorf("backpack cells %v, want %v", search["Backpack size"], want)
	}
	if want := []string{"1", "1", "1", "3", "1"}; !slices.Equal(search["Number of available backpacks"], want) {
		t.Errorf("backpacks cells %v, want %v", search["Number of available backpacks"], want)
	}
	if want := []string{"", "✓", "", "✓", ""}; !slices.Equal(search["Last sales"], want) {
		t.Errorf("last sales cells %v, want %v", search["Last sales"], want)
	}
	if want := []string{"", "", "✓", "✓", "✓"}; !slices.Equal(search["Sales velocity"], want) {
		t.Errorf("velocity cells %v, want %v", search["Sales velocity"], want)
	}
	// Every tier with Global shows its spread floor, the grant's lower one
	global := groups[4]
	if global.Name != "Global" || global.Rows[0].Name != "Lowest spread" {
		t.Fatalf("Global rows %+v", global.Rows)
	}
	if want := []string{"", "", "200%", "200%", "50%"}; !slices.Equal(global.Rows[0].Cells, want) {
		t.Errorf("spread floor cells %v, want %v", global.Rows[0].Cells, want)
	}
	// Every tier with Newspaper shows its entries per page, the grant's more
	news := map[string][]string{}
	for _, r := range groups[1].Rows {
		news[r.Name] = r.Cells
	}
	if want := []string{"", "", "25", "25", "50"}; !slices.Equal(news["Entries per page"], want) {
		t.Errorf("entries per page cells %v, want %v", news["Entries per page"], want)
	}
	if tierComparison(nil) != nil {
		t.Error("no tiers gave groups")
	}
}

// A nav key the registry lacks, as in tests that swap in a smaller one,
// leaves its group out rather than panicking.
func TestTierComparisonSkipsUnknownNavs(t *testing.T) {
	tiers := tierSummaries(newSite(), fixtureACL(), "")
	saved := ExtraNavs
	t.Cleanup(func() { ExtraNavs = saved })
	ExtraNavs = maps.Clone(saved)
	delete(ExtraNavs, "Upload")

	var search bool
	for _, g := range tierComparison(tiers) {
		if g.Name == saved["Upload"].Name {
			t.Fatal("unknown nav kept its group")
		}
		search = search || g.Name == saved["Search"].Name
	}
	if !search {
		t.Error("the Search group went with the unknown nav")
	}
}

type fakeContacts struct {
	contact alerts.Contact
	found   bool
	err     error
}

func (f fakeContacts) Contact(context.Context, string) (alerts.Contact, bool, error) {
	return f.contact, f.found, f.err
}

func resolveTo(handle string) func(context.Context, string) (string, error) {
	return func(context.Context, string) (string, error) { return handle, nil }
}

func TestDiscordStatus(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		rd   contactReader
		want DiscordStatus
	}{
		{"nil reader", nil, DiscordStatus{State: "unavailable"}},
		{"no row", fakeContacts{}, DiscordStatus{State: "pending"}},
		{"read error", fakeContacts{found: true, err: errors.New("down")}, DiscordStatus{State: "unavailable"}},
		{"unlinked", fakeContacts{found: true, contact: alerts.Contact{}}, DiscordStatus{State: "unlinked"}},
		{"linked", fakeContacts{found: true, contact: alerts.Contact{DiscordUserID: "77"}}, DiscordStatus{State: "linked", Handle: "@elmo"}},
	}
	for _, c := range cases {
		got := discordStatus(ctx, c.rd, resolveTo("@elmo"), "hash")
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// A slow or absent bot leaves the state linked and the handle empty.
func TestDiscordStatusLinkedWithoutHandleOnError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	resolve := func(ctx context.Context, _ string) (string, error) { return "", ctx.Err() }
	got := discordStatus(ctx, fakeContacts{found: true, contact: alerts.Contact{DiscordUserID: "77"}}, resolve, "hash")
	if got != (DiscordStatus{State: "linked"}) {
		t.Fatalf("%+v", got)
	}
}

func TestDiscordHandleCachesForAnHour(t *testing.T) {
	saved := discordLookup
	t.Cleanup(func() {
		discordLookup = saved
		resetDiscordHandles()
	})
	resetDiscordHandles()
	calls := 0
	discordLookup = func(context.Context, string) (*discordgo.User, error) {
		calls++
		return &discordgo.User{Username: "elmo", Discriminator: "0"}, nil
	}
	ctx := context.Background()
	for range 2 {
		got, err := discordHandle(ctx, "77")
		if err != nil || got != "@elmo" {
			t.Fatalf("handle %q err %v", got, err)
		}
	}
	if calls != 1 {
		t.Fatalf("looked up %d times, want 1", calls)
	}
	// Age the entry past its hour: the next call asks again.
	discordHandles.Lock()
	entry := discordHandles.m["77"]
	entry.until = time.Now().Add(-time.Second)
	discordHandles.m["77"] = entry
	discordHandles.Unlock()
	if _, err := discordHandle(ctx, "77"); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("looked up %d times after expiry, want 2", calls)
	}
}

// A failed lookup is remembered for a minute as a miss, so a deleted
// account or an outage costs one bot call, not one per page load.
func TestDiscordHandleCachesAMiss(t *testing.T) {
	saved := discordLookup
	t.Cleanup(func() {
		discordLookup = saved
		resetDiscordHandles()
	})
	resetDiscordHandles()
	calls := 0
	failing := true
	discordLookup = func(context.Context, string) (*discordgo.User, error) {
		calls++
		if failing {
			return nil, errors.New("404 unknown user")
		}
		return &discordgo.User{Username: "elmo", Discriminator: "0"}, nil
	}
	ctx := context.Background()
	for range 2 {
		got, err := discordHandle(ctx, "79")
		if err == nil || got != "" {
			t.Fatalf("handle %q err %v, want a miss", got, err)
		}
	}
	if calls != 1 {
		t.Fatalf("looked up %d times, want 1", calls)
	}
	discordHandles.Lock()
	entry := discordHandles.m["79"]
	discordHandles.Unlock()
	if ttl := time.Until(entry.until); entry.handle != "" || ttl > discordHandleMissTTL || ttl < discordHandleMissTTL-10*time.Second {
		t.Fatalf("miss cached as %+v, want an empty handle for %v", entry, discordHandleMissTTL)
	}
	// Age the miss: the next call asks again and a hit replaces it.
	failing = false
	discordHandles.Lock()
	entry.until = time.Now().Add(-time.Second)
	discordHandles.m["79"] = entry
	discordHandles.Unlock()
	got, err := discordHandle(ctx, "79")
	if err != nil || got != "@elmo" || calls != 2 {
		t.Fatalf("after expiry: handle %q err %v, %d lookups", got, err, calls)
	}
}

func TestDiscordHandleStopsAtTheContext(t *testing.T) {
	saved := discordLookup
	t.Cleanup(func() {
		discordLookup = saved
		resetDiscordHandles()
	})
	resetDiscordHandles()
	release := make(chan struct{})
	discordLookup = func(context.Context, string) (*discordgo.User, error) {
		<-release
		return &discordgo.User{Username: "elmo", Discriminator: "0"}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := discordHandle(ctx, "90")
	elapsed := time.Since(start)
	close(release)
	if err == nil || elapsed > time.Second {
		t.Fatalf("err %v after %v, want a timeout", err, elapsed)
	}
	// The lookup outlives the call; join it, from the flight or the cache,
	// before the cleanup swaps the seam back under it.
	if got, err := discordHandle(context.Background(), "90"); err != nil || got != "@elmo" {
		t.Errorf("joined lookup = %q, %v; want @elmo", got, err)
	}
}

func TestDiscordHandleCoalescesLookups(t *testing.T) {
	saved := discordLookup
	t.Cleanup(func() {
		discordLookup = saved
		resetDiscordHandles()
	})
	resetDiscordHandles()
	var calls atomic.Int32
	release := make(chan struct{})
	discordLookup = func(context.Context, string) (*discordgo.User, error) {
		calls.Add(1)
		<-release
		return &discordgo.User{Username: "elmo", Discriminator: "0"}, nil
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if got, err := discordHandle(context.Background(), "91"); err != nil || got != "@elmo" {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
	// One caller is inside the lookup once the other waits on its flight
	waitForGoroutines(t, 1, "singleflight.(*Group).Do", "(*WaitGroup).Wait", "discordHandle")
	close(release)
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d lookups, want 1", n)
	}
}

func TestDiscordHandleLegacyDiscriminator(t *testing.T) {
	saved := discordLookup
	t.Cleanup(func() {
		discordLookup = saved
		resetDiscordHandles()
	})
	resetDiscordHandles()
	discordLookup = func(context.Context, string) (*discordgo.User, error) {
		return &discordgo.User{Username: "elmo", Discriminator: "1234"}, nil
	}
	got, err := discordHandle(context.Background(), "78")
	if err != nil || got != "@elmo#1234" {
		t.Fatalf("handle %q err %v", got, err)
	}
}

func TestDiscordHandleWithoutSession(t *testing.T) {
	resetDiscordHandles()
	t.Cleanup(resetDiscordHandles)
	if dg != nil {
		t.Skip("a Discord session is connected")
	}
	if _, err := discordHandle(context.Background(), "77"); err == nil {
		t.Fatal("no session resolved a handle")
	}
}

// signedParams is what parseSig gives for a reader an hour from expiry
// with the named pages granted.
func signedParams(email, tier string, pages ...string) url.Values {
	v := url.Values{}
	v.Set("Expires", strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10))
	if email != "" {
		v.Set("UserEmail", email)
		v.Set("UserName", "Elmo")
	}
	if tier != "" {
		v.Set("UserTier", tier)
	}
	for _, page := range pages {
		v.Set(page, "true")
	}
	return v
}

func featureLinks(features []UserFeature) []string {
	var links []string
	for _, f := range features {
		links = append(links, f.Link)
	}
	return links
}

// showNavs lifts the named entries' hide rules (Alerts with no store,
// Newspaper with no data) for one test, so the grant alone decides.
func showNavs(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		nav := ExtraNavs[name]
		saved := nav.ShouldHide
		nav.ShouldHide = nil
		t.Cleanup(func() { nav.ShouldHide = saved })
	}
}

func TestUserFeaturesFollowTheGrants(t *testing.T) {
	withSigMode(t, false, true)
	showNavs(t, "Alerts")
	s := newSite()

	all := featureLinks(userFeatures(s, signedParams("a@b.com", "Vintage", "Search", "Alerts")))
	want := []string{"/search", "/search", "/user?settings=1", "/alerts"}
	if !slices.Equal(all, want) {
		t.Fatalf("every grant %v, want %v", all, want)
	}

	noAlerts := featureLinks(userFeatures(s, signedParams("a@b.com", "Modern", "Search")))
	want = []string{"/search", "/search", "/user?settings=1"}
	if !slices.Equal(noAlerts, want) {
		t.Fatalf("without Alerts %v, want %v", noAlerts, want)
	}

	unverified := signedParams("a@b.com", "Vintage", "Search", "Alerts")
	unverified.Set("UserEmailUnverified", "true")
	if slices.Contains(featureLinks(userFeatures(s, unverified)), "/alerts") {
		t.Fatal("unverified reader offered the alerts link")
	}

	if got := userFeatures(s, signedParams("", "", "Search", "Alerts")); got != nil {
		t.Fatalf("anonymous reader got features %v", got)
	}
}

func TestUserVarsReadTheSignature(t *testing.T) {
	withSigMode(t, false, true)
	s := newSite()
	v := signedParams("a@b.com", "Legacy", "Search")
	v.Set("UserEmailUnverified", "true")
	got := s.userVars(context.Background(), v)
	if !got.SignedIn || got.Name != "Elmo" || got.Email != "a@b.com" || !got.Unverified || got.Tier != "Legacy" || got.TierKey != "legacy" {
		t.Fatalf("%+v", got)
	}
	if got.Discord != (DiscordStatus{State: "unverified"}) {
		t.Fatalf("unverified, Discord %+v", got.Discord)
	}

	verified := s.userVars(context.Background(), signedParams("a@b.com", "Legacy", "Search"))
	if verified.Discord.State != "unavailable" {
		t.Fatalf("no alerts store, Discord %+v", verified.Discord)
	}

	staff := s.userVars(context.Background(), signedParams("a@b.com", "Admin", "Search"))
	if staff.Tier != "Admin" || staff.TierKey != "" {
		t.Fatalf("staff tier %q key %q", staff.Tier, staff.TierKey)
	}

	noTier := s.userVars(context.Background(), signedParams("a@b.com", "", "Search"))
	if noTier.Tier != "" || noTier.TierKey != "" || !noTier.SignedIn {
		t.Fatalf("%+v", noTier)
	}

	anon := s.userVars(context.Background(), url.Values{})
	if anon.SignedIn || anon.Features != nil {
		t.Fatalf("%+v", anon)
	}
}

func TestContactReaderNilWithoutStore(t *testing.T) {
	if rd := newSite().contactReader(); rd != nil {
		t.Fatalf("reader %#v, want nil", rd)
	}
}

// renderUserPage renders user.html the way production does, inside the
// base the device gets.
func renderUserPage(t *testing.T, vars PageVars) string {
	t.Helper()
	baseName, files := renderTemplateFiles("user.html", vars.IsMobile)
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := tmpl.ExecuteTemplate(&out, baseName, vars); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func pageVarsFor(user *UserVars) PageVars {
	return PageVars{
		Title:   "BAN Account",
		Hash:    "test",
		UserNav: &NavElem{Short: user.Email},
		User:    user,
	}
}

func TestUserPageRendersSignedOut(t *testing.T) {
	showNavs(t, "Newspaper", "Alerts")
	tiers := tierSummaries(newSite(), fixtureACL(), "")
	vars := pageVarsFor(&UserVars{Tiers: tiers, Compare: tierComparison(tiers)})
	vars.PatreonLogin = true
	vars.PatreonIDs = map[string]string{"magic": "cid"}
	vars.PatreonURL = "http://localhost/auth"
	out := renderUserPage(t, vars)
	for _, want := range []string{"Log in with Patreon", "What each tier unlocks", "Everyone", "Pioneer", "Vintage", "Data one day behind", "Up to 5 alerts", `<div class="user-compare">`, `<caption class="user-hidden">Compare tiers</caption>`, "<th scope=\"row\">Data delay</th>", "<td>3 days</td>", `<span class="user-compare-none" aria-hidden="true">–</span><span class="user-hidden">Not included</span>`} {
		if !strings.Contains(out, want) {
			t.Errorf("signed-out page lacks %q", want)
		}
	}
	for _, unwanted := range []string{"Your features", "Log out", "Your tier"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("signed-out page carries %q", unwanted)
		}
	}
}

func TestUserPageRendersSignedIn(t *testing.T) {
	user := &UserVars{
		SignedIn: true, Name: "Elmo", Email: "a@b.com", Unverified: true,
		Tier: "Legacy", TierKey: "legacy",
		Discord:  DiscordStatus{State: "linked", Handle: "@elmo"},
		Features: []UserFeature{{Name: "Price alerts", Description: "Cards you watch", Link: "/alerts"}},
		Tiers:    tierSummaries(newSite(), fixtureACL(), "Legacy"),
	}
	user.Compare = tierComparison(user.Tiers)
	out := renderUserPage(t, pageVarsFor(user))
	for _, want := range []string{"a@b.com", "Unverified", "@elmo", `href="/alerts"`, "Your tier", "Log out", `data-tier="legacy"`, "https://www.patreon.com/settings/apps", `aria-current="true"`, `<col class="is-current">`} {
		if !strings.Contains(out, want) {
			t.Errorf("signed-in page lacks %q", want)
		}
	}
	if strings.Contains(out, "Log in with Patreon") {
		t.Error("signed-in page offers login")
	}

	user.Discord = DiscordStatus{State: "unlinked"}
	user.Tier, user.TierKey = "", ""
	out = renderUserPage(t, pageVarsFor(user))
	for _, want := range []string{"Not linked", ">None<"} {
		if !strings.Contains(out, want) {
			t.Errorf("page lacks %q", want)
		}
	}

	user.Features = nil
	for state, want := range map[string]string{
		"pending":     "Shown after your next login",
		"unavailable": "Not available on this site",
		"unverified":  "Verify your Patreon email to show it",
	} {
		user.Discord = DiscordStatus{State: state}
		out = renderUserPage(t, pageVarsFor(user))
		for _, w := range []string{want, "Your tier grants no personal features here", "Manage on Patreon"} {
			if !strings.Contains(out, w) {
				t.Errorf("%s page lacks %q", state, w)
			}
		}
	}
	if !strings.Contains(out, "lucide") {
		t.Error("page drops the lucide bundle the settings modal needs")
	}
}

func TestUserPageRendersOnMobileBase(t *testing.T) {
	vars := pageVarsFor(&UserVars{SignedIn: true, Email: "a@b.com", Tiers: tierSummaries(newSite(), fixtureACL(), "")})
	vars.IsMobile = true
	out := renderUserPage(t, vars)
	if !strings.Contains(out, `class="light-theme mobile`) || !strings.Contains(out, "Everyone") {
		t.Fatal("mobile render lacks the mobile base or the tier table")
	}
}

// The navbar's utility bar draws Account from the nav's own entry, which
// every reader has, signed in or not, between the backpack and the guide,
// and names it for the drag down to the Links strip.
func TestNavbarAccountIconFromTheNav(t *testing.T) {
	const button = `class="nav2-icon-btn" href="/user" title="Account" data-util="account" draggable="true"`
	for _, sig := range []string{"", tierSig("Pioneer")} {
		pv := genPageNav(testSite, nil, "Search", sig)
		out := renderPage(t, "search.html", false, pv)
		at := strings.Index(out, button)
		if at < 0 {
			t.Errorf("sig %q: the utility bar lacks the Account button", sig)
			continue
		}
		if strings.Index(out, `data-util="backpack"`) > at || strings.Index(out, `data-util="guide"`) < at {
			t.Errorf("sig %q: Account is not between the backpack and the guide", sig)
		}
	}

	pv := genPageNav(testSite, nil, "Search", "")
	pv.Nav = slices.DeleteFunc(pv.Nav, func(n NavElem) bool { return n.Name == "Account" })
	if out := renderPage(t, "search.html", false, pv); strings.Contains(out, `title="Account"`) {
		t.Error("the utility bar links Account for a nav without it")
	}
}

// The home page's login row has Account and Guide either side of the theme
// toggle, on both layouts.
func TestHomeLoginRowFlanksTheThemeToggle(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		pv := genPageNav(testSite, nil, "Home", "")
		pv.IsMobile = mobile
		out := renderPage(t, "home.html", mobile, pv)
		// The phone's navbar has a theme toggle of its own: read the row alone.
		row := out[strings.Index(out, `login-row">`):]
		row = row[:strings.Index(row, `</div>`)]
		account := strings.Index(row, `title="Account"><i data-lucide="user-round">`)
		theme := strings.Index(row, `class="ban-theme-toggle"`)
		guide := strings.Index(row, `title="Guide"><i data-lucide="circle-question-mark">`)
		if account < 0 || theme < 0 || guide < 0 || account > theme || theme > guide {
			t.Errorf("mobile=%v: Account at %d, theme toggle at %d, Guide at %d", mobile, account, theme, guide)
		}
		if strings.Count(row, `class="ban-theme-toggle"`) != 1 {
			t.Errorf("mobile=%v: the row draws the theme toggle %d times", mobile, strings.Count(row, `class="ban-theme-toggle"`))
		}
	}
}

// The Account page shows the backpacks a tier gets once the backpack's
// size has clamped them, not the number the ACL asked for, and a size
// held to the most a backpack takes.
func TestTierPagesClampTheBackpacks(t *testing.T) {
	pages := tierPages(newSite(), map[string]map[string]string{
		"Search": {"SearchBackpackMax": "1000", "SearchBackpackTabs": "9"},
	})
	if len(pages) != 1 {
		t.Fatalf("pages %+v", pages)
	}
	want := []string{"Backpack of 1000 cards", "Up to 7 backpacks", "Price charts back 1 month"}
	if !slices.Equal(perkLabels(pages[0].Perks), want) {
		t.Errorf("perks %v, want %v", perkLabels(pages[0].Perks), want)
	}
	one := tierPages(newSite(), map[string]map[string]string{
		"Search": {"SearchBackpackMax": "5000", "SearchBackpackTabs": "1"},
	})
	want = []string{"Backpack of 1000 cards", "Price charts back 1 month"}
	if !slices.Equal(perkLabels(one[0].Perks), want) {
		t.Errorf("one backpack: perks %v, want %v", perkLabels(one[0].Perks), want)
	}
}

// account posts the Account page's form with action, the way a browser holding
// cookies does, through the wrapper the route has.
func (rig *renewalRig) account(action string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	rig.t.Helper()
	return rig.accountFrom(rig.form("/user", url.Values{"action": {action}}, cookies...))
}

func (rig *renewalRig) accountFrom(req *http.Request) *httptest.ResponseRecorder {
	rig.t.Helper()
	rec := httptest.NewRecorder()
	noSigning(http.HandlerFunc(rig.site.User)).ServeHTTP(rec, req)
	return rec
}

// wantRedirect fails unless rec sent the reader on to where, which a POST to
// the Account page always does.
func wantRedirect(t *testing.T, rec *httptest.ResponseRecorder, where string) {
	t.Helper()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != where || rec.Body.Len() != 0 {
		t.Errorf("status %d to %q with %d bytes, want a bare 303 to %s", rec.Code, rec.Header().Get("Location"), rec.Body.Len(), where)
	}
}

// Refresh now renews the signature the browser holds without waiting for its
// age, from the session the browser's own cookie names: the reader gets the
// tier Patreon reports now, a new signature and the session for another 31
// days, and is sent back to the page, which says it renewed.
func TestRefreshNowRenewsTheBrowsersOwnSession(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	rig.stub.title = "VINTAGE"
	session := rig.session("")
	rig.session("")
	young := rig.sig("Pioneer", 1*day)

	rec := rig.account("refresh", browser(young, session)...)
	wantRedirect(t, rec, "/user?refreshed=yes")
	set := setCookies(rec)
	if len(rec.Result().Cookies()) != 2 || set[signatureCookie] == nil || set[sessionCookie] == nil {
		t.Fatalf("Set-Cookie %q, want %s and %s", rec.Header().Values("Set-Cookie"), signatureCookie, sessionCookie)
	}
	values, valid := signatureIsValid(set[signatureCookie].Value)
	if !valid || values.Get("UserTier") != "Vintage" || values.Get("UserEmail") != rig.user.Email {
		t.Errorf("new signature valid %v for %q at %q, want the reader's own at Vintage", valid, values.Get("UserEmail"), values.Get("UserTier"))
	}
	if set[sessionCookie].Value != session || set[sessionCookie].MaxAge != int(31*day/time.Second) {
		t.Errorf("session cookie %+v, want the same id for 31 days", set[sessionCookie])
	}
	rows := rig.rows()
	if len(rows) != 2 || rig.stub.calls() != 1 {
		t.Fatalf("rows %+v after %d refreshes, want both sessions after one", rows, rig.stub.calls())
	}
	for _, row := range rows {
		if row.token != rig.stub.liveToken() {
			t.Errorf("session %s holds %q, want the rotated token", row.id, row.token)
		}
	}
}

// Pressed twice at once, it asks Patreon once: the lease holds the second off.
func TestRefreshNowTwiceAtOnceAsksPatreonOnce(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)

	other := make(chan struct{})
	rig.stub.beforeToken = func() { holdUntil(t, other) }
	recs := make([]*httptest.ResponseRecorder, 2)
	var finished atomic.Int32
	var wg sync.WaitGroup
	for i := range recs {
		wg.Go(func() {
			recs[i] = rig.account("refresh", browser(young, session)...)
			// The refresh answers once the other press has been turned away
			if finished.Add(1) == 1 {
				close(other)
			}
		})
	}
	wg.Wait()

	renewed := 0
	for _, rec := range recs {
		if len(rec.Result().Cookies()) == 2 {
			renewed++
			wantRedirect(t, rec, "/user?refreshed=yes")
		} else {
			wantRedirect(t, rec, "/user?refreshed=no")
		}
	}
	if renewed != 1 || rig.stub.calls() != 1 {
		t.Errorf("%d presses renewed after %d refreshes, want one each", renewed, rig.stub.calls())
	}
}

// Refresh now renews only the reader the browser's signature cookie names,
// from the session its own cookie names: a ?sig=, a form field or someone
// else's session picks nobody.
// A second press of Refresh now inside the rest the first left behind asks
// Patreon nothing: the sessions are resting, so the lease refuses it, and the
// reader is sent back to the page as they are, which says so.
func TestRefreshNowTwiceInARowAsksPatreonOnce(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)

	first := rig.account("refresh", browser(young, session)...)
	wantRedirect(t, first, "/user?refreshed=yes")
	if len(first.Result().Cookies()) != 2 {
		t.Fatalf("first press set %v, want the new signature and session", first.Header()["Set-Cookie"])
	}
	renewed := setCookies(first)[signatureCookie].Value

	second := rig.account("refresh", browser(renewed, session)...)
	wantRedirect(t, second, "/user?refreshed=no")
	if len(second.Result().Cookies()) != 0 || rig.stub.calls() != 1 {
		t.Errorf("second press set %v after %d refreshes, want nothing and one refresh", second.Header()["Set-Cookie"], rig.stub.calls())
	}
	rest := rig.restingFor(session)
	if rest < 290 || rest > 300 {
		t.Errorf("sessions rest %.0fs after Refresh now, want about five minutes", rest)
	}
}

func TestRefreshNowActsOnlyOnTheBrowsersOwnCookies(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)

	stranger := sessionReader(t, rig.db, "stranger")
	strangerSession, err := rig.db.CreatePatreonSession(t.Context(), loginOf(stranger, "refresh-stranger"), 0, 90*day)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a ?sig= with no cookie", func(t *testing.T) {
		req := rig.form("/user?sig="+url.QueryEscape(young), url.Values{"action": {"refresh"}}, browser("", session)...)
		wantRedirect(t, rig.accountFrom(req), "/user?refreshed=no")
		if rig.stub.calls() != 0 {
			t.Errorf("%d refreshes for a ?sig=, want none", rig.stub.calls())
		}
	})
	t.Run("a form field naming a session or a reader", func(t *testing.T) {
		fields := url.Values{"action": {"refresh"}, "session": {strangerSession}, "session_id": {strangerSession}, "email": {stranger.Email}, "email_hash": {userstate.HashEmail(stranger.Email)}}
		rec := rig.accountFrom(rig.form("/user", fields, browser(young, session)...))
		wantRedirect(t, rec, "/user?refreshed=yes")
		for _, row := range sessionRowsOf(t, rig.db, userstate.HashEmail(stranger.Email)) {
			if row.token != "refresh-stranger" {
				t.Errorf("the stranger's session was renewed: %+v", row)
			}
		}
		for _, c := range rec.Result().Cookies() {
			if c.Name == signatureCookie && GetParamFromSig(c.Value, "UserEmail") != rig.user.Email {
				t.Errorf("the response signs %q in", GetParamFromSig(c.Value, "UserEmail"))
			}
		}
	})
	t.Run("a session that is not the signature's", func(t *testing.T) {
		before := rig.stub.calls()
		wantRedirect(t, rig.account("refresh", browser(young, strangerSession)...), "/user?refreshed=no")
		if rig.stub.calls() != before {
			t.Error("a session of another reader was renewed behind this reader's signature")
		}
	})
	t.Run("a GET", func(t *testing.T) {
		before := rig.stub.calls()
		rec := httptest.NewRecorder()
		noSigning(http.HandlerFunc(rig.site.User)).ServeHTTP(rec, rig.request(http.MethodGet, "/user?action=refresh", browser(young, session)...))
		if rig.stub.calls() != before || len(rec.Result().Cookies()) != 0 {
			t.Error("a GET renewed the signature")
		}
	})
	t.Run("a signature that does not check out", func(t *testing.T) {
		before := rig.stub.calls()
		forged := tampered(young)
		wantRedirect(t, rig.account("refresh", browser(forged, session)...), "/user?refreshed=no")
		if rig.stub.calls() != before {
			t.Error("a forged signature was renewed")
		}
	})
}

// Refresh now from a session that can never renew again, its refresh token
// refused by Patreon for good or its row gone, says to log in again rather
// than to try again.
func TestRefreshNowSaysWhenTheSessionEnded(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	rig.stub.token = &stubAnswer{http.StatusUnauthorized, `{"error":"invalid_grant"}`}
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)

	rec := rig.account("refresh", browser(young, session)...)
	wantRedirect(t, rec, "/user?refreshed=ended")
	if rows := rig.rows(); len(rows) != 0 {
		t.Errorf("rows %+v, want the session gone", rows)
	}
	// The browser still holding the cookie of the row that went
	wantRedirect(t, rig.account("refresh", browser(young, session)...), "/user?refreshed=ended")
	if rig.stub.calls() != 1 {
		t.Errorf("%d refreshes, want the one Patreon refused", rig.stub.calls())
	}
	page := httptest.NewRecorder()
	noSigning(http.HandlerFunc(rig.site.User)).ServeHTTP(page, rig.request(http.MethodGet, "/user?refreshed=ended", browser(young, "")...))
	if !strings.Contains(page.Body.String(), refreshNotes["ended"]) {
		t.Error("the page does not say the sign-in ended")
	}
}

// Where the site does not renew, the button is not on the page and a POST
// that presses it changes nothing.
func TestRefreshNowIsAbsentWhereRenewalIsOff(t *testing.T) {
	rig := newRenewalRig(t, infrastructure.PatreonRenewal{GraceDays: 3})
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)

	rec := rig.account("refresh", browser(young, session)...)
	wantRedirect(t, rec, "/user?refreshed=no")
	if len(rec.Result().Cookies()) != 0 || rig.stub.calls() != 0 {
		t.Errorf("Set-Cookie %q after %d refreshes, want none", rec.Header().Values("Set-Cookie"), rig.stub.calls())
	}
	user := &UserVars{SignedIn: true, Email: "a@b.com", CanEndSessions: true, Tiers: tierSummaries(newSite(), fixtureACL(), "")}
	if out := renderUserPage(t, pageVarsFor(user)); strings.Contains(out, `value="refresh"`) || !strings.Contains(out, `value="logout-everywhere"`) {
		t.Error("the page offers Refresh now, or withholds Log out everywhere, without renewal")
	}
	user.CanRefresh = true
	if out := renderUserPage(t, pageVarsFor(user)); !strings.Contains(out, `value="refresh"`) || !strings.Contains(out, `method="post"`) {
		t.Error("the page withholds Refresh now where renewal is on")
	}
}

// The page offers Refresh now and Log out everywhere to a signed-in browser
// that holds a session, where the site renews, and not otherwise; and says
// what the last Refresh now did.
func TestAccountPageOffersRefreshNowToABrowserWithASession(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)

	for name, tc := range map[string]struct {
		cookies []*http.Cookie
		want    bool
	}{
		"signed in with a session": {browser(young, session), true},
		"signed in, no session":    {browser(young, ""), false},
		"signed out":               {browser("", session), false},
	} {
		rec := httptest.NewRecorder()
		noSigning(http.HandlerFunc(rig.site.User)).ServeHTTP(rec, rig.request(http.MethodGet, "/user", tc.cookies...))
		if offered := strings.Contains(rec.Body.String(), `value="refresh"`); offered != tc.want || rec.Code != http.StatusOK {
			t.Errorf("%s: status %d, Refresh now offered %v, want %v", name, rec.Code, offered, tc.want)
		}
		if offered := strings.Contains(rec.Body.String(), `value="logout-everywhere"`); offered != tc.want {
			t.Errorf("%s: Log out everywhere offered %v, want %v", name, offered, tc.want)
		}
	}

	for query, want := range map[string]string{
		"?refreshed=yes":   refreshNotes["yes"],
		"?refreshed=no":    refreshNotes["no"],
		"?refreshed=ended": refreshNotes["ended"],
		"":                 "",
		"?refreshed=x":     "",
	} {
		rec := httptest.NewRecorder()
		noSigning(http.HandlerFunc(rig.site.User)).ServeHTTP(rec, rig.request(http.MethodGet, "/user"+query, browser(young, session)...))
		shown := strings.Contains(rec.Body.String(), `role="status"`)
		if shown != (want != "") || (want != "" && !strings.Contains(rec.Body.String(), want)) {
			t.Errorf("/user%s: note shown %v, want %q", query, shown, want)
		}
	}
}

// Log out everywhere deletes every session of the reader's email, none
// of anyone else's, and clears this browser's cookies. A signature issued
// elsewhere before it is refused from then on and cannot renew, on this site
// and, once it has read the ended logins, on a peer; one issued after works.
func TestLogOutEverywhereEndsEveryLoginOfTheEmail(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	freshPokes(t)
	here := rig.session("")
	rig.session("")
	young := rig.sig("Legacy", 1*day)

	stranger := sessionReader(t, rig.db, "stranger")
	strangerHash := userstate.HashEmail(stranger.Email)
	_, err := rig.db.CreatePatreonSession(t.Context(), loginOf(stranger, "refresh-stranger"), 0, 90*day)
	if err != nil {
		t.Fatal(err)
	}

	req := rig.form("/user", url.Values{"action": {"logout-everywhere"}, "email": {stranger.Email}, "email_hash": {strangerHash}}, browser(young, here)...)
	rec := rig.accountFrom(req)
	wantRedirect(t, rec, "/")
	checkLogoutClears(t, rec, map[string]*http.Cookie{
		signatureCookie: signatureCookieFor(req, "x", time.Now()),
		sessionCookie:   sessionCookieFor(req, "x", 1),
	})
	if rows := rig.rows(); len(rows) != 0 {
		t.Errorf("rows %+v, want every session of the reader gone", rows)
	}
	if rows := sessionRowsOf(t, rig.db, strangerHash); len(rows) != 1 {
		t.Errorf("the stranger holds %d sessions, want their one", len(rows))
	}

	theirs := sign("Legacy", stranger, nil, DefaultSignatureDuration-day)
	later := rig.sig("Legacy", -2*time.Second)
	check := func(where string) {
		t.Helper()
		for name, cookies := range map[string][]*http.Cookie{
			"young":          browser(young, ""),
			"due":            browser(rig.sig("Legacy", 9*day), "the-other-devices-session"),
			"in grace":       browser(rig.sig("Legacy", 12*day), "the-other-devices-session"),
			"in grace, bare": browser(rig.sig("Legacy", 12*day), ""),
		} {
			got := rig.page(cookies...)
			if got.reached || len(got.rec.Result().Cookies()) != 0 {
				t.Errorf("%s, %s: handler reached %v, Set-Cookie %q; want it refused and nothing set", where, name, got.reached, got.rec.Header().Values("Set-Cookie"))
			}
		}
		if rig.serve(rig.request(http.MethodGet, "/limited?sig="+url.QueryEscape(young)), false).reached {
			t.Errorf("%s: a ?sig= issued before is still served", where)
		}
		rig.wantUntouched(rig.page(browser(later, "")...), later)
		rig.wantUntouched(rig.page(browser(theirs, "")...), theirs)
	}
	check("here")

	// An edit of the access table re-signs no ended login
	Pokes.StampACL(time.Now())
	if rig.page(browser(young, "")...).reached {
		t.Error("an access table edit brought an ended login back")
	}

	freshPokes(t)
	rig.wantUntouched(rig.page(browser(young, "")...), young)
	err = reloadEndedLogins(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	check("on a peer")
	if rig.stub.calls() != 0 {
		t.Errorf("%d refreshes after Log out everywhere, want none", rig.stub.calls())
	}
}

// Log out everywhere ends the logins of the reader the browser's signature
// names and no other's: not one a ?sig= names, and nothing at all for a
// signature that does not check out, or one that comes without a session of
// its reader, as a signature leaked through a link or a log would. The page
// it lands on says the other devices are still logged in.
func TestLogOutEverywhereNamesTheReaderBySignatureCookieAlone(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)

	t.Run("a ?sig= with no cookie", func(t *testing.T) {
		req := rig.form("/user?sig="+url.QueryEscape(young), url.Values{"action": {"logout-everywhere"}})
		rec := rig.accountFrom(req)
		wantRedirect(t, rec, "/?errmsg=LogoutHere")
		if rows := rig.rows(); len(rows) != 1 {
			t.Errorf("rows %+v, want the reader's session kept", rows)
		}
	})
	t.Run("a signature that does not check out", func(t *testing.T) {
		forged := tampered(young)
		rec := rig.account("logout-everywhere", browser(forged, session)...)
		wantRedirect(t, rec, "/?errmsg=LogoutHere")
		if rows := rig.rows(); len(rows) != 1 {
			t.Errorf("rows %+v, want the reader's session kept", rows)
		}
		if len(rec.Result().Cookies()) != 2 {
			t.Errorf("Set-Cookie %q, want this browser's cookies cleared all the same", rec.Header().Values("Set-Cookie"))
		}
	})
	stranger := sessionReader(t, rig.db, "stranger")
	strangerSession, err := rig.db.CreatePatreonSession(t.Context(), loginOf(stranger, "refresh-stranger"), 0, 90*day)
	if err != nil {
		t.Fatal(err)
	}
	for name, cookies := range map[string][]*http.Cookie{
		"a signature with no session":        browser(young, ""),
		"a signature with a stranger's":      browser(young, strangerSession),
		"a signature with a session unknown": browser(young, "not-a-session-id"),
	} {
		rec := rig.account("logout-everywhere", cookies...)
		wantRedirect(t, rec, "/?errmsg=LogoutHere")
		if !rig.page(browser(young, "")...).reached {
			t.Errorf("%s: the reader's other devices were logged out", name)
		}
		if rows := rig.rows(); len(rows) != 1 {
			t.Errorf("%s: rows %+v, want the reader's session kept", name, rows)
		}
		if rows := sessionRowsOf(t, rig.db, userstate.HashEmail(stranger.Email)); len(rows) != 1 {
			t.Errorf("%s: the stranger holds %d sessions, want their one", name, len(rows))
		}
		if len(rec.Result().Cookies()) != 2 {
			t.Errorf("%s: Set-Cookie %q, want this browser's cookies cleared all the same", name, rec.Header().Values("Set-Cookie"))
		}
	}
}

// With the database down the browser is logged out all the same, and the
// failure is logged; the other logins wait for the next press, and the page it
// lands on says so.
func TestLogOutEverywhereWithTheDatabaseDown(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	spare := openUserStateClient(t)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)
	rig.db.Close()

	req := rig.form("/user", url.Values{"action": {"logout-everywhere"}}, browser(young, session)...)
	rec := rig.accountFrom(req)
	wantRedirect(t, rec, "/?errmsg=LogoutHere")
	home := httptest.NewRecorder()
	rig.site.Home(home, rig.request(http.MethodGet, "/?errmsg=LogoutHere"))
	if !strings.Contains(home.Body.String(), "your other devices are not") {
		t.Error("the home page does not say the other devices are still logged in")
	}
	checkLogoutClears(t, rec, map[string]*http.Cookie{
		signatureCookie: signatureCookieFor(req, "x", time.Now()),
		sessionCookie:   sessionCookieFor(req, "x", 1),
	})
	if !strings.Contains(rig.logged.String(), "EndLoginsFrom") {
		t.Errorf("admin log %q does not name the failure", rig.logged.String())
	}
	if rows := sessionRowsOf(t, spare, rig.hash); len(rows) != 1 {
		t.Errorf("rows %+v, want the session left for the prune", rows)
	}
}

// A form posted from another site's page is refused before it is read, and a
// POST that names no action, or one the page does not have, does nothing.
func TestAccountPostRefusesCrossSiteAndUnknownActions(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)

	for _, action := range []string{"refresh", "logout-everywhere"} {
		req := rig.form("/user", url.Values{"action": {action}}, browser(young, session)...)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		rec := rig.accountFrom(req)
		if rec.Code != http.StatusForbidden || len(rec.Result().Cookies()) != 0 {
			t.Errorf("%s from another site: status %d, Set-Cookie %q; want 403 and none", action, rec.Code, rec.Header().Values("Set-Cookie"))
		}

		req = rig.form("/user", url.Values{"action": {action}}, browser(young, session)...)
		req.Header.Del("Sec-Fetch-Site")
		req.Header.Set("Origin", "https://evil.example")
		if rec = rig.accountFrom(req); rec.Code != http.StatusForbidden {
			t.Errorf("%s with a foreign Origin: status %d, want 403", action, rec.Code)
		}
	}
	for _, action := range []string{"", "unknown", "REFRESH"} {
		rec := rig.account(action, browser(young, session)...)
		wantRedirect(t, rec, "/user")
		if len(rec.Result().Cookies()) != 0 {
			t.Errorf("action %q set %q", action, rec.Header().Values("Set-Cookie"))
		}
	}
	if rig.stub.calls() != 0 {
		t.Errorf("%d refreshes, want none", rig.stub.calls())
	}
	if rows := rig.rows(); len(rows) != 1 || rows[0].token != "refresh-0" {
		t.Errorf("rows %+v, want the session untouched", rows)
	}
}
