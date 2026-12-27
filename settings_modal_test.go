package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
	"github.com/mtgban/mtgban-website/observability"
)

// Every rail tab is a value ui.settings.tab accepts, so a new tab cannot ship uncounted.
func TestEverySettingsTabIsACountedValue(t *testing.T) {
	n, ok := observability.Lookup("ui.settings.tab")
	if !ok {
		t.Fatal("ui.settings.tab is not registered")
	}
	for tab := range settingsTabNames {
		if !slices.Contains(n.Enum, tab) {
			t.Errorf("settings tab %q is not a ui.settings.tab value", tab)
		}
	}
}

// The index prices and the custom-buylist gate do not need a loaded store
// list, so they pin the parts of the Upload tab's data a fixture run can see.
func TestUploadSettingsKeysReadTheGrant(t *testing.T) {
	withSigMode(t, true, true)

	if got := uploadSettingsKeys(currentPrices(), "").AltKeys; !slices.Equal(got, UploadIndexComparePriceList) {
		t.Errorf("AltKeys = %v, want UploadIndexComparePriceList", got)
	}
	if uploadSettingsKeys(currentPrices(), testSig(map[string]string{"Upload": "true"})).CanUploadCustom {
		t.Error("CanUploadCustom without the UploadCustom grant")
	}
	if !uploadSettingsKeys(currentPrices(), testSig(map[string]string{"UploadCustom": "true"})).CanUploadCustom {
		t.Error("CanUploadCustom false with the UploadCustom grant")
	}
}

// keepScrapers empties the loaded stores for the test, so every list is
// empty, which is still the contract: the functions return, in display
// order, whatever is loaded.
func TestSettingsKeysWithNoScrapers(t *testing.T) {
	keepScrapers(t)
	if sellers, vendors := searchSettingsKeys(currentPrices()); len(sellers) != 0 || len(vendors) != 0 {
		t.Errorf("search keys = %v %v, want none", sellers, vendors)
	}
	if got := arbitVendorKeys(currentPrices(), arbitBlockedVendors(""), false); len(got) != 0 {
		t.Errorf("arbit keys = %v, want none", got)
	}
	if got := globalVendorKeys(currentPrices(), globalProbeBlocklist(currentPrices())); len(got) != 0 {
		t.Errorf("global keys = %v, want none", got)
	}
	r, b := sleepBlocklists("")
	if s, v := sleepModalKeys(currentPrices(), r, b); len(s) != 0 || len(v) != 0 {
		t.Errorf("sleep keys = %v %v, want none", s, v)
	}
}

// The search grids and the upload store lists leave out the stores only
// the price API serves, sealed ones included.
func TestSettingsKeysLeaveOutAPIOnlyStores(t *testing.T) {
	store := func(shorthand string, sealed bool) mtgban.ScraperInfo {
		return mtgban.ScraperInfo{Name: shorthand, Shorthand: shorthand, SealedMode: sealed}
	}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, store("SHOP", false)),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, store("APISHOP", false)),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, store("SHOPSEALED", true)),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, store("APISEALED", true)),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, store("BUY", false)),
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, store("APIBUY", false)),
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, store("BUYSEALED", true)),
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, store("APIBUYSEALED", true)),
	})
	withConfigCopy(t)
	Config().Stores.APIOnlyStores = []string{"APISHOP", "APISEALED", "APIBUY", "APIBUYSEALED"}

	sellers, vendors := searchSettingsKeys(currentPrices())
	singlesSellers, sealedSellers, singlesVendors, sealedVendors := uploadStoreLists(currentPrices(), "")
	for name, c := range map[string]struct{ got, want []string }{
		"search sellers":         {sellers, []string{"SHOP", "SHOPSEALED"}},
		"search vendors":         {vendors, []string{"BUY", "BUYSEALED"}},
		"upload singles sellers": {singlesSellers, []string{"SHOP"}},
		"upload sealed sellers":  {sealedSellers, []string{"SHOPSEALED"}},
		"upload singles vendors": {singlesVendors, []string{"BUY"}},
		"upload sealed vendors":  {sealedVendors, []string{"BUYSEALED"}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s = %v, want %v", name, c.got, c.want)
		}
	}
}

// The upload stores come by the name shown, any case and overrides included,
// whatever order they loaded in, and no seller of slabs is one.
func TestUploadStoreListsAlphabetical(t *testing.T) {
	info := func(name, shorthand string, sealed bool) mtgban.ScraperInfo {
		return mtgban.ScraperInfo{Name: name, Shorthand: shorthand, SealedMode: sealed}
	}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, info("MTGSeattle", "MS", false)),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, info("Mana Pool", "MP", false)),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, info("TCG Direct", "TCGDirect", false)),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, info("TCG Player", "TCGPlayer", false)),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, info("MTGSeattle", "MSSealed", true)),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, info("Mana Pool", "MPSealed", true)),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Mana Pool", Shorthand: "MPGraded", GradedMode: true}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, info("MTG Mint Card", "MMC", false)),
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, info("Manaleak", "ML", false)),
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, info("MTG Mint Card", "MMCSealed", true)),
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, info("Manaleak", "MLSealed", true)),
	})
	withConfigCopy(t)
	Config().ScraperConfig.NameOverride = map[string]string{"TCG Direct": "TCGplayer Direct", "TCG Player": "TCGplayer"}

	singlesSellers, sealedSellers, singlesVendors, sealedVendors := uploadStoreLists(currentPrices(), "")
	for name, c := range map[string]struct{ got, want []string }{
		"singles sellers": {singlesSellers, []string{"MP", "MS", "TCGPlayer", "TCGDirect"}},
		"sealed sellers":  {sealedSellers, []string{"MPSealed", "MSSealed"}},
		"singles vendors": {singlesVendors, []string{"ML", "MMC"}},
		"sealed vendors":  {sealedVendors, []string{"MLSealed", "MMCSealed"}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s = %v, want %v", name, c.got, c.want)
		}
	}
}

// The Global grid lists the sellers the Global page compares against,
// since those are what its cookie hides, and only the probe list's, sealed
// indexes among them.
func TestGlobalVendorKeysListTheProbeSellers(t *testing.T) {
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Probe", Shorthand: "PROBE"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Off Probe", Shorthand: "OFFPROBE"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "API Shop", Shorthand: "APISHOP"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Index", Shorthand: "INDEX", SealedMode: true, MetadataOnly: true}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Name: "Buyer", Shorthand: "BUY"}),
	})
	withConfigCopy(t)
	Config().Stores.APIOnlyStores = []string{"APISHOP"}
	Config().Stores.GlobalProbeList = []string{"PROBE", "APISHOP", "INDEX", "BUY"}

	got := globalVendorKeys(currentPrices(), globalProbeBlocklist(currentPrices()))
	if !slices.Equal(got, []string{"INDEX", "PROBE"}) {
		t.Errorf("global grid = %v, want [INDEX PROBE]", got)
	}
}

// The grant is the block list; NONE, or no grant, blocks nothing.
func TestArbitBlockedVendorsReadsTheGrant(t *testing.T) {
	cases := []struct {
		name string
		sig  string
		want []string
	}{
		{"NONE clears the list", testSig(map[string]string{"ArbitDisabledVendors": "NONE"}), nil},
		{"the grant's vendors", testSig(map[string]string{"ArbitDisabledVendors": "ZZA,ZZB"}), []string{"ZZA", "ZZB"}},
		{"no grant blocks nothing", "", nil},
	}
	for _, c := range cases {
		if got := arbitBlockedVendors(c.sig); !slices.Equal(got, c.want) {
			t.Errorf("%s: arbitBlockedVendors = %v, want %v", c.name, got, c.want)
		}
	}
}

// General comes first for everyone; another tab exists only for a page in
// the reader's nav, in nav order, and the Offline tab only with the grant
// the Search section checked.
func TestSettingsTabsFollowTheNav(t *testing.T) {
	nav := func(names ...string) []NavElem {
		var out []NavElem
		for _, name := range names {
			out = append(out, NavElem{Name: name, SettingsTab: ExtraNavs[name].SettingsTab})
		}
		return out
	}
	cases := []struct {
		name    string
		nav     []NavElem
		offline bool
		want    []string
	}{
		{"nothing", nil, false, []string{"general"}},
		{"offline alone", nil, true, []string{"general", "offline"}},
		{"search only", nav("Search"), false, []string{"general", "search"}},
		{"global only", nav("Global"), false, []string{"general", "global"}},
		{"each arbitrage route its own tab", nav("Global", "Arbit", "Reverse"), false,
			[]string{"general", "global", "arbit", "reverse"}},
		{"nav order, offline last", nav("Sleepers", "Newspaper", "Upload", "Search"), true,
			[]string{"general", "sleep", "news", "upload", "search", "offline"}},
		{"pages without settings add nothing", nav("Screener", "Alerts", "Search"), false, []string{"general", "search"}},
	}
	for _, c := range cases {
		if got := settingsTabs(c.nav, c.offline); !slices.Equal(got, c.want) {
			t.Errorf("%s: settingsTabs = %v, want %v", c.name, got, c.want)
		}
	}
}

// Sub-pages carry their section's tab: Sealed opens on Search's.
func TestSettingsTabOnSubPages(t *testing.T) {
	for _, sub := range ExtraNavs["Search"].SubPages {
		if sub.Name == "Sealed" && sub.SettingsTab != "search" {
			t.Errorf("Sealed.SettingsTab = %q, want search", sub.SettingsTab)
		}
	}
	for _, sub := range ExtraNavs["Newspaper"].SubPages {
		if sub.Name == "TCG Syp List" && sub.SettingsTab != "news" {
			t.Errorf("Syp.SettingsTab = %q, want news", sub.SettingsTab)
		}
	}
}

// Each tab's cookies belong to the page that opens it, whose path the pane
// carries for settings.js to write them at.
func TestSettingsTabPathsFollowTheNav(t *testing.T) {
	var nav []NavElem
	for _, name := range []string{"Search", "Newspaper", "Sleepers", "Upload", "Global", "Arbit", "Reverse", "Screener"} {
		nav = append(nav, *ExtraNavs[name])
	}
	want := map[string]string{
		"general": "/",
		"search":  "/search",
		"news":    "/newspaper",
		"sleep":   "/sleepers",
		"upload":  "/upload",
		"global":  "/global",
		"arbit":   "/arbit",
		"reverse": "/reverse",
	}
	if got := settingsTabPaths(nav); !maps.Equal(got, want) {
		t.Errorf("settingsTabPaths = %v, want %v", got, want)
	}
}

// A cookie kept at /arbit reaches only requests under /arbit, so the modal
// on /search asks /arbit/settings-values for it. Root cookies stay out, the
// HttpOnly signature and session ones among them.
func TestSettingsValuesAnswersThisPathsCookies(t *testing.T) {
	mux := http.NewServeMux()
	s := newSite()
	for _, nav := range ExtraNavs {
		s.mountNav(mux, nav)
	}
	if _, pattern := mux.Handler(httptest.NewRequest(http.MethodGet, "/screener/settings-values", nil)); pattern == "/screener/settings-values" {
		t.Error("a page without a settings tab serves settings values")
	}

	req := httptest.NewRequest(http.MethodGet,
		"/arbit/settings-values?name=ArbitVendorsList&name=GlobalVendorsList&name=BAN_SESSION&name=BAN_SIG&name=SearchSellersList", nil)
	req.AddCookie(&http.Cookie{Name: "ArbitVendorsList", Value: "CK,SCG,"})
	req.AddCookie(&http.Cookie{Name: "BAN_SESSION", Value: "id"})
	req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: "sig"})
	req.AddCookie(&http.Cookie{Name: "SearchSellersList", Value: "TCG,"})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "private, no-store" {
		t.Errorf("Cache-Control = %q, want private, no-store", cc)
	}
	var got map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"ArbitVendorsList": "CK,SCG,", "GlobalVendorsList": ""}
	if !maps.Equal(got, want) {
		t.Errorf("values = %v, want %v", got, want)
	}
}

// No settings-values route hands a script the signature or the session,
// whichever path it is asked at: their path is the root, which the endpoint
// never answers for.
func TestSettingsValuesNeverAnswerTheLoginCookies(t *testing.T) {
	mux := http.NewServeMux()
	s := newSite()
	for _, nav := range ExtraNavs {
		s.mountNav(mux, nav)
	}
	login := []string{signatureCookie, sessionCookie}
	query := url.Values{"name": login}
	served := 0
	for _, nav := range ExtraNavs {
		if nav.SettingsTab == "" {
			continue
		}
		served++
		req := httptest.NewRequest(http.MethodGet, nav.Link+"/settings-values?"+query.Encode(), nil)
		for _, name := range login {
			req.AddCookie(&http.Cookie{Name: name, Value: "secret"})
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d, want 200", nav.Link, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "secret") {
			t.Errorf("%s/settings-values answered %s", nav.Link, rec.Body.String())
		}
	}
	if served == 0 {
		t.Fatal("no page serves settings values")
	}
}

// grantSig mints a valid signature carrying the named grants, for a reader
// with an email, so gates that check the HMAC (offline mode) see it.
func grantSig(t *testing.T, grants ...string) string {
	t.Helper()
	fields := url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}}
	for _, g := range grants {
		fields.Set(g, "true")
	}
	return signedAs(t, fields, time.Now().Add(time.Hour))
}

// paneTabs reads the rendered panes' tabs, in document order.
func paneTabs(body string) []string {
	re := regexp.MustCompile(`class="settings-pane" role="tabpanel" data-tab="([a-z]+)"`)
	var tabs []string
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		tabs = append(tabs, m[1])
	}
	return tabs
}

func fetchSettingsModal(t *testing.T, sig string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/settings/modal", nil)
	if sig != "" {
		req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
	}
	rec := httptest.NewRecorder()
	testSite.SettingsModal(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "private, no-store" {
		t.Errorf("Cache-Control = %q, want private, no-store", cc)
	}
	return rec.Body.String()
}

// The panes follow the sig the way the navbar does: General alone without
// one when the ACL grants Any nothing, every page's tab with every grant,
// and Global's tab for a reader with Global alone. The stores are emptied,
// so the grids render no rows; the panes and gates are what is checked.
func TestSettingsModalPanesFollowTheSig(t *testing.T) {
	signingEnabled(t, true)
	keepScrapers(t)

	t.Run("unsigned", func(t *testing.T) {
		if len(ACL()["Any"]) > 0 {
			t.Skip("this ACL grants Any some pages; the empty case needs none")
		}
		body := fetchSettingsModal(t, "")
		if got := paneTabs(body); !slices.Equal(got, []string{"general"}) {
			t.Errorf("panes = %v, want [general]", got)
		}
	})

	t.Run("every grant", func(t *testing.T) {
		sig := grantSig(t, "Search", "Upload", "Arbit", "Global", "Reverse",
			"Newspaper", "Sleepers", "SearchOfflineMode", "UploadCustom")
		rows := withFeatureCounter(t)
		body := fetchSettingsModal(t, sig)
		if got := find(rows.rows(), "settings.modal_fetch"); len(got) != 1 {
			t.Errorf("settings.modal_fetch rows = %+v, want one", got)
		}
		want := []string{"general", "search", "sleep", "upload", "global", "arbit", "reverse", "offline"}
		if len(GetNewspaperUUIDs()) > 0 {
			want = []string{"general", "search", "news", "sleep", "upload", "global", "arbit", "reverse", "offline"}
		}
		if got := paneTabs(body); !slices.Equal(got, want) {
			t.Errorf("panes = %v, want %v", got, want)
		}
		ids := []string{
			`data-tab="general" data-path="/"`,
			`id="settings-general-currency"`,
			`data-tab="arbit" data-path="/arbit"`,
			`data-tab="upload" data-path="/upload"`,
			`data-tab="offline" data-path=""`,
			`id="settings-search-listing"`, // unlocked for a signed reader
			`id="opt-customseller"`,        // the custom rule's controls
			`id="opt-customfallback"`,
			`id="opt-customsealedrate"`,
			`id="opt-customsealedfallback"`,
			`id="settings-custom-editions" data-key="UploadCustomEditions"`,
			`id="settings-custom-sealed-editions" data-key="UploadCustomSealedEditions"`,
			`id="custom-editions-picker"`,
			`id="offline-img-editions-picker"`,
			`id="sleep-editions-picker"`,
		}
		// Neither is drawn when the datastore labels no sealed product
		if len(testSite.datastore().kinds) > 0 {
			ids = append(ids, `id="opt-customsealedproduct"`, `id="opt-customsealedkind"`)
		}
		for _, id := range ids {
			if !strings.Contains(body, id) {
				t.Errorf("body lacks %s", id)
			}
		}
	})

	t.Run("global alone", func(t *testing.T) {
		body := fetchSettingsModal(t, grantSig(t, "Global"))
		if got := paneTabs(body); !slices.Equal(got, []string{"general", "global"}) {
			t.Errorf("panes = %v, want [general global]", got)
		}
	})

	t.Run("upload without the custom grant", func(t *testing.T) {
		body := fetchSettingsModal(t, grantSig(t, "Upload"))
		if !strings.Contains(body, "Increase your tier to define a custom buylist") {
			t.Error("body lacks the custom buylist upsell")
		}
		if strings.Contains(body, `id="opt-customseller"`) {
			t.Error("body has the custom buylist controls without the grant")
		}
		if strings.Contains(body, `data-tab="offline"`) {
			t.Error("body has the Offline tab without SearchOfflineMode")
		}
	})

	// Only admins open Arbitrage, so the tabs others share never name it
	t.Run("without arbitrage", func(t *testing.T) {
		store := &salesvelocity.Store{}
		store.Publish(&salesvelocity.Snapshot{})
		setManaPoolVelocityStore(t, store)
		sig := signedAs(t, url.Values{
			"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}, "NewsEnabled": {"3day"},
			"Search": {"true"}, "Upload": {"true"}, "UploadCustom": {"true"}, "Global": {"true"},
			"Newspaper": {"true"}, "Sleepers": {"true"}, "SearchOfflineMode": {"true"},
		}, time.Now().Add(time.Hour))
		body := fetchSettingsModal(t, sig)
		for _, id := range []string{`id="settings-velocity-market"`, `id="opt-customseller"`} {
			if !strings.Contains(body, id) {
				t.Errorf("body lacks %s", id)
			}
		}
		if i := strings.Index(body, "Arbitrage"); i >= 0 {
			t.Errorf("settings name Arbitrage to a reader without it: ...%s...", body[max(0, i-80):min(len(body), i+80)])
		}
	})
}

// The endpoint sits behind noSigning, so a sig this host did not write,
// whatever grants it claims, earns what no sig at all does.
func TestSettingsModalIgnoresAForgedSig(t *testing.T) {
	signingEnabled(t, true)
	keepScrapers(t)
	if len(ACL()["Any"]) > 0 {
		t.Skip("this ACL grants Any some pages; the empty case needs none")
	}
	forged := testSig(map[string]string{
		"Search": "true", "Upload": "true", "UploadCustom": "true", "SearchOfflineMode": "true",
	})
	for name, sig := range map[string]string{"no sig": "", "forged": forged} {
		body := fetchSettingsModal(t, sig)
		if got := paneTabs(body); !slices.Equal(got, []string{"general"}) {
			t.Errorf("%s: panes = %v, want [general]", name, got)
		}
	}
}

// Listing Priority is locked for a reader with no signature at all, which
// the navbar's ACL for Any lets in on production.
func TestSettingsModalDataLocksListingWhenUnsigned(t *testing.T) {
	signingEnabled(t, true)
	req := httptest.NewRequest(http.MethodGet, "/api/settings/modal", nil)
	if v := settingsModalData(testSite, req); !v.ListingLocked {
		t.Error("ListingLocked false for an unsigned request")
	}
	req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: grantSig(t, "Search")})
	if v := settingsModalData(testSite, req); v.ListingLocked {
		t.Error("ListingLocked true for a signed request")
	}
}

// The Listing Priority pills are drawn locked, with no id for settings.js
// to bind, when the reader has no signature, and bound when they have one.
func TestSettingsBodyDrawsListingLocked(t *testing.T) {
	baseName, files := settingsBodyFiles()
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatal(err)
	}
	render := func(locked bool) string {
		var buf bytes.Buffer
		v := settingsModalVars{Tabs: []string{"search"}, TabNames: settingsTabNames, ListingLocked: locked}
		if err := tmpl.ExecuteTemplate(&buf, baseName, v); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	locked, open := render(true), render(false)
	if !strings.Contains(locked, "settings-pills-locked") || strings.Contains(locked, `id="settings-search-listing"`) {
		t.Error("an unsigned reader's pills are not drawn locked")
	}
	if strings.Contains(open, "settings-pills-locked") || !strings.Contains(open, `id="settings-search-listing"`) {
		t.Error("a signed reader's pills are not bound to the cookie")
	}
}

func TestSettingsBodyDrawsStoreFactors(t *testing.T) {
	baseName, files := settingsBodyFiles()
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	v := settingsModalVars{
		Tabs: []string{"search"}, TabNames: settingsTabNames,
		SellerKeys: []string{"CK", "TCG"}, VendorKeys: []string{"CK"},
		StoreFactorOptions: storeFactorOptions(currentPrices(), []string{"CK", "TCG"}, []string{"CK"}),
	}
	if err := tmpl.ExecuteTemplate(&buf, baseName, v); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, `id="settings-store-factors"`) {
		t.Fatal("no store adjustments container")
	}
	if !strings.Contains(out, `&#34;k&#34;:&#34;CK&#34;`) && !strings.Contains(out, `"k":"CK"`) && !strings.Contains(out, `&quot;k&quot;:&quot;CK&quot;`) {
		t.Errorf("data-stores does not carry CK:\n%s", out)
	}
}

// The vendor grids split singles from sealed by the modal's data, and the
// arbitrage tabs, which reach the grid through a dict, are handed it too.
func TestSettingsModalSplitsSealedVendors(t *testing.T) {
	signingEnabled(t, true)
	withPrices(t, nil, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Name: "Singles Vendor", Shorthand: "ZZSINGLES"}),
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Name: "Sealed Vendor", Shorthand: "ZZSEALED", SealedMode: true}),
	})
	body := fetchSettingsModal(t, grantSig(t, "Search", "Arbit"))
	for _, grid := range []string{"settings-search-vendors", "settings-arbit-vendors"} {
		for _, tc := range []struct{ section, in, out string }{
			{"singles", "ZZSINGLES", "ZZSEALED"},
			{"sealed", "ZZSEALED", "ZZSINGLES"},
		} {
			cells := gridCells(body, grid+"-"+tc.section)
			if !strings.Contains(cells, `name="`+tc.in+`"`) || strings.Contains(cells, `name="`+tc.out+`"`) {
				t.Errorf("%s-%s lists:\n%s\nwant %s and not %s", grid, tc.section, cells, tc.in, tc.out)
			}
		}
	}
}

// The seller grids list the sellers of slabs under a Graded heading, apart
// from the raw and sealed stores, whatever the raw ones are called.
func TestSettingsModalSplitsGradedSellers(t *testing.T) {
	signingEnabled(t, true)
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Slab Shop", Shorthand: "ZZSLAB", GradedMode: true}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Raw Shop", Shorthand: "ZZRAW"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Graded Goods", Shorthand: "ZZGOODS"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Box Shop", Shorthand: "ZZBOX", SealedMode: true}),
	}, nil)
	body := fetchSettingsModal(t, grantSig(t, "Search", "Reverse"))
	for _, grid := range []string{"settings-search-sellers", "settings-reverse-vendors"} {
		for section, in := range map[string][]string{"singles": {"ZZRAW", "ZZGOODS"}, "sealed": {"ZZBOX"}, "graded": {"ZZSLAB"}} {
			cells := gridCells(body, grid+"-"+section)
			for _, key := range []string{"ZZRAW", "ZZGOODS", "ZZBOX", "ZZSLAB"} {
				if strings.Contains(cells, `name="`+key+`"`) != slices.Contains(in, key) {
					t.Errorf("%s-%s lists:\n%s\nwant %v alone", grid, section, cells, in)
				}
			}
		}
	}
	if strings.Count(body, ">Graded</h5>") != 2 {
		t.Errorf("want a Graded heading on each tab, have %d", strings.Count(body, ">Graded</h5>"))
	}

	// The Graded page's own list, a section of its own, has the slabs alone.
	cells := gridCells(body, "settings-graded-sellers-graded")
	if !strings.Contains(cells, `name="ZZSLAB"`) || strings.Contains(cells, `name="ZZRAW"`) {
		t.Errorf("the Graded page's grid lists:\n%s\nwant ZZSLAB alone", cells)
	}
	if !strings.Contains(body, `id="settings-graded-sellers-graded" data-skip-cookie="SearchGradedSellersList"`) {
		t.Error("the Graded page's grid does not keep SearchGradedSellersList")
	}
}

// The upload tiebreak's custom order offers the sealed stores beside the
// singles ones, and the custom buylist to a reader who may define one.
func TestSettingsModalTieOrderListsSealedStores(t *testing.T) {
	signingEnabled(t, true)
	store := func(shorthand string, sealed bool) mtgban.ScraperInfo {
		return mtgban.ScraperInfo{Name: shorthand + " Store", Shorthand: shorthand, SealedMode: sealed}
	}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, store("ZZSHOPSEALED", true)),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, store("ZZBUY", false)),
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, store("ZZBUYSEALED", true)),
	})
	for _, tc := range []struct {
		grants []string
		custom bool
	}{
		{[]string{"Upload"}, false},
		{[]string{"Upload", "UploadCustom"}, true},
	} {
		body := fetchSettingsModal(t, grantSig(t, tc.grants...))
		at := strings.Index(body, `id="opt-tieorder"`)
		if at < 0 {
			t.Fatalf("%v: no custom order in the upload tab", tc.grants)
		}
		order := body[at:]
		order = order[:strings.Index(order, "</section>")]
		for _, shorthand := range []string{"ZZBUY", "ZZBUYSEALED", "ZZSHOPSEALED"} {
			if !strings.Contains(order, `<option value="`+shorthand+`">`) {
				t.Errorf("%v: the custom order lists no %s", tc.grants, shorthand)
			}
		}
		if !strings.Contains(order, `<option value="ZZBUYSEALED">ZZBUYSEALED Store (Sealed)</option>`) {
			t.Errorf("%v: the custom order does not name ZZBUYSEALED sealed", tc.grants)
		}
		if strings.Contains(order, `<option value="CUSTOM">`) != tc.custom {
			t.Errorf("%v: the custom order lists the custom buylist: %v, want %v", tc.grants, !tc.custom, tc.custom)
		}
	}
}

// gridCells is the body of the settings grid with this id, or "".
func gridCells(body, id string) string {
	re := regexp.MustCompile(`(?s)<div class="settings-grid" id="` + regexp.QuoteMeta(id) + `"[^>]*>(.*?)</div>`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

// The search tab's store-factor editor gets its stores from the modal's
// data, filled from the snapshot the handler read, not from a template func.
func TestSettingsModalCarriesStoreFactorOptions(t *testing.T) {
	signingEnabled(t, true)
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: "Factor Shop", Shorthand: "ZZFACT"}),
	}, nil)
	body := fetchSettingsModal(t, grantSig(t, "Search"))
	if !strings.Contains(body, `id="settings-store-factors" data-stores="`) {
		t.Fatal("no store adjustments container")
	}
	for _, quoted := range []string{`"k":"ZZFACT"`, `&#34;k&#34;:&#34;ZZFACT&#34;`, `&quot;k&quot;:&quot;ZZFACT&quot;`} {
		if strings.Contains(body, quoted) {
			return
		}
	}
	t.Errorf("data-stores does not carry ZZFACT:\n%s", gridCells(body, "settings-store-factors"))
}

// The custom buylist editors, singles and sealed, each carry the reader's
// rule allowance, and a tier of one rule gets no Add rule button on either.
func TestSettingsBodyDrawsCustomRulesMax(t *testing.T) {
	baseName, files := settingsBodyFiles()
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatal(err)
	}
	render := func(allowed int) string {
		var buf bytes.Buffer
		v := settingsModalVars{Tabs: []string{"general"}, TabNames: settingsTabNames, CanUploadCustom: true, UploadCustomRulesMax: allowed}
		err := tmpl.ExecuteTemplate(&buf, baseName, v)
		if err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	one, five := render(1), render(5)
	if strings.Count(one, `data-max="1"`) != 2 || strings.Contains(one, `class="settings-btn custom-rules-add"`) {
		t.Error("a tier of one rule is offered more")
	}
	if strings.Contains(five, `data-field="product"`) || strings.Contains(five, "data-kinds") {
		t.Error("a game with no labels on its products is offered them")
	}
	if strings.Count(five, `data-max="5"`) != 2 || strings.Count(five, `class="settings-btn custom-rules-add"`) != 2 {
		t.Error("a tier of five rules has no Add rule for each kind")
	}
}

// A reader's cookie vendors join the blocklist for their own request, never
// the spare capacity of the config's API-only list it starts from, the same
// slots every other request appends into.
func TestArbitBlocksCookieVendorsPerRequest(t *testing.T) {
	// DevMode so render reads templates from disk
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Arbitrage"] == nil {
		LogPages["Arbitrage"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Arbitrage") })
	}
	seedReverseScrapers(t, "card-a")
	prev := Config().Stores.APIOnlyStores
	t.Cleanup(func() { Config().Stores.APIOnlyStores = prev })
	Config().Stores.APIOnlyStores = append(make([]string, 0, 4), "APIONLY")
	array := Config().Stores.APIOnlyStores[:cap(Config().Stores.APIOnlyStores)]

	// The /reverse menu lists every vendor the blocklist lets through
	reverseMenu := func(cookie string) string {
		req := httptest.NewRequest(http.MethodGet, "/reverse", nil)
		req.AddCookie(&http.Cookie{Name: "ReverseVendorsList", Value: cookie})
		rec := httptest.NewRecorder()
		testSite.Reverse(rec, req)
		return rec.Body.String()
	}
	const entry = `<span class="store-name">Reverse Buyer</span>`
	if !strings.Contains(reverseMenu(""), entry) {
		t.Fatal("the menu does not list the vendor to begin with")
	}
	if strings.Contains(reverseMenu("REVBUY"), entry) {
		t.Error("the cookie's vendor is still in the menu")
	}
	if !slices.Equal(array, []string{"APIONLY", "", "", ""}) {
		t.Errorf("a request wrote its vendors into the config's API-only list: %q", array)
	}
}

// A store only the price API serves is on none of the arbitrage pages, as
// a source or as a table, nor in their settings grids, nor in the palette.
func TestAPIOnlyStoresStayOffArbitrage(t *testing.T) {
	skipWithoutDatastore(t)
	cardID := backend().GetUUIDs()[0]
	// DevMode so render reads templates from disk, and opens every source
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	for _, name := range []string{"Arbitrage", "Global"} {
		if LogPages[name] == nil {
			LogPages[name] = log.New(io.Discard, "", 0)
			t.Cleanup(func() { delete(LogPages, name) })
		}
	}

	stock := func(price float64) mtgban.InventoryRecord {
		inv := mtgban.InventoryRecord{}
		inv.Add(cardID, &mtgban.InventoryEntry{Conditions: "NM", Price: price, Quantity: 2, URL: "u"})
		return inv
	}
	buys := func(price float64) mtgban.BuylistRecord {
		bl := mtgban.BuylistRecord{}
		bl.Add(cardID, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: price, Quantity: 2, URL: "u"})
		return bl
	}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(stock(10), mtgban.ScraperInfo{Name: "Reverse Shop", Shorthand: "REVSHOP"}),
		mtgban.NewSellerFromInventory(stock(40), mtgban.ScraperInfo{Name: "Probe Shop", Shorthand: "PROBESHOP"}),
		mtgban.NewSellerFromInventory(stock(40), mtgban.ScraperInfo{Name: "API Shop", Shorthand: "APISHOP"}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(buys(100), mtgban.ScraperInfo{Name: "Reverse Buyer", Shorthand: "REVBUY"}),
		mtgban.NewVendorFromBuylist(buys(110), mtgban.ScraperInfo{Name: "API Buyer", Shorthand: "APIBUY"}),
	})
	withConfigCopy(t)
	Config().Stores.APIOnlyStores = []string{"APISHOP", "APIBUY"}
	Config().Stores.GlobalAllowList = []string{"REVSHOP", "APISHOP"}
	Config().Stores.GlobalProbeList = []string{"PROBESHOP", "APISHOP"}

	for _, page := range []struct {
		target    string
		serve     func(http.ResponseWriter, *http.Request)
		want, not string
	}{
		{"/arbit", testSite.Arbit, "Reverse Shop", "API Shop"},
		{"/arbit?source=REVSHOP", testSite.Arbit, "Reverse Buyer", "API Buyer"},
		{"/arbit?source=APISHOP", testSite.Arbit, "Unknown APISHOP", "API Buyer"},
		{"/reverse", testSite.Reverse, "Reverse Buyer", "API Buyer"},
		{"/reverse?source=REVBUY", testSite.Reverse, "Reverse Shop", "API Shop"},
		{"/global", testSite.Global, "Reverse Shop", "API Shop"},
		{"/global?source=REVSHOP&legit=0", testSite.Global, "Probe Shop", "API Shop"},
	} {
		rec := httptest.NewRecorder()
		page.serve(rec, httptest.NewRequest(http.MethodGet, page.target, nil))
		body := rec.Body.String()
		if !strings.Contains(body, page.want) {
			t.Errorf("%s: %q is missing", page.target, page.want)
		}
		if strings.Contains(body, page.not) {
			t.Errorf("%s: the API-only %q is shown", page.target, page.not)
		}
	}

	for name, c := range map[string]struct{ got, want []string }{
		"arbit grid":   {arbitVendorKeys(currentPrices(), arbitBlockedVendors(""), false), []string{"REVBUY"}},
		"reverse grid": {arbitVendorKeys(currentPrices(), arbitBlockedVendors(""), true), []string{"PROBESHOP", "REVSHOP"}},
		"global grid":  {globalVendorKeys(currentPrices(), globalProbeBlocklist(currentPrices())), []string{"PROBESHOP"}},
		"global probe": {globalProbeBlocklist(currentPrices()), []string{"REVSHOP", "APISHOP"}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s = %v, want %v", name, c.got, c.want)
		}
	}

	rec := httptest.NewRecorder()
	testSite.palette.Stores(rec, httptest.NewRequest(http.MethodGet, "/api/palette/stores.json", nil))
	if !strings.Contains(rec.Body.String(), "REVSHOP") || strings.Contains(rec.Body.String(), "APISHOP") || strings.Contains(rec.Body.String(), "APIBUY") {
		t.Errorf("the palette lists %s", rec.Body.String())
	}
}
