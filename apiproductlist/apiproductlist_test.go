package apiproductlist

import (
	"slices"
	"strings"
	"testing"
)

// wantPackage is what the golden test pins of one package.
type wantPackage struct {
	key            string
	monthly        int64
	scope          string
	includedStores int
	modes          []string
	lookback       int
	caveats        []string
}

// checkPackage reports each field of p that differs from want, by name.
func checkPackage(t *testing.T, p Package, want wantPackage) {
	t.Helper()
	if p.Key != want.key {
		t.Errorf("%s: key %q want %q", want.key, p.Key, want.key)
	}
	if p.Monthly != want.monthly {
		t.Errorf("%s: monthly %d want %d", want.key, p.Monthly, want.monthly)
	}
	if p.StoreScope != want.scope {
		t.Errorf("%s: scope %q want %q", want.key, p.StoreScope, want.scope)
	}
	if p.IncludedStores != want.includedStores {
		t.Errorf("%s: included stores %d want %d", want.key, p.IncludedStores, want.includedStores)
	}
	if !slices.Equal(p.Modes, want.modes) {
		t.Errorf("%s: modes %v want %v", want.key, p.Modes, want.modes)
	}
	if p.LookbackDays != want.lookback {
		t.Errorf("%s: lookback %d want %d", want.key, p.LookbackDays, want.lookback)
	}
	if !slices.Equal(p.Caveats, want.caveats) {
		t.Errorf("%s: caveats %v want %v", want.key, p.Caveats, want.caveats)
	}
}

func TestEmbeddedListMatchesIssue230(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Currency != "usd" {
		t.Errorf("currency %q", c.Currency)
	}
	// The 500 tier is BASE_ACCESS per issue 230; the 800 tier adds sealed and
	// every region; history is its own package, with a lookback and no stores.
	want := []wantPackage{
		{"starter", 19900, StoreScopeExplicit, 1, []string{"retail", "buylist", "graded"}, 0, []string{"No Sealed or EV data"}},
		{"all_stores", 49900, StoreScopeBase, 0, []string{"retail", "buylist", "graded"}, 0, []string{"No Sealed or EV data"}},
		{"all_data", 79900, StoreScopeAll, 0, []string{"retail", "buylist", "sealed", "graded", "newspaper"}, 0, nil},
		{"history", 30000, "", 0, []string{"history"}, 365, nil},
	}
	if len(c.Packages) != len(want) {
		t.Fatalf("%d packages, want %d: %+v", len(c.Packages), len(want), c.Packages)
	}
	for i, w := range want {
		checkPackage(t, c.Packages[i], w)
	}
	if !c.Packages[3].IsHistory() || c.Packages[2].IsHistory() {
		t.Error("IsHistory is not the history package alone")
	}
	// The negatives moved to caveats, which the cards draw as crosses.
	for _, p := range c.Packages {
		for _, b := range p.Bullets {
			if strings.HasPrefix(b, "No ") {
				t.Errorf("%s: bullet %q is a negative, which belongs in caveats", p.Key, b)
			}
		}
	}
	// The newspaper is bought once for its mode, and All Access includes it.
	wantAddons := []Addon{
		{Key: "extra_store", Monthly: 5000, FirstMonthly: 15000, AppliesTo: []string{"starter"}},
		{Key: "extra_game", Monthly: 10000, FirstMonthly: 25000, AppliesTo: []string{"starter", "all_stores", "all_data", "history"}},
		{Key: "newspaper", Monthly: 20000, AppliesTo: []string{"starter", "all_stores"}, GrantsMode: ModeNewspaper},
	}
	if len(c.Addons) != len(wantAddons) {
		t.Fatalf("%d addons, want %d: %+v", len(c.Addons), len(wantAddons), c.Addons)
	}
	for i, w := range wantAddons {
		a := c.Addons[i]
		if a.Key != w.Key || a.Monthly != w.Monthly || a.FirstMonthly != w.FirstMonthly || !slices.Equal(a.AppliesTo, w.AppliesTo) || a.GrantsMode != w.GrantsMode {
			t.Errorf("addon %d: %+v, want %+v", i, a, w)
		}
	}
	for key, want := range map[string]bool{"extra_store": true, "extra_game": true, "newspaper": false} {
		if a, _ := c.Addon(key); a.Stepped() != want {
			t.Errorf("%s Stepped() = %v, want %v", key, a.Stepped(), want)
		}
	}
	// Every package takes an extra game, so a new one cannot be left out.
	if addon, ok := c.Addon("extra_game"); ok {
		for _, p := range c.Packages {
			if !slices.Contains(addon.AppliesTo, p.Key) {
				t.Errorf("extra_game does not apply to %q", p.Key)
			}
		}
	} else {
		t.Error("no extra_game add-on")
	}
	if a, _ := c.Addon("newspaper"); a.Name != "Newspaper reports" {
		t.Errorf("newspaper add-on name %q", a.Name)
	}
	if len(c.Intervals) != 2 || !c.Intervals[0].Public || c.Intervals[1].Public || c.Intervals[1].Count != 3 {
		t.Errorf("intervals %+v", c.Intervals)
	}
	if c.IncludedGames != 1 {
		t.Errorf("included games %v", c.IncludedGames)
	}
	if p, _ := c.Package("starter"); p.BundledStore != "TCG" {
		t.Errorf("starter bundles %q", p.BundledStore)
	}
	if !c.Bundles("tcg") || !c.Bundles("TCG") || c.Bundles("ck") {
		t.Error("Bundles does not answer for the TCG family alone")
	}
}

func TestMustLoadDoesNotPanic(t *testing.T) {
	if MustLoad() == nil {
		t.Fatal("nil list")
	}
}

const minimal = `{
  "currency": "usd",
  "packages": [{"key": "p", "name": "P", "monthly": 100, "store_scope": "ALL_ACCESS", "modes": ["retail"], "icon": "globe", "subtitle": "S", "bullets": ["B"]}],
  "addons": [],
  "intervals": [{"key": "monthly", "interval": "month", "count": 1, "public": true}],
  "included_games": 1
}`

// explicit is minimal with a store-picking package, which needs a bundled store.
const explicit = `{
  "currency": "usd",
  "packages": [{"key": "p", "name": "P", "monthly": 100, "store_scope": "explicit", "included_stores": 1, "bundled_store": "TCG", "modes": ["retail"], "icon": "globe", "subtitle": "S", "bullets": ["B"]}],
  "addons": [],
  "intervals": [{"key": "monthly", "interval": "month", "count": 1, "public": true}],
  "included_games": 1
}`

const history = `{
  "currency": "usd",
  "packages": [{"key": "h", "name": "H", "monthly": 100, "store_scope": "", "modes": ["history"], "lookback_days": 365, "icon": "history", "subtitle": "S", "bullets": ["B"]}],
  "addons": [],
  "intervals": [{"key": "monthly", "interval": "month", "count": 1, "public": true}],
  "included_games": 1
}`

// modeAddon is minimal with an add-on bought once for a mode.
const modeAddon = `{
  "currency": "usd",
  "packages": [{"key": "p", "name": "P", "monthly": 100, "store_scope": "ALL_ACCESS", "modes": ["retail"], "icon": "globe", "subtitle": "S", "bullets": ["B"]}],
  "addons": [{"key": "news", "name": "News", "monthly": 100, "applies_to": ["p"], "grants_mode": "newspaper"}],
  "intervals": [{"key": "monthly", "interval": "month", "count": 1, "public": true}],
  "included_games": 1
}`

func TestParseMinimal(t *testing.T) {
	for _, doc := range []string{minimal, explicit, history, modeAddon} {
		c, err := Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		if c.Packages[0].Caveats != nil {
			t.Errorf("caveats %v, want nil", c.Packages[0].Caveats)
		}
	}
	c, err := Parse([]byte(rep(minimal, `"bullets": ["B"]`, `"bullets": ["B"], "caveats": ["C"]`)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Packages[0].Caveats, []string{"C"}) {
		t.Errorf("caveats %v, want [C]", c.Packages[0].Caveats)
	}
}

func TestAddonAmount(t *testing.T) {
	monthly := Interval{Key: "monthly", Interval: "month", Count: 1}
	quarterly := Interval{Key: "quarterly", Interval: "month", Count: 3}
	stepped := Addon{Key: "x", Monthly: 5000, FirstMonthly: 15000}
	flat := Addon{Key: "x", Monthly: 5000}
	cases := []struct {
		name string
		a    Addon
		iv   Interval
		want [4]int64
	}{
		{"stepped monthly", stepped, monthly, [4]int64{0, 15000, 20000, 25000}},
		{"stepped quarterly", stepped, quarterly, [4]int64{0, 45000, 60000, 75000}},
		{"flat monthly", flat, monthly, [4]int64{0, 5000, 10000, 15000}},
	}
	for _, c := range cases {
		for qty, want := range c.want {
			got, err := c.a.Amount(c.iv, int64(qty))
			if err != nil || got != want {
				t.Errorf("%s qty %d: got %d %v want %d", c.name, qty, got, err, want)
			}
		}
	}
	if got, err := stepped.Amount(monthly, -2); err != nil || got != 0 {
		t.Errorf("negative qty: got %d %v", got, err)
	}
	if _, err := stepped.Amount(Interval{Key: "y", Interval: "year", Count: 1}, 1); err == nil {
		t.Error("unsupported unit: want an error")
	}
	if !stepped.Stepped() || flat.Stepped() {
		t.Error("Stepped is not true only with a first amount")
	}
}

// rep is strings.Replace of the first occurrence, for readable table rows.
func rep(doc, old, with string) string {
	return strings.Replace(doc, old, with, 1)
}

func TestValidateRejects(t *testing.T) {
	const pkg = `"packages": [{"key": "p", "name": "P", "monthly": 100, "store_scope": "ALL_ACCESS", "modes": ["retail"], "icon": "globe", "subtitle": "S", "bullets": ["B"]}]`
	const ivs = `"intervals": [{"key": "monthly", "interval": "month", "count": 1, "public": true}]`
	cases := []struct {
		name string
		json string
		want string
	}{
		{"no currency", rep(minimal, `"usd"`, `""`), "currency must be one of [usd]"},
		{"unsupported currency", rep(minimal, `"usd"`, `"eur"`), "currency must be one of [usd]"},
		{"no packages", rep(minimal, pkg, `"packages": []`), "at least one package is required"},
		{"bad key", rep(minimal, `"key": "p"`, `"key": "P-1"`), `key "P-1" must match`},
		{"package key taken by an interval", rep(minimal, `"key": "p"`, `"key": "monthly"`), `duplicate key "monthly"`},
		{"empty package name", rep(minimal, `"name": "P"`, `"name": ""`), "package p: name is empty"},
		{"no icon", rep(minimal, `, "icon": "globe"`, ``), "package p: icon is empty"},
		{"no subtitle", rep(minimal, `, "subtitle": "S"`, ``), "package p: subtitle is empty"},
		{"no bullets", rep(minimal, `"bullets": ["B"]`, `"bullets": []`), "package p: at least one bullet is required"},
		{"zero amount", rep(minimal, `"monthly": 100`, `"monthly": 0`), "package p: monthly must be positive"},
		{"negative amount", rep(minimal, `"monthly": 100`, `"monthly": -5`), "package p: monthly must be positive"},
		{"unknown scope", rep(minimal, `"ALL_ACCESS"`, `"DEV_ACCESS"`), "package p: store_scope must be one of"},
		{"explicit without stores", rep(minimal, `"store_scope": "ALL_ACCESS"`, `"store_scope": "explicit"`), "included_stores must be at least 1"},
		{"preset with stores", rep(minimal, `"store_scope": "ALL_ACCESS"`, `"store_scope": "ALL_ACCESS", "included_stores": 1`), "included_stores applies to an explicit scope only"},
		{"bad mode", rep(minimal, `["retail"]`, `["all"]`), `package p modes: "all" must be one of`},
		{"duplicate mode", rep(minimal, `["retail"]`, `["retail", "retail"]`), `package p modes: duplicate "retail"`},
		{"modes out of order", rep(minimal, `["retail"]`, `["buylist", "retail"]`), "package p modes: must be listed in the order"},
		{"no modes", rep(minimal, `["retail"]`, `[]`), "package p modes is empty"},
		{"addon empty name", rep(minimal, `"addons": []`, `"addons": [{"key": "x", "name": "", "monthly": 1, "applies_to": ["p"]}]`), "addon x: name is empty"},
		{"addon zero amount", rep(minimal, `"addons": []`, `"addons": [{"key": "x", "name": "X", "monthly": 0, "applies_to": ["p"]}]`), "addon x: monthly must be positive"},
		{"addon unknown package", rep(minimal, `"addons": []`, `"addons": [{"key": "x", "name": "X", "monthly": 1, "applies_to": ["nope"]}]`), `addon x applies_to: "nope" must be a known package`},
		{"addon no packages", rep(minimal, `"addons": []`, `"addons": [{"key": "x", "name": "X", "monthly": 1, "applies_to": []}]`), "addon x applies_to is empty"},
		{"addon duplicate package", rep(minimal, `"addons": []`, `"addons": [{"key": "x", "name": "X", "monthly": 1, "applies_to": ["p", "p"]}]`), `addon x applies_to: duplicate "p"`},
		{"duplicate key across kinds", rep(minimal, `"addons": []`, `"addons": [{"key": "p", "name": "X", "monthly": 1, "applies_to": ["p"]}]`), `duplicate key "p"`},
		{"no intervals", rep(minimal, ivs, `"intervals": []`), "at least one interval is required"},
		{"no public interval", rep(minimal, `"public": true`, `"public": false`), "at least one interval must be public"},
		{"bad interval unit", rep(minimal, `"interval": "month"`, `"interval": "fortnight"`), "interval monthly: interval must be one of [month]"},
		{"week interval", rep(minimal, `"interval": "month"`, `"interval": "week"`), "interval monthly: interval must be one of [month]"},
		{"year interval", rep(minimal, `"interval": "month"`, `"interval": "year"`), "interval monthly: interval must be one of [month]"},
		{"zero count", rep(minimal, `"count": 1`, `"count": 0`), "interval monthly: count must be at least 1"},
		{"zero included games", rep(minimal, `"included_games": 1`, `"included_games": 0`), "included_games must be at least 1"},
		{"explicit without bundled store", rep(explicit, `"bundled_store": "TCG", `, ``), `package p: bundled_store "" must be a Family code`},
		{"lowercase bundled store", rep(explicit, `"TCG"`, `"tcg"`), `package p: bundled_store "tcg" must be a Family code`},
		{"bundled store with underscore", rep(explicit, `"TCG"`, `"TCG_INDEX"`), `package p: bundled_store "TCG_INDEX" must be a Family code`},
		{"bundled store on a preset", rep(minimal, `"store_scope": "ALL_ACCESS"`, `"store_scope": "ALL_ACCESS", "bundled_store": "TCG"`), "package p: bundled_store applies to an explicit scope only"},
		{"bundled store on history", rep(history, `"store_scope": ""`, `"store_scope": "", "bundled_store": "TCG"`), "package h: bundled_store applies to an explicit scope only"},
		{"history with a scope", rep(minimal, `"store_scope": "ALL_ACCESS", "modes": ["retail"]`, `"store_scope": "ALL_ACCESS", "modes": ["history"], "lookback_days": 30`), "package p: a history package has no store_scope"},
		{"history with stores", rep(minimal, `"store_scope": "ALL_ACCESS", "modes": ["retail"]`, `"store_scope": "", "included_stores": 1, "modes": ["history"], "lookback_days": 30`), "package p: included_stores applies to an explicit scope only"},
		{"history without lookback", rep(minimal, `"store_scope": "ALL_ACCESS", "modes": ["retail"]`, `"store_scope": "", "modes": ["history"]`), "package p: lookback_days must be at least 1"},
		{"history beside prices", rep(minimal, `"store_scope": "ALL_ACCESS", "modes": ["retail"]`, `"store_scope": "ALL_ACCESS", "modes": ["retail", "history"], "lookback_days": 30`), "package p: history is a package of its own"},
		{"lookback on a price package", rep(minimal, `"modes": ["retail"]`, `"modes": ["retail"], "lookback_days": 30`), "package p: lookback_days applies to a history package only"},
		{"price package without a scope", rep(minimal, `"store_scope": "ALL_ACCESS"`, `"store_scope": ""`), "package p: store_scope must be one of"},
		{"blank caveat", rep(minimal, `"bullets": ["B"]`, `"bullets": ["B"], "caveats": [" "]`), "package p: caveat 1 is empty"},
		{"mode addon on a package granting its mode", rep(modeAddon, `"modes": ["retail"]`, `"modes": ["retail", "newspaper"]`), "addon news: applies to p, which already grants newspaper"},
		{"negative first_monthly", rep(explicit, `"addons": []`, `"addons": [{"key": "extra_store", "name": "X", "monthly": 15000, "first_monthly": -1, "applies_to": ["p"]}]`), "addon extra_store: first_monthly must not be negative"},
		{"first_monthly on a mode addon", rep(modeAddon, `"grants_mode": "newspaper"`, `"grants_mode": "newspaper", "first_monthly": 100`), "addon news: first_monthly applies to a counted add-on only"},
		{"addon grants an unknown mode", rep(modeAddon, `"grants_mode": "newspaper"`, `"grants_mode": "news"`), `addon news: grants_mode "news" must be one of`},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.json))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err %v, want containing %q", c.name, err, c.want)
		}
	}
}

func TestValidateRejectsLookupKeyCollision(t *testing.T) {
	c := ProductList{
		Currency: "usd",
		Packages: []Package{
			{Key: "a_b", Name: "A B", Monthly: 100, StoreScope: StoreScopeAll, Modes: []string{"retail"}, Icon: "globe", Subtitle: "S", Bullets: []string{"B"}},
			{Key: "a", Name: "A", Monthly: 100, StoreScope: StoreScopeAll, Modes: []string{"retail"}, Icon: "globe", Subtitle: "S", Bullets: []string{"B"}},
		},
		Intervals: []Interval{
			{Key: "monthly", Interval: "month", Count: 1, Public: true},
			{Key: "b_monthly", Interval: "month", Count: 1},
		},
		IncludedGames: 1,
	}
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), `lookup key "a_b_monthly" is produced by more than one`) {
		t.Errorf("collision: %v", err)
	}
}

func TestParseRejectsMalformedJSON(t *testing.T) {
	if _, err := Parse([]byte("{")); err == nil {
		t.Error("expected error")
	}
}

func TestLookups(t *testing.T) {
	c := MustLoad()
	if p, ok := c.Package("all_data"); !ok || p.Monthly != 79900 {
		t.Errorf("package lookup %+v %v", p, ok)
	}
	if _, ok := c.Package("nope"); ok {
		t.Error("unknown package found")
	}
	if a, ok := c.Addon("extra_game"); !ok || !a.Applies("all_stores") || a.Applies("nope") {
		t.Errorf("addon lookup %+v %v", a, ok)
	}
	if a, _ := c.Addon("extra_store"); a.Applies("all_data") {
		t.Error("extra_store applies to all_data")
	}
	if _, ok := c.Addon("nope"); ok {
		t.Error("unknown addon found")
	}
	if iv, ok := c.Interval("quarterly"); !ok || iv.Count != 3 || iv.Public {
		t.Errorf("interval lookup %+v %v", iv, ok)
	}
	if _, ok := c.Interval("nope"); ok {
		t.Error("unknown interval found")
	}
	if pub := c.PublicIntervals(); len(pub) != 1 || pub[0].Key != "monthly" {
		t.Errorf("public intervals %+v", pub)
	}
}

func TestLookupKey(t *testing.T) {
	if got := LookupKey("starter", "monthly"); got != "starter_monthly" {
		t.Errorf("got %q", got)
	}
	if got := LookupKey("extra_game", "quarterly"); got != "extra_game_quarterly" {
		t.Errorf("got %q", got)
	}
}

func TestIntervalAmount(t *testing.T) {
	cases := []struct {
		iv      Interval
		monthly int64
		want    int64
	}{
		{Interval{Interval: "month", Count: 1}, 20000, 20000},
		{Interval{Interval: "month", Count: 3}, 20000, 60000},
	}
	for _, c := range cases {
		got, err := c.iv.Amount(c.monthly)
		if err != nil || got != c.want {
			t.Errorf("%+v: got %d %v want %d", c.iv, got, err, c.want)
		}
	}
	for _, unit := range []string{"year", "week", ""} {
		if got, err := (Interval{Key: "x", Interval: unit, Count: 1}).Amount(20000); err == nil || got != 0 {
			t.Errorf("%q: got %d %v, want an error", unit, got, err)
		}
	}
}
