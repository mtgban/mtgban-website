package main

import (
	"cmp"
	"encoding/json"
	"html/template"
	"log"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/apiproductlist"
	"github.com/mtgban/mtgban-website/internal/siteorigin"
)

// apiProducts is the embedded price list, validated by its own package tests.
var apiProducts = apiproductlist.MustLoad()

// APIPlansVars is what api-plans.html renders beyond the shared PageVars.
type APIPlansVars struct {
	Products   *apiproductlist.ProductList
	GatewayURL string
	// Cards is the packages in podium order; TopCard is the one on the podium step.
	Cards   []apiproductlist.Package
	TopCard string
	// HistoryCards are the history packages, shown after the podium once the flag is set.
	HistoryCards []apiproductlist.Package
	// Default is the package checked on arrival: the top card, so the fullest
	// package is what the page opens on.
	Default        apiproductlist.Package
	DefaultPackage string
	// DefaultExplicit is true when the package on arrival lets the reader pick stores.
	DefaultExplicit bool
	// DefaultScope is the default package's store scope; DefaultSealed is set when it grants sealed.
	DefaultScope  string
	DefaultSealed bool
	// ExtraGameMonthly is the add-on price for a game past the included count, in cents.
	ExtraGameMonthly int64
	// ExtraStoreMonthly is the add-on price for a store past the included count, in cents.
	ExtraStoreMonthly int64
	// ExtraGameFirst and ExtraStoreFirst are the first unit's price when it differs, else 0.
	ExtraGameFirst, ExtraStoreFirst int64
	Games                           []APIPlanGame
	ReturnTo                        string
	Invite                          string
	// Change is set when the account page sent the reader here to change a plan
	Change bool
	// Email is the signed-in reader, empty for anonymous
	Email    string
	CanTrial bool
	// HandoffOn is true when this site can send this reader through the gateway handoff.
	HandoffOn bool
	// Stores are the selectable families this site serves, sorted by name.
	Stores []StoreFamily
	// ImpliedStores are the families every explicit package includes.
	ImpliedStores []StoreFamily
	// SealedStores are the families selling sealed product, the implied one first.
	SealedStores []StoreFamily
	// WantedStores are the family keys a change request names, checked on arrival.
	WantedStores []string
	// PaidStores are keys a change request names that this site no longer offers.
	PaidStores []string
	// ModeAddons are the add-ons that grant a mode, listed once the flag is set.
	ModeAddons []apiproductlist.Addon
	// ShowNewspaperAddon names the newspaper among a package's bullets when its modes grant it.
	ShowNewspaperAddon bool

	// TrialDays must match the gateway's trial_days config.
	TrialDays int
}

// StoreFamily is the config keys sharing a prefix and the shorthands of them this site serves.
type StoreFamily struct {
	Key        string   `json:"key"`
	Name       string   `json:"name"`
	Shorthands []string `json:"shorthands"`
	// Base is true when Base Access covers at least one of the family's scrapers.
	Base bool `json:"base"`
}

// APIPlanGame is one game checkbox in the configurator.
type APIPlanGame struct {
	Key     matcher.Game
	Name    string
	Checked bool
}

// APIPlans renders the public pricing page and configurator, and serves the
// handoff sub-pages that hang off it.
func (s *site) APIPlans(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api-trial":
		s.APITrial(w, r)
		return
	case "/api-login":
		s.APILogin(w, r)
		return
	}
	// The page may be served without enforceSigning, so only a verified signature names the reader.
	sig := verifiedSignature(r)
	pageVars := genPageNav(s, r, "API", sig)
	pageVars.API = apiPlansVars(s.prices(), r, sig)
	if isPageView(r) {
		view := "plain"
		pkg := r.FormValue("package")
		if r.FormValue("invite") != "" || r.FormValue("change") == "1" || (pkg != "" && pkg == pageVars.API.DefaultPackage) {
			view = "prefilled"
		}
		observe(r, "apiplans.view", view)
	}
	render(w, "api-plans.html", pageVars)
}

// APIStores serves this site's store families for the gateway to price and
// resolve. It is registered on its own unsigned route, not as a sub-page of
// the API page, so the gateway can read it whether or not the pricing page
// is public.
func (s *site) APIStores(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// A cold start would serve a partial list, so the gateway keeps its last good one.
	p := s.prices()
	if len(p.storeSellers()) == 0 || len(p.vendors) == 0 {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		if err := json.NewEncoder(w).Encode(map[string]string{"error": "Stores are still loading."}); err != nil {
			log.Println("api-plans stores.json:", err)
		}
		return
	}
	out := struct {
		Game    matcher.Game  `json:"game"`
		Implied []StoreFamily `json:"implied"`
		Stores  []StoreFamily `json:"stores"`
		Sealed  []StoreFamily `json:"sealed"`
	}{Game: Config().Game, Implied: []StoreFamily{}, Stores: []StoreFamily{}, Sealed: []StoreFamily{}}
	implied, stores, sealed := storeFamilies(p)
	out.Implied = append(out.Implied, implied...)
	out.Stores = append(out.Stores, stores...)
	out.Sealed = append(out.Sealed, sealed...)
	w.Header().Set("Cache-Control", "public, max-age=300")
	if err := json.NewEncoder(w).Encode(out); err != nil {
		log.Println("api-plans stores.json:", err)
	}
}

// apiPlansVars gathers what the page and its configurator need.
func apiPlansVars(p *prices, r *http.Request, sig string) *APIPlansVars {
	origin := siteorigin.Of(r)
	if origin == "" {
		origin = publicOrigin()
	}
	invite := r.FormValue("invite")
	change := r.FormValue("change") == "1"
	// return_to carries invite and change so a checkout bounce back keeps the reader's context.
	returnTo := origin + "/api-plans"
	rv := url.Values{}
	if invite != "" {
		rv.Set("invite", invite)
	}
	if change {
		rv.Set("change", "1")
	}
	if len(rv) > 0 {
		returnTo += "?" + rv.Encode()
	}
	v := &APIPlansVars{
		Products:   apiProducts,
		GatewayURL: Config().APIGateway.URL,
		ReturnTo:   returnTo,
		Invite:     invite,
		Change:     change,
		Email:      GetParamFromSig(sig, "UserEmail"),
		TrialDays:  15,
		// The gateway grants the newspaper only once the add-on is shown.
		ShowNewspaperAddon: Config().APIGateway.ShowNewspaperAddon,
	}
	var history []apiproductlist.Package
	v.Cards, v.TopCard, history = podiumOrder(apiProducts.Packages)
	if Config().APIGateway.ShowHistoryPackage {
		v.HistoryCards = history
	}
	v.ImpliedStores, v.Stores, v.SealedStores = storeFamilies(p)
	if change {
		v.WantedStores = wantedStores(p, r.URL.Query()["stores"])
		v.PaidStores = paidStores(v.WantedStores, v.Stores)
	}
	v.Default = apiProducts.Packages[0]
	for _, p := range apiProducts.Packages {
		if p.Key == v.TopCard {
			v.Default = p
		}
	}
	// A change link names the package the reader is on, so the form opens on it.
	if p, ok := apiProducts.Package(r.FormValue("package")); ok && (!p.IsHistory() || Config().APIGateway.ShowHistoryPackage) {
		v.Default = p
	}
	v.DefaultPackage = v.Default.Key
	v.DefaultExplicit = v.Default.StoreScope == apiproductlist.StoreScopeExplicit
	v.DefaultScope = v.Default.StoreScope
	v.DefaultSealed = slices.Contains(v.Default.Modes, "sealed")
	if a, ok := apiProducts.Addon("extra_game"); ok {
		v.ExtraGameMonthly, v.ExtraGameFirst = a.Monthly, a.FirstMonthly
	}
	if a, ok := apiProducts.Addon("extra_store"); ok {
		v.ExtraStoreMonthly, v.ExtraStoreFirst = a.Monthly, a.FirstMonthly
	}
	for _, a := range apiProducts.Addons {
		if modeAddonShown(a) {
			v.ModeAddons = append(v.ModeAddons, a)
		}
	}
	// The gateway signs in whoever the email names, so Patreon must have confirmed it.
	emailOK := v.Email != "" && GetParamFromSig(sig, "UserEmailUnverified") != "true"
	v.HandoffOn = emailOK && apiGatewaySecret() != ""
	v.CanTrial = v.HandoffOn && GetParamFromSig(sig, "UserTier") != ""
	// The site's own game is preselected; the base price covers one game of the buyer's choice.
	for _, g := range Config().APIGateway.Games {
		v.Games = append(v.Games, APIPlanGame{Key: g, Name: matcher.Title(string(g)), Checked: g == Config().Game})
	}
	return v
}

// modeAddonShown reports whether a mode add-on is listed here: the newspaper, once its flag is set.
func modeAddonShown(a apiproductlist.Addon) bool {
	return a.GrantsMode == apiproductlist.ModeNewspaper && Config().APIGateway.ShowNewspaperAddon
}

// familyKeys maps each lowercased configured shorthand to its family key, the config key up to its first underscore.
func familyKeys(p *prices) map[string]string {
	keyOf := map[string]string{}
	config := p.scrapers.byStore
	for _, key := range slices.Sorted(maps.Keys(config)) {
		// tcg_index and tcg_market are both the tcg family, and tcg_sealed its sealed one.
		family, _, _ := strings.Cut(strings.ToLower(key), "_")
		for _, list := range config[key] {
			for _, sh := range list {
				if _, taken := keyOf[strings.ToLower(sh)]; !taken {
					keyOf[strings.ToLower(sh)] = family
				}
			}
		}
	}
	return keyOf
}

// storeFamilies groups the served scrapers by config key prefix, minus what
// the search blocklists hide, into singles and sealed families.
func storeFamilies(p *prices) (implied, selectable, sealed []StoreFamily) {
	keyOf := familyKeys(p)
	var singles, sealedFamilies []*StoreFamily
	add := func(info mtgban.ScraperInfo, blocklist []string) {
		shorthand := info.Shorthand
		key, ok := keyOf[strings.ToLower(shorthand)]
		// The sealed_ev key is the EV estimate, not a store.
		if !ok || key == "sealed" || !storeEligible(shorthand, nil, blocklist) {
			return
		}
		families := &singles
		if info.SealedMode {
			families = &sealedFamilies
		}
		i := slices.IndexFunc(*families, func(f *StoreFamily) bool { return f.Key == key })
		if i < 0 {
			*families = append(*families, &StoreFamily{Key: key})
			i = len(*families) - 1
		}
		f := (*families)[i]
		if !slices.Contains(f.Shorthands, shorthand) {
			f.Shorthands = append(f.Shorthands, shorthand)
		}
		if !info.SealedMode && baseAccessStoreEligible(info) {
			f.Base = true
		}
	}
	for _, seller := range p.storeSellers() {
		add(seller.Info(), Config().Stores.SearchRetailBlockList)
	}
	for _, vendor := range p.vendors {
		add(vendor.Info(), Config().Stores.SearchBuylistBlockList)
	}
	for _, f := range slices.Concat(singles, sealedFamilies) {
		slices.Sort(f.Shorthands)
	}
	for _, f := range singles {
		f.Name = p.familyDisplayName(f)
		if f.Key == apiProducts.Implied.Key {
			implied = append(implied, *f)
		} else {
			selectable = append(selectable, *f)
		}
	}
	for _, f := range sealedFamilies {
		// A sealed family takes its singles family's name.
		if i := slices.IndexFunc(singles, func(s *StoreFamily) bool { return s.Key == f.Key }); i >= 0 {
			f.Name = singles[i].Name
		} else {
			f.Name = p.familyDisplayName(f)
		}
		sealed = append(sealed, *f)
	}
	slices.SortFunc(selectable, compareFamilies)
	slices.SortFunc(sealed, compareFamilies)
	return implied, selectable, sealed
}

// familyDisplayName is the price list's name for the implied family, else
// one from its scrapers' names.
func (p *prices) familyDisplayName(f *StoreFamily) string {
	if f.Key == apiProducts.Implied.Key {
		return apiProducts.Implied.Name
	}
	names := make([]string, 0, len(f.Shorthands))
	for _, sh := range f.Shorthands {
		if name := p.scraperName(sh); name != "" {
			names = append(names, name)
		}
	}
	name := familyName(names)
	if override, ok := Config().ScraperConfig.NameOverride[name]; ok {
		name = override
	}
	return cmp.Or(name, f.Key)
}

// compareFamilies orders families by name, the implied family first.
func compareFamilies(a, b StoreFamily) int {
	implied := apiProducts.Implied.Key
	if (a.Key == implied) != (b.Key == implied) {
		if a.Key == implied {
			return -1
		}
		return 1
	}
	return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.Key, b.Key))
}

// familyName is the leading words every name shares, ignoring case, else the
// name most others extend, else the shortest name.
func familyName(names []string) string {
	if len(names) == 0 {
		return ""
	}
	shortest := slices.MinFunc(names, func(a, b string) int {
		return cmp.Or(len(a)-len(b), strings.Compare(a, b))
	})
	words := strings.Fields(shortest)
	shared := len(words)
	for _, n := range names {
		other := strings.Fields(n)
		i := 0
		for i < shared && i < len(other) && strings.EqualFold(words[i], other[i]) {
			i++
		}
		shared = i
	}
	if shared > 0 {
		return strings.Join(words[:shared], " ")
	}
	best, bestCount := "", 0
	for _, n := range names {
		count := 0
		for _, other := range names {
			if extendsName(other, n) {
				count++
			}
		}
		if count > 0 && (bestCount == 0 || cmp.Or(bestCount-count, len(n)-len(best), strings.Compare(n, best)) < 0) {
			best, bestCount = n, count
		}
	}
	return cmp.Or(best, shortest)
}

// extendsName reports whether name starts with every word of prefix, ignoring case, and has more.
func extendsName(name, prefix string) bool {
	words, lead := strings.Fields(name), strings.Fields(prefix)
	if len(words) <= len(lead) {
		return false
	}
	for i, w := range lead {
		if !strings.EqualFold(words[i], w) {
			return false
		}
	}
	return true
}

// wantedStores resolves a change request's stores query to family keys; the implied family is left out.
func wantedStores(p *prices, query []string) []string {
	keyOf := familyKeys(p)
	served := map[string]bool{}
	for _, seller := range p.storeSellers() {
		served[strings.ToLower(seller.Info().Shorthand)] = true
	}
	for _, vendor := range p.vendors {
		served[strings.ToLower(vendor.Info().Shorthand)] = true
	}
	families := map[string]bool{}
	for _, key := range keyOf {
		families[key] = true
	}
	var out []string
	for _, field := range query {
		for _, key := range strings.Split(field, ",") {
			key = strings.ToLower(strings.TrimSpace(key))
			// A legacy link names a served shorthand rather than its family.
			if family, ok := keyOf[key]; ok && served[key] && !families[key] {
				key = family
			}
			if key == "" || key == apiProducts.Implied.Key || slices.Contains(out, key) {
				continue
			}
			out = append(out, key)
		}
	}
	return out
}

// paidStores are wanted keys not on offer, so a store the customer pays for is kept.
func paidStores(wanted []string, offered []StoreFamily) []string {
	var out []string
	for _, key := range wanted {
		if !hasFamily(offered, key) {
			out = append(out, key)
		}
	}
	return out
}

// hasFamily reports whether a family with that key is listed.
func hasFamily(families []StoreFamily, key string) bool {
	return slices.ContainsFunc(families, func(f StoreFamily) bool { return f.Key == key })
}

// podiumOrder puts the priciest price package in the middle with the
// runner-up on its left: 500, 800, 200 for the three-package list. Fewer or
// more stay in ascending order. History packages are returned apart, since
// they sit in their own section. The second result is the middle card's key.
func podiumOrder(packages []apiproductlist.Package) (cards []apiproductlist.Package, top string, history []apiproductlist.Package) {
	var prices []apiproductlist.Package
	for _, p := range packages {
		if p.IsHistory() {
			history = append(history, p)
		} else {
			prices = append(prices, p)
		}
	}
	slices.SortStableFunc(prices, func(a, b apiproductlist.Package) int {
		return int(a.Monthly - b.Monthly)
	})
	if len(prices) != 3 {
		return prices, "", history
	}
	return []apiproductlist.Package{prices[1], prices[2], prices[0]}, prices[2].Key, history
}

// apiPlansJSON is the configurator's data: every amount the client total needs.
func apiPlansJSON(v *APIPlansVars) template.JS {
	if v == nil {
		return "null"
	}
	type pkg struct {
		Key            string `json:"key"`
		Name           string `json:"name"`
		Monthly        int64  `json:"monthly"`
		Explicit       bool   `json:"explicit"`
		IncludedStores int    `json:"includedStores"`
		Scope          string `json:"scope"`
		Sealed         bool   `json:"sealed"`
	}
	type interval struct {
		Key   string `json:"key"`
		Count int64  `json:"count"`
	}
	out := struct {
		Packages      []pkg               `json:"packages"`
		Addons        map[string]int64    `json:"addons"`
		AddonsFirst   map[string]int64    `json:"addons_first,omitempty"`
		ModeAddons    []string            `json:"mode_addons,omitempty"`
		AddonApplies  map[string][]string `json:"addon_applies,omitempty"`
		Intervals     []interval          `json:"intervals"`
		IncludedGames int                 `json:"includedGames"`
		StoreKeys     []string            `json:"storeKeys,omitempty"`
	}{Addons: map[string]int64{}, AddonApplies: map[string][]string{}, IncludedGames: v.Products.IncludedGames, StoreKeys: v.WantedStores}
	for _, p := range v.Products.Packages {
		// Hidden, history stays out of the page source as well as off the page.
		if p.IsHistory() && !Config().APIGateway.ShowHistoryPackage {
			continue
		}
		out.Packages = append(out.Packages, pkg{p.Key, p.Name, p.Monthly, p.StoreScope == apiproductlist.StoreScopeExplicit, p.IncludedStores, p.StoreScope, slices.Contains(p.Modes, "sealed")})
	}
	for _, a := range v.Products.Addons {
		// Hidden, a mode add-on stays out of the page source too.
		if a.GrantsMode != "" && !slices.ContainsFunc(v.ModeAddons, func(m apiproductlist.Addon) bool { return m.Key == a.Key }) {
			continue
		}
		out.Addons[a.Key] = a.Monthly
		if a.Stepped() {
			if out.AddonsFirst == nil {
				out.AddonsFirst = map[string]int64{}
			}
			out.AddonsFirst[a.Key] = a.FirstMonthly
		}
	}
	for _, a := range v.ModeAddons {
		out.ModeAddons = append(out.ModeAddons, a.Key)
		out.AddonApplies[a.Key] = a.AppliesTo
	}
	for _, iv := range v.Products.Intervals {
		out.Intervals = append(out.Intervals, interval{iv.Key, iv.Count})
	}
	data, err := json.Marshal(out)
	if err != nil {
		return "null"
	}
	return template.JS(data)
}

// tierIcons are the pricing page's tier marks, keyed by the catalog's icon
// names. Paths are from Lucide (ISC). An unknown name draws a dot.
var tierIcons = map[string]string{
	"globe":   `<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>`,
	"crown":   `<path d="M11.562 3.266a.5.5 0 0 1 .876 0L15.39 8.87a1 1 0 0 0 1.516.294L21.183 5.5a.5.5 0 0 1 .798.519l-2.834 10.246a1 1 0 0 1-.956.734H5.81a1 1 0 0 1-.957-.734L2.02 6.02a.5.5 0 0 1 .798-.519l4.276 3.664a1 1 0 0 0 1.516-.294z"/><path d="M5 21h14"/>`,
	"sliders": `<line x1="21" x2="14" y1="4" y2="4"/><line x1="10" x2="3" y1="4" y2="4"/><line x1="21" x2="12" y1="12" y2="12"/><line x1="8" x2="3" y1="12" y2="12"/><line x1="21" x2="16" y1="20" y2="20"/><line x1="12" x2="3" y1="20" y2="20"/><line x1="14" x2="14" y1="2" y2="6"/><line x1="8" x2="8" y1="10" y2="14"/><line x1="16" x2="16" y1="18" y2="22"/>`,
	"history": `<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>`,
}

// planIcon renders a tier icon as inline SVG.
func planIcon(name string) template.HTML {
	paths, ok := tierIcons[name]
	if !ok {
		paths = `<circle cx="12" cy="12" r="4"/>`
	}
	return template.HTML(`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">` + paths + `</svg>`)
}

// formatUSD renders cents as $200, $1,500, or $12.50.
func formatUSD(cents int64) string {
	dollars := strconv.FormatInt(cents/100, 10)
	for i := len(dollars) - 3; i > 0; i -= 3 {
		dollars = dollars[:i] + "," + dollars[i:]
	}
	if cents%100 == 0 {
		return "$" + dollars
	}
	return "$" + dollars + "." + strconv.FormatInt(100+cents%100, 10)[1:]
}
