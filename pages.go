package main

import (
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/leemcloughlin/logfile"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/siteorigin"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
	"github.com/mtgban/mtgban-website/userstate"
)

type NavElem struct {
	// Whether or not this the current active tab
	Active bool

	// For subtabs, define which is the current active sub-tab
	Class string

	// Endpoint of this page
	Link string

	// Name of this page
	Name string

	// Icon or seller shorthand
	Short string

	// One-line subtitle shown on the Tools dropdown tile
	Description string

	// Response handler
	Handle func(*site, http.ResponseWriter, *http.Request)

	// Which page to render
	Page string

	// Whether this tab should always be enabled in DevMode
	AlwaysOnForDev bool

	// Allow to receive POST requests
	CanPOST bool

	// Keep the desktop layout on a phone: the page has no mobile template,
	// and its tables need the width.
	DesktopOnly bool

	// Alternative endpoints connected to this handler
	SubPages []NavElem

	// A sub-page served without a signature through its own Handle, which
	// checks a credential of its own, such as a mailed token.
	NoSigning bool

	// Condition upon which the page should not be made visible. Reads the
	// site's current datastore for visibility only.
	ShouldHide func(*site) bool

	// The settings modal tab this page opens on: search, upload, arbit,
	// global, reverse, news or sleep. Empty for a page with no settings of its own.
	SettingsTab string
}

var DefaultNav = []NavElem{
	{
		Name:  "Home",
		Short: "🏡",
		Link:  "/",
		Page:  "home.html",
	},
	{
		Name:        "Changelog",
		Short:       "📝",
		Description: "See what changed recently",
		Link:        "/changelog",
		Page:        "changelog.html",
	},
	{
		Name:        "Account",
		Short:       "👤",
		Description: "Your tier, email and personal features",
		Link:        "/user",
		Page:        "user.html",
	},
}

// identityFields are the keys that name who a signature belongs to. A login
// signs them from Patreon; nothing else may set them, an invite included.
var identityFields = []string{
	"UserName",
	"UserEmail",
	"UserEmailUnverified",
	"UserTier",
}

// List of keys that may be present or not, and when present they are
// guaranteed not to be user-editable)
var OptionalFields = slices.Concat(identityFields, []string{
	"SearchDisabled",
	"SearchBuylistDisabled",
	"SearchDownloadCSV",
	"SearchChartDelete",
	"SearchChartLoopback",
	"SearchSales",
	"SearchEbayListings",
	"SearchLiveAuctions",
	"ArbitEnabled",
	"ArbitDisabledVendors",
	"NewsEnabled",
	"NewsLarge",
	"UploadBuylistEnabled",
	"UploadChangeStoresEnabled",
	"UploadOptimizer",
	"UploadNoLimit",
	"UploadCustom",
	"UploadCustomMax",
	"UploadPublish",
	"AnyEnabled",
	"AnyExperimentsEnabled",
	"AnySpread",
	"APImode",
	"APIlookback",
	"SleepersCYOA",
	"SearchOfflineMode",
	"SearchBackpackMax",
	"SearchBackpackTabs",
	"AlertsMax",
	"AlertChannels",
})

// The key matches the query parameter of the permissions defined in sign()
// These enable/disable the relevant pages
var OrderNav = []string{
	"Search",
	"Newspaper",
	"Screener",
	"Sleepers",
	"Upload",
	"Global",
	"Arbit",
	"Reverse",
	"Alerts",
	"API",
	"Admin",
}

// The Loggers where each page may log to
var LogPages map[string]*log.Logger

// openPageLogs opens each page's log in LogDir, or standard error where the
// file cannot be created. main fills LogPages with it before the loads,
// crons and Discord start, as they log through it too.
func openPageLogs() map[string]*log.Logger {
	logs := map[string]*log.Logger{}
	for _, nav := range ExtraNavs {
		logFile, err := logfile.New(&logfile.LogFile{
			FileName:    path.Join(LogDir, nav.Name+".log"),
			MaxSize:     500 * 1024,
			Flags:       logfile.FileOnly,
			OldVersions: 2,
		})
		if err != nil {
			log.Printf("Failed to create logFile for %s: %s", nav.Name, err)
			logs[nav.Name] = log.New(os.Stderr, "", log.LstdFlags)
		} else {
			logs[nav.Name] = log.New(logFile, "", log.LstdFlags)
		}
	}
	return logs
}

// All the page properties
var ExtraNavs map[string]*NavElem

func init() {
	ExtraNavs = map[string]*NavElem{
		"Search": {
			Name:        "Search",
			Short:       "🔍",
			Description: "Find a card by name",
			Link:        "/search",
			Handle:      (*site).Search,
			Page:        "search.html",
			SettingsTab: "search",
			SubPages: []NavElem{
				{
					Name:        "Sets",
					Short:       "📦",
					Description: "Browse every set on file",
					Link:        "/sets",
				},
				{
					Name:        "Sealed",
					Short:       "🧱",
					Description: "Sealed product search",
					Link:        "/sealed",
					SettingsTab: "search",
					ShouldHide: func(s *site) bool {
						return len(s.backend().GetSealedUUIDs()) == 0
					},
				},
				{
					Name:        "Graded",
					Short:       "🏅",
					Description: "Graded card search",
					Link:        "/graded",
					SettingsTab: "search",
					ShouldHide: func(s *site) bool {
						return !s.prices().hasGradedStores()
					},
				},
				{
					// A favorites list shared by link; the id is the credential.
					Name:       "FavoritesShared",
					Link:       "/search/shared",
					Handle:     (*site).FavoritesShared,
					NoSigning:  true,
					ShouldHide: func(*site) bool { return true },
				},
			},
		},
		"Newspaper": {
			Name:        "Newspaper",
			Short:       "🗞️",
			Description: "Market movers & recent activity",
			Link:        "/newspaper",
			Handle:      (*site).Newspaper,
			Page:        "news.html",
			SettingsTab: "news",
			// Every page of it is built from the cached uuids, so with none
			// the section is a stack of empty tables. A game with no
			// newspaper data, or one whose database was never configured,
			// gets no entry rather than a dead end. The cron rebuilds the
			// cache every three hours, so it appears on its own once the
			// data does.
			ShouldHide: func(*site) bool {
				return len(GetNewspaperUUIDs()) == 0
			},
			SubPages: []NavElem{
				{
					Name:        "TCG Syp List",
					Short:       "📋",
					Description: "Cards TCGplayer wants now",
					Link:        "/newspaper?page=syp",
					SettingsTab: "news",
					ShouldHide: func(s *site) bool {
						_, err := s.prices().vendorBuylist("SYP")
						return err != nil
					},
				},
			},
		},
		"Screener": {
			Name:        "Screener (Beta)",
			Short:       "🔎",
			Description: "Find cards by price movement over time",
			Link:        "/screener",
			Handle:      (*site).Screener,
			Page:        "screener.html",
		},
		"Sleepers": {
			Name:        "Sleepers",
			Short:       "💤",
			Description: "Under-the-radar picks",
			Link:        "/sleepers",
			Handle:      (*site).Sleepers,
			Page:        "sleep.html",
			SettingsTab: "sleep",
		},
		"Upload": {
			Name:        "Upload",
			Short:       "🚢",
			Description: "Bulk price your collection",
			Link:        "/upload",
			Handle:      (*site).Upload,
			Page:        "upload.html",
			SettingsTab: "upload",
			CanPOST:     true,
			SubPages: []NavElem{
				{
					// A shared list, read-only, for a reader the uploader
					// refuses; the key is the credential.
					Name:       "UploadShared",
					Link:       "/upload/shared",
					Handle:     (*site).UploadShared,
					NoSigning:  true,
					ShouldHide: func(*site) bool { return true },
				},
			},
		},
		"Global": {
			Name:        "Global",
			Short:       "🌍",
			Description: "Cross-region price view",
			Link:        "/global",
			Handle:      (*site).Global,
			Page:        "arbit.html",
			SettingsTab: "global",
			DesktopOnly: true,
		},
		"Arbit": {
			Name:        "Arbitrage",
			Short:       "📈",
			Description: "Buy low, sell high spreads",
			Link:        "/arbit",
			Handle:      (*site).Arbit,
			Page:        "arbit.html",
			SettingsTab: "arbit",
			DesktopOnly: true,
		},
		"Reverse": {
			Name:        "Reverse",
			Short:       "📉",
			Description: "Reverse-direction arbitrage",
			Link:        "/reverse",
			Handle:      (*site).Reverse,
			Page:        "arbit.html",
			SettingsTab: "reverse",
			DesktopOnly: true,
		},
		"Alerts": {
			Name:        "Alerts",
			Short:       "🔔",
			Description: "Price alerts delivered to Discord",
			Link:        "/alerts",
			Handle:      (*site).Alerts,
			Page:        "alerts.html",
			// No store, no alerts: the page and its result-row links go.
			ShouldHide: func(s *site) bool { return s.alerts.Store() == nil },
			// Reached from alert mail, never the navbar; the token is the credential.
			SubPages: []NavElem{
				{Name: "AlertsConfirm", Link: "/alerts/confirm", Handle: (*site).AlertsConfirm, NoSigning: true, ShouldHide: func(*site) bool { return true }},
				{Name: "AlertsUnsubscribe", Link: "/alerts/unsubscribe", Handle: (*site).AlertsUnsubscribe, NoSigning: true, ShouldHide: func(*site) bool { return true }},
			},
		},
		"API": {
			Name:        "API",
			Short:       "🔑",
			Description: "Price data API plans and access",
			Link:        "/api-plans",
			Handle:      (*site).APIPlans,
			Page:        "api-plans.html",
			// The handoffs are reached from the plans page, never from the navbar.
			SubPages: []NavElem{
				{Name: "APITrial", Link: "/api-trial", ShouldHide: func(*site) bool { return true }},
				{Name: "APILogin", Link: "/api-login", ShouldHide: func(*site) bool { return true }},
			},
		},
		"Admin": {
			Name:        "Admin",
			Short:       "❌",
			Description: "Restricted control panel",
			Link:        "/admin",
			Handle:      (*site).Admin,
			Page:        "admin.html",

			CanPOST:        true,
			AlwaysOnForDev: true,
			// An invite link an admin minted; the code is the credential.
			SubPages: []NavElem{
				{Name: "Invite", Link: "/invite/", Handle: (*site).Invite, NoSigning: true, ShouldHide: func(*site) bool { return true }},
			},
		},
	}
}

type PageVars struct {
	Pagination
	// Each page's own fields: only that page fills them, and only its
	// templates read them.
	AdminVars
	ArbitVars
	GuideVars
	NewsVars
	SearchVars
	SharedVars
	SleepVars
	UploadVars
	MetricsVars
	InviteVars
	URLPreviewVars

	Nav     []NavElem
	UserNav *NavElem

	PatreonIDs   map[string]string
	PatreonURL   string
	PatreonLogin bool

	// The tier of whoever is reading, lowercased, for the navbar to tint
	// itself by. Empty for a reader who is not signed in.
	UserTier string
	Hash     string

	// BackpackMax is how many cards each of the reader's backpacks holds,
	// and BackpackTabs how many backpacks they may keep, for js/backpack.js
	// and js/user-state.js. CanUpload says the navbar offers Upload, so the
	// backpack may send to it. NoBackpack leaves the backpack off the page.
	BackpackMax  int
	BackpackTabs int
	CanUpload    bool
	NoBackpack   bool
	// OfflineShell marks the offline search shell, which the service worker
	// also serves at other URLs when a navigation fails.
	OfflineShell bool

	// Currency is the reader's display currency, which every price on the
	// page is printed in; CurrencyClient is the rates js/currency.js reads,
	// nil (a null BAN_CURRENCY, so dollars) before the first fetch.
	Currency       currency.Display
	CurrencyClient *currencyClient

	// HasVelocity says sales are loaded, so there is something to sort or rank by.
	HasVelocity bool

	// What the page's scripts gate on, rendered on <html> because a script
	// cannot read the signature cookie: that the request carried one, and
	// that it names SearchOfflineMode. Neither is verified; they only show
	// or hide things, and a request that acts on a grant checks the
	// signature itself.
	ScriptSignedIn    bool
	ScriptOfflineMode bool
	// ScriptUser tells js/user-state.js one login's lists from another's: a
	// short hash of the cookie's email, empty with no cookie, so the shell
	// the service worker precaches names nobody.
	ScriptUser string

	IsMobile bool

	// MobileView is set on a desktop-only page for a reader in the mobile
	// view, so the menu's view switch names the view it leads to.
	MobileView bool

	// GatewayURL is the API gateway's origin, for links to its account and admin pages.
	GatewayURL string

	Title          string
	ErrorMessage   string
	WarningMessage string
	InfoMessage    string

	Metadata   cardMetadata
	ShowUpsell bool

	// SettingsTab is the modal tab the gear opens on this page
	SettingsTab string

	PopularSearches []PopularSearch
	Changelog       []changelogGroup
	ChangelogError  string

	CanShowAll       bool
	CleanSearchQuery string

	// Which reading a product's link opens, from the reader's settings
	SealedContents string

	ScraperShort string

	Arb         []Arbitrage
	SortOption  string
	ReverseMode bool

	Page       string
	Subtitle   string
	Cards      []GenericCard
	SortDir    string
	Editions   []string
	CardHashes []string

	CanFilterByPrice bool

	LastUpdate time.Time
	Tiers      []string

	DisableChart bool
	ChartIDsCSV  string
	ModalMode    bool

	SellerKeys []string
	VendorKeys []string
	// StoreNames names the stores the page lists by shorthand
	StoreNames map[string]string

	// Price-movers screener payload (nil on non-screener pages).
	Screener *ScreenerVars

	// API plans page payload (nil elsewhere)
	API *APIPlansVars

	// Alerts page payload (nil elsewhere)
	AlertsPage *AlertsPageVars

	// CanAlerts says the reader's ACL grants the Alerts page, an
	// allowance and a delivery channel, so Search's results and Upload's
	// Not bought and bulk rows may offer the alert link.
	CanAlerts bool
	// AlertChannelList is the delivery channels the alert modal offers,
	// read off #alert-modal's data-alert-channels by js/alerts.js.
	AlertChannelList string

	// Alert mail link pages' payload (nil elsewhere)
	AlertsNotice *AlertsNoticeVars

	// Account page payload (nil elsewhere)
	User *UserVars
}

// MetricsVars is what js/metrics.js reads from window.BAN_METRICS; nothing about the reader.
type MetricsVars struct {
	// MetricsOn says this instance counts: FeatureCounter is running.
	MetricsOn bool
	// MetricsPage is page.view's label for the request, the scope of ui.load; empty sends none.
	MetricsPage string
	// MetricsBuild is the build error rows carry; empty, so none are sent, when the binary has no commit.
	MetricsBuild string
}

// metricsBuild is assetHash when the binary has a commit, else empty.
func metricsBuild() string {
	if BuildCommit == "" {
		return ""
	}
	return assetHash()
}

func genPageNav(s *site, r *http.Request, activeTab, sig string) PageVars {
	// Decode the sig once; this function reads it for expiry, every nav
	// feature, and the user email, and each GetParamFromSig call would
	// re-parse the whole thing.
	sigParams := parseSig(sig)
	expires, _ := strconv.ParseInt(sigParams.Get("Expires"), 10, 64)
	msg := ""
	showPatreonLogin := false
	origin := siteorigin.Of(r)
	cookie := ""
	if r != nil {
		cookie = readCookie(r, signatureCookie)
	}
	cookieParams := sigParams
	if cookie != sig {
		cookieParams = parseSig(cookie)
	}
	if sig != "" {
		if expires < time.Now().Unix() {
			msg = ErrMsgExpired
		}
	} else if origin != "" {
		showPatreonLogin = true
	}

	// These values need to be set for every rendered page
	// In particular the Patreon variables are needed because the signature
	// could expire in any page, and the button url needs these parameters
	patreonURL := ""
	if origin != "" {
		patreonURL = origin + "/auth"
	}
	pageVars := PageVars{
		Title:        "BAN " + activeTab,
		ErrorMessage: msg,

		PatreonIDs:   Infrastructure().Patreon.Client,
		PatreonURL:   patreonURL,
		PatreonLogin: showPatreonLogin,
		Hash:         assetHash(),
		GatewayURL:   Config().APIGateway.URL,

		// Read off the signature that is already parsed above, so the navbar
		// can wear the tier without asking anybody
		UserTier: strings.ToLower(sigParams.Get("UserTier")),

		// Off the cookie, as ScriptSignedIn and the sync API read it: a
		// signature in grace verifies as none, but still syncs once renewed.
		BackpackMax:  backpackMaxFromValues(cookieParams),
		BackpackTabs: backpackTabsFromValues(cookieParams),
		CanUpload:    navOffers(s, sigParams, "Upload"),

		ScriptSignedIn:    cookie != "",
		ScriptOfflineMode: cookieParams.Get("SearchOfflineMode") == "true" || (DevMode && !SigCheck),

		MetricsVars: MetricsVars{MetricsOn: FeatureCounter != nil, MetricsBuild: metricsBuild()},
	}
	email := cookieParams.Get("UserEmail")
	if email != "" {
		pageVars.ScriptUser = userstate.HashEmail(email)[:12]
	}
	if r != nil {
		pageVars.Currency = s.displayCurrency(r)
	}
	pageVars.CurrencyClient = s.currencyClientVars()
	// An error page borrows another page's path, so it reports no load.
	if r != nil && activeTab != "Error" {
		pageVars.MetricsPage = pageLabel(r.URL.Path, r.FormValue("page"))
	}

	if Config().Game != DefaultGame {
		// Append which game this site is for
		pageVars.Title += " - " + matcher.Title(string(Config().Game))
	}
	// Allocate a new navigation bar
	pageVars.Nav = make([]NavElem, len(DefaultNav))
	copy(pageVars.Nav, DefaultNav)

	// Enable buttons according to the enabled features
	for _, feat := range OrderNav {
		if !navOffers(s, sigParams, feat) {
			continue
		}

		pageVars.Nav = append(pageVars.Nav, *ExtraNavs[feat])
		for _, subPage := range ExtraNavs[feat].SubPages {
			if subPage.ShouldHide != nil && subPage.ShouldHide(s) {
				continue
			}
			pageVars.Nav = append(pageVars.Nav, subPage)
		}
	}

	mainNavIndex := 0
	for i := range pageVars.Nav {
		if pageVars.Nav[i].Name == activeTab {
			mainNavIndex = i
			break
		}
	}
	pageVars.Nav[mainNavIndex].Active = true
	pageVars.Nav[mainNavIndex].Class = "active"
	pageVars.SettingsTab = pageVars.Nav[mainNavIndex].SettingsTab

	// Add user information if needed, or public
	user := sigParams.Get("UserEmail")
	if user == "" {
		if !showPatreonLogin {
			user = "Anonymous"
		}
		_, noAuth := ACL()["Any"][navKey(activeTab)]
		if noAuth {
			user = ""
		}
	}

	pageVars.UserNav = &NavElem{Short: user}

	// A phone gets the mobile layout, and a navbar of the pages that have
	// one, unless the page is desktop only. A request for no page keeps
	// every entry: the settings modal reads the nav alone, and opens on
	// desktop-only pages too. Without a request there is no phone to ask.
	if r != nil && activeTab != "" && !desktopOnly(activeTab) {
		pageVars.IsMobile = isMobileRequest(r)
		if pageVars.IsMobile {
			pageVars.Nav = filterNavForMobile(pageVars.Nav)
		}
	}
	if r != nil && activeTab != "" && desktopOnly(activeTab) {
		pageVars.MobileView = isMobileRequest(r)
	}

	return pageVars
}

// desktopOnly reports whether the page named activeTab keeps its desktop
// layout on a phone. It reads the page registry, not the reader's navbar,
// so a page the reader may not open, answered with its BANned notice,
// keeps the desktop layout too.
func desktopOnly(activeTab string) bool {
	nav, found := ExtraNavs[navKey(activeTab)]
	return found && nav.DesktopOnly
}

// navKey returns the registry key of the page named name, the key the ACL
// and the signature know it by; a subpage answers with its section's key.
func navKey(name string) string {
	for key, nav := range ExtraNavs {
		if nav.Name == name {
			return key
		}
		for _, subPage := range nav.SubPages {
			if subPage.Name == name {
				return key
			}
		}
	}
	return ""
}

// navOffers reports whether the navbar offers the page feat to the reader
// signed with sigParams: an open page, a development build, or a grant on a
// signature that has not expired, and never a page the site hides or the
// registry lacks.
func navOffers(s *site, sigParams url.Values, feat string) bool {
	nav, found := ExtraNavs[feat]
	if !found {
		return false
	}

	expires, _ := strconv.ParseInt(sigParams.Get("Expires"), 10, 64)
	_, noAuth := ACL()["Any"][feat]
	validSig := expires > time.Now().Unix()
	devMode := DevMode && !SigCheck
	alwaysOnDev := DevMode && nav.AlwaysOnForDev
	if !validSig && !devMode && !noAuth {
		return false
	}

	allowed := devMode || noAuth || alwaysOnDev
	if !allowed {
		allowed, _ = strconv.ParseBool(sigParams.Get(feat))
	}

	if !allowed {
		return false
	}

	// A hidden section takes its subpages with it: they are reached
	// through it, and half a section is worse than none.
	return !nav.hiddenOn(s)
}

// hiddenOn says whether this site hides the page, whatever the grant.
func (nav *NavElem) hiddenOn(s *site) bool {
	return nav.ShouldHide != nil && nav.ShouldHide(s)
}

// pageAt is the entry of this section that answers at path, the section
// itself or one of its sub-pages, matched without the query a Link may
// carry; found is false where none does.
func (nav *NavElem) pageAt(path string) (page *NavElem, found bool) {
	if nav.Link == path {
		return nav, true
	}
	for i := range nav.SubPages {
		link, _, _ := strings.Cut(nav.SubPages[i].Link, "?")
		if link == path {
			return &nav.SubPages[i], true
		}
	}
	return nil, false
}

// TemplateCache holds pre-parsed templates keyed by their base name.
// Populated at startup in production; nil in DevMode (re-parsed per request).
var TemplateCache map[string]*template.Template

func renderTemplateFiles(tmpl string, isMobile bool) (baseName string, files []string) {
	name := path.Base(tmpl)

	// Check for mobile-specific template override
	if isMobile {
		mobileTmpl := fmt.Sprintf("mobile/%s", tmpl)
		mobilePath := fmt.Sprintf("templates/%s", mobileTmpl)
		if _, err := os.Stat(mobilePath); err == nil {
			tmpl = mobileTmpl
			name = path.Base(tmpl)
		}
	}

	// Select base template
	base := "templates/base.html"
	if name == "home.html" && !isMobile {
		base = "templates/base-landing.html"
	} else if isMobile {
		mobileBase := "templates/mobile/base-mobile.html"
		if _, err := os.Stat(mobileBase); err == nil {
			base = mobileBase
		}
	}

	files = []string{base, fmt.Sprintf("templates/%s", tmpl)}

	// Always include the navbar partial
	navbarPartial := "templates/partials/navbar.html"
	if isMobile {
		mobileNavbar := "templates/mobile/partials/navbar.html"
		if _, err := os.Stat(mobileNavbar); err == nil {
			navbarPartial = mobileNavbar
		}
	}
	files = append(files, navbarPartial)

	// The set symbol is drawn by desktop and mobile pages alike, and each is
	// built from its own base, so the block cannot live in one of them.
	files = append(files, "templates/partials/set-symbol.html")

	// Same reasoning for the description meta tag and the blocks the bases
	// share: every base needs them.
	files = append(files, "templates/partials/meta-description.html", "templates/partials/base-shared.html")

	// Every desktop page carries the settings modal's shell, and the mobile
	// pages that link to it; its body is fetched from /api/settings/modal on
	// open
	settingsPages := []string{"upload.html", "news.html", "sleep.html", "user.html"}
	if !isMobile || slices.Contains(settingsPages, name) {
		files = append(files, "templates/partials/settings-modal.html")
	}
	if !isMobile && name == "admin.html" {
		files = append(files, "templates/partials/admin-usage.html", "templates/partials/admin-searches.html", "templates/partials/admin-alerts.html")
	}
	// The metrics and invites sections' partials, desktop and mobile alike
	if name == "admin.html" {
		files = append(files,
			"templates/partials/admin-invites.html",
			"templates/partials/admin-metrics.html",
			"templates/partials/admin-metrics-overview.html",
			"templates/partials/admin-metrics-remove.html",
			"templates/partials/admin-metrics-invest.html",
			"templates/partials/admin-metrics-feature.html",
			"templates/partials/admin-metrics-health.html",
			"templates/partials/admin-metrics-explore.html",
			"templates/partials/admin-metrics-stores.html",
		)
	}

	// Add other partials as needed
	if name == "search.html" {
		files = append(files, "templates/partials/search-landing.html", "templates/partials/search-columns.html", salesPaneFile)
	}
	if isMobile && (name == "search.html" || name == "offline.html") {
		files = append(files, "templates/partials/card-panes.html")
	}
	if name == "offline.html" {
		files = append(files, "templates/partials/offline-sort.html")
	}
	if name == "search.html" || name == "alerts.html" || name == "upload.html" {
		files = append(files, "templates/partials/alert-modal.html")
	}
	if name == "arbit.html" {
		files = append(files, "templates/partials/sussy-price.html")
	}
	if name == "upload.html" || name == "arbit.html" {
		files = append(files, "templates/partials/cart-prompt.html")
	}
	if name == "guide.html" {
		files = append(files,
			"templates/partials/guide-overview.html",
			"templates/partials/guide-tutorials.html",
			"templates/partials/guide-palette.html",
			"templates/partials/guide-syntax.html",
			"templates/partials/guide-api.html",
			"templates/partials/guide-faq.html",
		)
	}
	if name == "home.html" || name == "search.html" || name == "upload.html" || name == "upload_handoff.html" || name == "user.html" || name == "alerts.html" {
		files = append(files, "templates/partials/patreon-login.html")
	}
	if name == "alerts.html" {
		files = append(files, "templates/partials/alerts-body.html")
	}

	return path.Base(base), files
}

func buildTemplateCache() (map[string]*template.Template, error) {
	if DevMode {
		return nil, nil
	}

	pages, err := filepath.Glob("templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("glob error: %w", err)
	}

	cache := make(map[string]*template.Template, len(pages)*2)
	for _, page := range pages {
		name := filepath.Base(page)
		for _, mobile := range []bool{false, true} {
			key := name
			if mobile {
				key = "mobile/" + name
			}
			baseName, files := renderTemplateFiles(name, mobile)
			t, err := tmplparse.ParseFiles(baseName, files, funcMap)
			if err != nil {
				return nil, fmt.Errorf("parsing %s (mobile=%v): %w", name, mobile, err)
			}
			cache[key] = t
		}
	}

	baseName, files := settingsBodyFiles()
	t, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		return nil, fmt.Errorf("parsing settings body: %w", err)
	}
	cache[settingsBodyKey] = t

	t, err = tmplparse.ParseFiles(setSymbolBase, []string{setSymbolFile}, funcMap)
	if err != nil {
		return nil, fmt.Errorf("parsing set symbol: %w", err)
	}
	cache[setSymbolKey] = t

	t, err = tmplparse.ParseFiles(salesPaneBase, []string{salesPaneFile}, funcMap)
	if err != nil {
		return nil, fmt.Errorf("parsing sales pane: %w", err)
	}
	cache[salesPaneKey] = t

	return cache, nil
}

const (
	setSymbolFile = "templates/partials/set-symbol.html"
	setSymbolBase = "set-symbol.html"
	// setSymbolKey is the partial's entry in TemplateCache, for markup
	// built outside any page, like the printings strip.
	setSymbolKey = "partials/set-symbol.html"
)

// setSymbolTemplate is the set-symbol partial on its own.
func setSymbolTemplate() (*template.Template, error) {
	t := TemplateCache[setSymbolKey]
	if DevMode || t == nil {
		return tmplparse.ParseFiles(setSymbolBase, []string{setSymbolFile}, funcMap)
	}
	return t, nil
}

const (
	salesPaneFile = "templates/partials/sales-pane.html"
	salesPaneBase = "sales-pane.html"
	// salesPaneKey is the partial's entry in TemplateCache, for the panes
	// /data/sales/ draws outside the search page.
	salesPaneKey = "partials/sales-pane.html"
)

// salesPaneTemplate is the sales-pane partial on its own.
func salesPaneTemplate() (*template.Template, error) {
	t := TemplateCache[salesPaneKey]
	if DevMode || t == nil {
		return tmplparse.ParseFiles(salesPaneBase, []string{salesPaneFile}, funcMap)
	}
	return t, nil
}

func render(w http.ResponseWriter, tmpl string, pageVars PageVars) {
	name := path.Base(tmpl)

	if DevMode {
		// Hot-reload: re-parse from disk every request
		baseName, files := renderTemplateFiles(tmpl, pageVars.IsMobile)
		t, err := tmplparse.ParseFiles(baseName, files, funcMap)
		if err != nil {
			log.Print("template parsing error: ", err)
			return
		}
		err = t.ExecuteTemplate(w, baseName, pageVars)
		if err != nil {
			log.Print("template executing error: ", err)
		}
		return
	}

	// Production: use cached templates
	key := name
	if pageVars.IsMobile {
		key = "mobile/" + name
	}
	t, found := TemplateCache[key]
	if !found {
		log.Printf("template cache: %q not found", key)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	baseName := t.Name()
	err := t.ExecuteTemplate(w, baseName, pageVars)
	if err != nil {
		log.Print("template executing error: ", err)
	}
}
