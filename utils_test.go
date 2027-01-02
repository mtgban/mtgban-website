package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
	"github.com/mtgban/mtgban-website/timeseries"
	"github.com/mtgban/mtgban-website/userstate"
)

func TestBlocklistsFromValues(t *testing.T) {
	withConfigCopy(t)
	Config().Stores.SearchRetailBlockList = []string{"TCG"}

	retail, buylist := blocklistsFromValues(url.Values{})
	if len(retail) != 1 || retail[0] != "TCG" || len(buylist) != 0 {
		t.Fatalf("defaults: retail=%v buylist=%v", retail, buylist)
	}
	retail, buylist = blocklistsFromValues(url.Values{"SearchDisabled": {"NONE"}, "SearchBuylistDisabled": {"CK,SCG"}})
	if len(retail) != 0 || len(buylist) != 2 {
		t.Fatalf("explicit: retail=%v buylist=%v", retail, buylist)
	}
	r, _ := blocklistsFromValues(nil)
	if len(r) != 1 {
		t.Fatalf("nil values should read the defaults, got %v", r)
	}
}

// Paginate reaches a last page holding fewer than a page's worth, whether
// the total it may show is the slice's length or a cap past it, and stops at
// a cap shorter than the slice.
func TestPaginateReachesThePartialLastPage(t *testing.T) {
	items := make([]int, 77433)
	for _, tc := range []struct {
		name     string
		maxTotal int
		pages    int
		last     int
	}{
		{"every item", len(items), 775, 33},
		{"a cap past them", 100000, 775, 33},
		{"a cap short of them", 1000, 10, 100},
	} {
		page, pagination := Paginate(items, tc.pages+1, 100, tc.maxTotal)
		if pagination.TotalIndex != tc.pages || pagination.CurrentIndex != tc.pages || len(page) != tc.last {
			t.Errorf("%s: %d pages, on page %d of %d items, want %d pages, the last of %d", tc.name, pagination.TotalIndex, pagination.CurrentIndex, len(page), tc.pages, tc.last)
		}
	}
}

// The search blocklists are the signature's, then the stores the reader's
// cookies hide; a response is personalized by a signature or by a cookie
// that hides a store, and a cookie naming none hides nothing.
func TestGetSearchBlocklists(t *testing.T) {
	sig := base64.StdEncoding.EncodeToString([]byte("SearchDisabled=CONFIG_SELLER&SearchBuylistDisabled=CONFIG_VENDOR"))
	anonRetail, anonBuylist := getDefaultBlocklists("")
	for _, tc := range []struct {
		name, sig, cookie string
		retail, buylist   []string
		personalized      bool
	}{
		{"signed, stores hidden", sig, "SearchSellersList=TCGMarket,SCG,; SearchVendorsList=CK,", []string{"CONFIG_SELLER", "TCGMarket", "SCG"}, []string{"CONFIG_VENDOR", "CK"}, true},
		{"signed, nothing hidden", sig, "", []string{"CONFIG_SELLER"}, []string{"CONFIG_VENDOR"}, true},
		{"stores hidden", "", "SearchVendorsList=CK", anonRetail, append(slices.Clone(anonBuylist), "CK"), true},
		{"a cookie naming no store", "", "SearchSellersList=,; SearchVendorsList=,", anonRetail, anonBuylist, false},
		{"nothing", "", "", anonRetail, anonBuylist, false},
	} {
		r := httptest.NewRequest("GET", "/data/prices/", nil)
		if tc.cookie != "" {
			r.Header.Set("Cookie", tc.cookie)
		}
		retail, buylist, personalized := getSearchBlocklists(r, tc.sig)
		if !equalStrings(retail, tc.retail) || !equalStrings(buylist, tc.buylist) || personalized != tc.personalized {
			t.Errorf("%s: %#v %#v personalized %v, want %#v %#v %v", tc.name, retail, buylist, personalized, tc.retail, tc.buylist, tc.personalized)
		}
	}
}

// Every request appends its reader's own stores to the config's lists. With
// spare capacity behind them, two readers' appends land in the same slots and
// one sees the other's stores.
func TestDefaultBlocklistsAreSafeToAppendTo(t *testing.T) {
	prev := Config().Stores.SearchRetailBlockList
	t.Cleanup(func() { Config().Stores.SearchRetailBlockList = prev })
	Config().Stores.SearchRetailBlockList = append(make([]string, 0, 4), "CONFIG_SELLER")

	a, _ := getDefaultBlocklists("")
	a = append(a, "CK")
	b, _ := getDefaultBlocklists("")
	b = append(b, "SCG")

	if a[1] != "CK" || b[1] != "SCG" {
		t.Errorf("one reader's blocklist became %v and the other's %v", a, b)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestIsSecureRequestRequiresTrustedHost(t *testing.T) {
	for _, tt := range []struct {
		name, host, proto string
		want              bool
	}{
		{"trusted forwarded", "onepiece.mtgban.com", "https", true},
		{"untrusted forwarded", "attacker.example", "https", false},
		{"trusted direct TLS", "onepiece.mtgban.com", "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			url := "http://" + tt.host + "/"
			if tt.name == "trusted direct TLS" {
				url = "https://" + tt.host + "/"
			}
			req := httptest.NewRequest("GET", url, nil)
			if tt.proto != "" {
				req.Header.Set("X-Forwarded-Proto", tt.proto)
			}
			if got := isSecureRequest(req); got != tt.want {
				t.Fatalf("isSecureRequest = %v, want %v", got, tt.want)
			}
		})
	}
}

// sealedWithoutTCGID is a backend holding one sealed product TCGplayer does
// not sell, so it has no product id, and one that has id 5.
func sealedWithoutTCGID(t *testing.T) (b *matcher.Backend, bare, linked *matcher.CardObject) {
	t.Helper()
	b = &matcher.Backend{
		Sets:           map[string]*matcher.Set{"SET": {Name: "Set", Code: "SET"}},
		UUIDs:          map[string]*matcher.CardObject{},
		Hashes:         map[string][]string{},
		SetSealedUUIDs: map[string][]string{},
	}
	b.AddSealed("set-bare", "Bare Box", "SET", "", nil)
	b.AddSealed("set-linked", "Linked Box", "SET", "", map[string]string{"tcgplayerProductId": "5"})
	bare, err := b.GetUUID("set-bare")
	if err != nil {
		t.Fatalf("GetUUID(set-bare): %v", err)
	}
	linked, err = b.GetUUID("set-linked")
	if err != nil {
		t.Fatalf("GetUUID(set-linked): %v", err)
	}
	return b, bare, linked
}

// A sealed product with no TCGplayer id has no link and no id anywhere the
// site reads one, rather than an error or product 0.
func TestSealedWithoutTCGIDHasNoLink(t *testing.T) {
	b, bare, linked := sealedWithoutTCGID(t)
	p := &prices{}

	if got := findTCGproductID(b, p, linked.UUID); got != "5" {
		t.Fatalf("findTCGproductID(linked) = %q, want 5", got)
	}
	if got := findTCGproductID(b, p, bare.UUID); got != "" {
		t.Errorf("findTCGproductID = %q, want none", got)
	}
	if pid, ok := tcgProductID(bare); ok {
		t.Errorf("tcgProductID = %d, want none", pid)
	}
	if got := chartIDForCard(b, bare.UUID); got != bare.UUID {
		t.Errorf("chartIDForCard = %q, want the uuid", got)
	}
	if got := salesLink(b, p, bare.UUID, ""); got != "" {
		t.Errorf("salesLink = %q, want none", got)
	}
	if got := lastSoldLink(b, p, bare, "fallback"); got != "fallback" {
		t.Errorf("lastSoldLink = %q, want the fallback", got)
	}
	if got := lastSoldLink(b, p, linked, "fallback"); got == "fallback" {
		t.Error("lastSoldLink(linked) kept the fallback, want TCGplayer's page")
	}
	for mode, want := range map[string]string{"tcg": "", "mkm": "", "name": "Bare Box", "mtgjson": "set-bare"} {
		if got := getIDFromMode(b, p, mode, "", bare); got != want {
			t.Errorf("getIDFromMode(%s) = %q, want %q", mode, got, want)
		}
	}
	if sealed := b.BuildSealedProductMap("tcgplayerProductId"); len(sealed) != 1 || len(sealed[5]) != 1 {
		t.Errorf("BuildSealedProductMap = %v, want only product 5", sealed)
	}
}

// The price API's mkm id mode answers a sealed product's Cardmarket id, with
// or without a TCGplayer id beside it.
func TestBanpriceMkmIDForSealed(t *testing.T) {
	b, _, linked := sealedWithoutTCGID(t)
	b.AddSealed("set-both", "Both Box", "SET", "", map[string]string{"tcgplayerProductId": "6", "mcmId": "7"})
	b.AddSealed("set-mkm", "Cardmarket Box", "SET", "", map[string]string{"mcmId": "9"})
	p := &prices{}

	for uuid, want := range map[string]string{"set-both": "7", linked.UUID: "", "set-mkm": "9"} {
		co, err := b.GetUUID(uuid)
		if err != nil {
			t.Fatalf("GetUUID(%s): %v", uuid, err)
		}
		if got := getIDFromMode(b, p, "mkm", "", co); got != want {
			t.Errorf("getIDFromMode(mkm, %s) = %q, want %q", uuid, got, want)
		}
	}
	co, err := b.GetUUID("set-mkm")
	if err != nil {
		t.Fatalf("GetUUID(set-mkm): %v", err)
	}
	if got := getIDFromMode(b, p, "tcg", "", co); got != "" {
		t.Errorf("getIDFromMode(tcg, set-mkm) = %q, want none", got)
	}
}

// linkQuery is the query an internal card link asks.
func linkQuery(t *testing.T, link string) string {
	t.Helper()
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatalf("parsing %q: %v", link, err)
	}
	return parsed.Query().Get("q")
}

// The link on a page has to find the printing it was made for. A number
// carrying a language or variant suffix - 59ita, 349alt, 1110jpn - once went
// out as cn:, which reads the number without it, and the link came back empty.
func TestCardLinkResolvesToItsPrinting(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := backend().GetUUIDs()
	step := len(uuids) / 300
	if step < 1 {
		step = 1
	}

	var checked, missed int
	for i := 0; i < len(uuids); i += step {
		co, err := backend().GetUUID(uuids[i])
		if err != nil || co.Sealed {
			continue
		}
		checked++

		card := uuid2card(backend(), currentPrices(), uuids[i], false, nil)
		query := linkQuery(t, card.SearchURL)
		keys, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil))
		if err != nil {
			t.Errorf("%s #%s: %v", co.SetCode, co.Number, err)
			continue
		}

		var found bool
		for _, key := range keys {
			if key == uuids[i] {
				found = true
				break
			}
		}
		if !found {
			missed++
			if missed < 6 {
				t.Errorf("the link for %s %s #%s asks %q and does not find it (%d results)",
					co.Name, co.SetCode, co.Number, query, len(keys))
			}
		}
	}

	if checked == 0 {
		t.Fatal("no cards were checked")
	}
	if missed != 0 {
		t.Errorf("%d of %d links miss the card they point at", missed, checked)
	}
}

// The link is the printing's own query, on the page that answers it: a card
// on the search, a product on the sealed page. No hop in between, so what the
// address bar shows after the click is what the link said.
func TestCardLinkIsThePrintingsQuery(t *testing.T) {
	skipWithoutDatastore(t)

	var card, sealed string
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil {
			continue
		}
		if co.Sealed {
			if sealed == "" {
				sealed = uuid
			}
		} else if card == "" {
			card = uuid
		}
		if card != "" && sealed != "" {
			break
		}
	}

	for _, tt := range []struct{ id, page string }{{card, "/search?q="}, {sealed, "/sealed?q="}} {
		if tt.id == "" {
			continue
		}
		co, _ := backend().GetUUID(tt.id)
		want := tt.page + url.QueryEscape(genQuery(co))
		if got := uuid2card(backend(), currentPrices(), tt.id, false, nil).SearchURL; got != want {
			t.Errorf("%s links to %q, want %q", co.Name, got, want)
		}
	}
}

func TestCookiePath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{"SearchSellersList", "/search", "/"},
		{"SearchVendorsList", "/sealed", "/"},
		{"SearchGradedSellersList", "/graded", "/"},
		{"NewspaperList", "/newspaper?page=syp", "/newspaper"},
		{"BanNewspaperPref", "/newspaper?page=syp", "/newspaper"},
		{"SleepersEditionList", "/sleepers/bulk", "/sleepers"},
		{"ArbitVendorsList", "/arbit", "/arbit"},
		{"ReverseVendorsList", "/reverse", "/reverse"},
		{"UploadOptimizerOpts", "/upload", "/upload"},
		{"UploadCustomRate", "/upload", "/"},
		{"BAN_SIG", "/auth", "/"},
		{"BAN_SESSION", "/auth", "/"},
		{"SearchListingPriority", "/sealed", "/"},
		{"Unknown", "/", "/"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "https://onepiece.mtgban.com"+tt.path, nil)
			if got := cookiePath(req, tt.name); got != tt.want {
				t.Fatalf("cookiePath(%q, %q) = %q, want %q", tt.name, tt.path, got, tt.want)
			}
		})
	}
}

// A login cookie is shared under the apex of the host it was set on, stays on
// the host for a dev box, and is never widened for a host that is not ours.
func TestCookieDomainIsTheApex(t *testing.T) {
	for _, tt := range []struct {
		host, forwardedHost string
		domain              string
	}{
		{"www.mtgban.com", "", "mtgban.com"},
		{"mtgban.com", "", "mtgban.com"},
		{"lorcana.mtgban.com", "", "mtgban.com"},
		{"mtg.ban.cards", "", "ban.cards"},
		{"ban.cards", "", "ban.cards"},
		{"backend:8080", "pokemon.ban.cards", "ban.cards"},
		{"localhost:8080", "", ""},
		{"example.com", "", ""},
		{"mtgban.com.evil.example", "", ""},
		{"xban.cards", "", ""},
	} {
		req := httptest.NewRequest("GET", "/auth", nil)
		req.Host = tt.host
		req.Header.Set("X-Forwarded-Proto", "https")
		if tt.forwardedHost != "" {
			req.Header.Set("X-Forwarded-Host", tt.forwardedHost)
		}
		domain := cookieDomain(req)
		if domain != tt.domain {
			t.Errorf("cookieDomain(%s via %q) = %q, want %q", tt.host, tt.forwardedHost, domain, tt.domain)
		}
	}
}

func TestSetCookieUsesRequestPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		want string
	}{
		{"SearchSellersList", "/sealed", "/"},
		{"NewspaperList", "/newspaper", "/newspaper"},
		{"SleepersEditionList", "/sleepers", "/sleepers"},
		{"UploadOptimizerOpts", "/upload", "/upload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "https://onepiece.mtgban.com"+tc.path, nil)
			recorder := httptest.NewRecorder()
			setCookie(recorder, req, tc.name, "value", time.Now().Add(time.Hour))
			if got := recorder.Header().Get("Set-Cookie"); !strings.Contains(got, "Path="+tc.want+";") {
				t.Fatalf("Set-Cookie = %q, want Path=%s", got, tc.want)
			}
		})
	}
}

func TestSetCookieExpiresLegacyRootCopy(t *testing.T) {
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "https://onepiece.mtgban.com/newspaper", nil)
	setCookie(recorder, req, "NewspaperList", "value", time.Now().Add(time.Hour))

	setCookies := recorder.Header().Values("Set-Cookie")
	if len(setCookies) != 2 {
		t.Fatalf("got %d Set-Cookie headers, want scoped cookie and legacy expiry", len(setCookies))
	}
	if !strings.Contains(setCookies[0], "Path=/newspaper") {
		t.Errorf("scoped Set-Cookie = %q, want Path=/newspaper", setCookies[0])
	}
	if !strings.Contains(setCookies[1], "Path=/") || !strings.Contains(setCookies[1], "Max-Age=0") {
		t.Errorf("legacy Set-Cookie = %q, want expired Path=/ copy", setCookies[1])
	}
}

// A cookie the request carries is expired at its page and at /; one it
// does not carry gets no header
func TestExpireCookie(t *testing.T) {
	for _, tc := range []struct {
		name    string
		carried string
		want    []string
	}{
		{"carried", "SleepersEditionList=LEA,LEB", []string{
			"SleepersEditionList=; Path=/sleepers; Expires=Thu, 01 Jan 1970 00:00:01 GMT; SameSite=Strict",
			"SleepersEditionList=; Path=/; Expires=Thu, 01 Jan 1970 00:00:01 GMT; Max-Age=0; SameSite=Strict",
		}},
		{"another cookie", "SleepersSellersList=CK", nil},
		{"none", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://localhost:8080/sleepers", nil)
			if tc.carried != "" {
				req.Header.Set("Cookie", tc.carried)
			}
			recorder := httptest.NewRecorder()
			expireCookie(recorder, req, "SleepersEditionList")
			got := recorder.Header().Values("Set-Cookie")
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Fatalf("Set-Cookie = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAuthCookieStaysRootScopedOnUntrustedHost(t *testing.T) {
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://raw.example.invalid/auth", nil)
	putSignatureInCookies(recorder, req, "sig")

	setCookies := recorder.Header().Values("Set-Cookie")
	if len(setCookies) != 1 {
		t.Fatalf("got %d Set-Cookie headers, want one auth cookie without legacy expiry", len(setCookies))
	}
	if !strings.Contains(setCookies[0], "Path=/;") || strings.Contains(setCookies[0], "Domain=") {
		t.Errorf("auth Set-Cookie = %q, want Path=/ and no Domain", setCookies[0])
	}
}

// cookieTestRequest builds a request for target, as a proxy would forward it
// when proto is the X-Forwarded-Proto the edge saw.
func cookieTestRequest(target, proto string) *http.Request {
	req := httptest.NewRequest("GET", target, nil)
	if proto != "" {
		req.Header.Set("X-Forwarded-Proto", proto)
	}
	return req
}

func TestSetCookieHeaders(t *testing.T) {
	expires := time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC)
	const exp = "Expires=Wed, 02 Jan 2030 03:04:05 GMT"
	for _, tc := range []struct {
		name   string
		cookie string
		target string
		proto  string
		want   []string
	}{
		{"untrusted host", "NewspaperList", "http://raw.example.invalid/newspaper", "",
			[]string{
				"NewspaperList=sig; Path=/newspaper; " + exp + "; SameSite=Strict",
				"NewspaperList=sig; Path=/; Expires=Thu, 01 Jan 1970 00:00:01 GMT; Max-Age=0; SameSite=Strict",
			}},
		{"localhost", "SearchSellersList", "http://localhost:8080/search", "",
			[]string{"SearchSellersList=sig; Path=/; " + exp + "; SameSite=Strict"}},
		{"first party", "NewspaperList", "http://magic.mtgban.com/newspaper", "https",
			[]string{
				"NewspaperList=sig; Path=/newspaper; " + exp + "; Secure; SameSite=Strict",
				"NewspaperList=sig; Path=/; Expires=Thu, 01 Jan 1970 00:00:01 GMT; Max-Age=0; Secure; SameSite=Strict",
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			setCookie(recorder, cookieTestRequest(tc.target, tc.proto), tc.cookie, "sig", expires)
			got := recorder.Header().Values("Set-Cookie")
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Fatalf("Set-Cookie = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSessionCookieHeaders(t *testing.T) {
	const maxAge = 31 * 24 * time.Hour
	for _, tc := range []struct {
		name      string
		target    string
		proto     string
		wantSet   string
		wantClear string
	}{
		{"parent domain", "http://magic.mtgban.com/auth", "https",
			"BAN_SESSION=id; Path=/; Domain=mtgban.com; Max-Age=2678400; HttpOnly; Secure; SameSite=Lax",
			"BAN_SESSION=; Path=/; Domain=mtgban.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax"},
		{"bare domain", "http://mtgban.com/auth", "https",
			"BAN_SESSION=id; Path=/; Domain=mtgban.com; Max-Age=2678400; HttpOnly; Secure; SameSite=Lax",
			"BAN_SESSION=; Path=/; Domain=mtgban.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax"},
		{"plain http", "http://magic.mtgban.com/auth", "",
			"BAN_SESSION=id; Path=/; Domain=mtgban.com; Max-Age=2678400; HttpOnly; Secure; SameSite=Lax",
			"BAN_SESSION=; Path=/; Domain=mtgban.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax"},
		{"untrusted host", "http://raw.example.invalid/auth", "https",
			"BAN_SESSION=id; Path=/; Max-Age=2678400; HttpOnly; Secure; SameSite=Lax",
			"BAN_SESSION=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"},
		{"localhost", "http://localhost:8080/auth", "",
			"BAN_SESSION=id; Path=/; Max-Age=2678400; HttpOnly; Secure; SameSite=Lax",
			"BAN_SESSION=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := cookieTestRequest(tc.target, tc.proto)

			recorder := httptest.NewRecorder()
			setSessionCookie(recorder, req, "id", maxAge)
			got := recorder.Header().Values("Set-Cookie")
			if len(got) != 1 || got[0] != tc.wantSet {
				t.Errorf("set Set-Cookie = %q, want %q", got, tc.wantSet)
			}

			recorder = httptest.NewRecorder()
			clearSessionCookie(recorder, req)
			got = recorder.Header().Values("Set-Cookie")
			if len(got) != 1 || got[0] != tc.wantClear {
				t.Errorf("clear Set-Cookie = %q, want %q", got, tc.wantClear)
			}
			cleared := recorder.Result().Cookies()
			if len(cleared) != 1 || cleared[0].Name != sessionCookie || cleared[0].MaxAge != -1 {
				t.Errorf("clear parsed as %v, want %s with MaxAge -1", cleared, sessionCookie)
			}
		})
	}
}

func TestSignatureCookieHeaders(t *testing.T) {
	expires := time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC)
	const exp = "Expires=Wed, 02 Jan 2030 03:04:05 GMT"
	for _, tc := range []struct {
		name      string
		target    string
		proto     string
		wantSet   string
		wantClear string
	}{
		{"parent domain", "http://magic.mtgban.com/auth", "https",
			"BAN_SIG=sig; Path=/; Domain=mtgban.com; " + exp + "; HttpOnly; Secure; SameSite=Lax",
			"BAN_SIG=; Path=/; Domain=mtgban.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax"},
		{"bare domain", "http://mtgban.com/auth", "https",
			"BAN_SIG=sig; Path=/; Domain=mtgban.com; " + exp + "; HttpOnly; Secure; SameSite=Lax",
			"BAN_SIG=; Path=/; Domain=mtgban.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax"},
		{"plain http", "http://magic.mtgban.com/auth", "",
			"BAN_SIG=sig; Path=/; Domain=mtgban.com; " + exp + "; HttpOnly; Secure; SameSite=Lax",
			"BAN_SIG=; Path=/; Domain=mtgban.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax"},
		{"untrusted host", "http://raw.example.invalid/auth", "https",
			"BAN_SIG=sig; Path=/; " + exp + "; HttpOnly; Secure; SameSite=Lax",
			"BAN_SIG=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"},
		{"localhost", "http://localhost:8080/auth", "",
			"BAN_SIG=sig; Path=/; " + exp + "; HttpOnly; Secure; SameSite=Lax",
			"BAN_SIG=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := cookieTestRequest(tc.target, tc.proto)

			recorder := httptest.NewRecorder()
			http.SetCookie(recorder, signatureCookieFor(req, "sig", expires))
			got := recorder.Header().Values("Set-Cookie")
			if len(got) != 1 || got[0] != tc.wantSet {
				t.Errorf("set Set-Cookie = %q, want %q", got, tc.wantSet)
			}
			set := recorder.Result().Cookies()

			recorder = httptest.NewRecorder()
			clearSignatureCookie(recorder, req)
			got = recorder.Header().Values("Set-Cookie")
			if len(got) != 1 || got[0] != tc.wantClear {
				t.Errorf("clear Set-Cookie = %q, want %q", got, tc.wantClear)
			}
			cleared := recorder.Result().Cookies()
			if len(cleared) != 1 || cleared[0].Name != signatureCookie || cleared[0].MaxAge != -1 {
				t.Fatalf("clear parsed as %v, want %s with MaxAge -1", cleared, signatureCookie)
			}
			// A browser drops a cookie only when Domain and Path match
			if len(set) != 1 || cleared[0].Domain != set[0].Domain || cleared[0].Path != set[0].Path {
				t.Errorf("clear scoped %q %q, the set %v", cleared[0].Domain, cleared[0].Path, set)
			}
		})
	}
}

func TestBaseTemplatesLoadCookiesOnce(t *testing.T) {
	for _, path := range []string{"templates/base.html", "templates/mobile/base-mobile.html"} {
		t.Run(path, func(t *testing.T) {
			contents, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			source := string(contents)
			if got := strings.Count(source, "/js/cookies.js"); got != 1 {
				t.Fatalf("found %d cookies.js references, want exactly one", got)
			}
			script := strings.Index(source, "/js/cookies.js")
			headEnd := strings.Index(source, "</head>")
			if headEnd < 0 || script > headEnd {
				t.Fatal("cookies.js is not loaded in the document head")
			}
		})
	}
}

type paletteFinish struct {
	Value   string   `json:"value"`
	Label   string   `json:"label"`
	Count   int      `json:"count"`
	Aliases []string `json:"aliases"`
}

func fetchFinishes(t *testing.T) []paletteFinish {
	t.Helper()
	rec := httptest.NewRecorder()
	testSite.palette.Finishes(rec, httptest.NewRequest("GET", "/api/palette/finishes.json", nil))

	var finishes []paletteFinish
	if err := json.Unmarshal(rec.Body.Bytes(), &finishes); err != nil {
		t.Fatal(err)
	}
	return finishes
}

// The list is read off the loaded datastore rather than from a table, so it is
// whatever this game prints - which on Magic is the three shared finishes plus
// the treatments its printings actually wear.
func TestFinishesCacheComesFromTheDatastore(t *testing.T) {
	skipWithoutDatastore(t)
	finishes := fetchFinishes(t)

	if len(finishes) < 4 {
		t.Fatalf("got %d finishes, want the shared ones and some treatments", len(finishes))
	}

	byValue := map[string]paletteFinish{}
	for _, finish := range finishes {
		byValue[finish.Value] = finish
	}
	for _, want := range []string{matcher.FinishNonfoil, matcher.FinishFoil} {
		if _, found := byValue[want]; !found {
			t.Errorf("%q is missing from the list", want)
		}
	}

	// A treatment Magic files as a promo type rather than a finish has to be
	// here too, or the list disagrees with what f: accepts.
	treatments := 0
	for _, finish := range finishes {
		if slices.Contains(altFoilTags, finish.Value) {
			treatments++
		}
	}
	if treatments == 0 {
		t.Error("no foil treatment reached the list")
	}

	// Every entry says how many printings wear it, and is spelled for reading.
	for _, finish := range finishes {
		if finish.Count <= 0 {
			t.Errorf("%q has count %d", finish.Value, finish.Count)
		}
		if finish.Label == "" {
			t.Errorf("%q has no label", finish.Value)
		}
	}

	// Commonest first, so a caller showing the head shows what the game mostly
	// wears.
	if !slices.IsSortedFunc(finishes, func(a, b paletteFinish) int { return b.Count - a.Count }) {
		t.Error("the list is not ordered by how common each finish is")
	}
}

// A game spells its own treatments better than any rule can, so where it has a
// spelling the list uses it rather than title-casing the token.
func TestFinishesCacheUsesTheGamesSpelling(t *testing.T) {
	skipWithoutDatastore(t)

	for _, finish := range fetchFinishes(t) {
		if finish.Value != "doublerainbow" {
			continue
		}
		if finish.Label != "Double Rainbow" {
			t.Errorf("doublerainbow is labelled %q, want Magic's own %q",
				finish.Label, "Double Rainbow")
		}
		return
	}
	t.Skip("this datastore has no doublerainbow printing")
}

// A short form is filed under the treatment it stands for, the way the promo
// list carries its aliases, rather than listed a second time.
func TestFinishesCacheFilesShortForms(t *testing.T) {
	skipWithoutDatastore(t)

	found := false
	for _, finish := range fetchFinishes(t) {
		switch finish.Value {
		case "galaxy":
			t.Error("galaxy is listed on its own")
		case "galaxyfoil":
			found = true
			if !slices.Contains(finish.Aliases, "galaxy") {
				t.Errorf("galaxyfoil carries %v, want galaxy among them", finish.Aliases)
			}
		}
	}
	if !found {
		t.Skip("this datastore has no galaxyfoil printing")
	}
}

// Foil is capitalised throughout, the way the finishes a game names itself
// are spelled - Cold Foil, Rainbow Foil - so every row reads the same
// whichever half of the list it came from.
func TestFinishListLabelCapitalisesFoil(t *testing.T) {
	skipWithoutDatastore(t)

	tests := []struct{ finish, want string }{
		// Treatments, in the game's own words.
		{"surgefoil", "Surge Foil"},
		{"galaxyfoil", "Galaxy Foil"},
		{"embossed", "Embossed Foil"},
		{"oilslick", "Oil Slick Foil"},
		{"firstplacefoil", "First Place Foil"},
		{"dragonscalefoil", "Dragon Scale Foil"},
		// A treatment that is not "something foil" keeps its own shape.
		{"doublerainbow", "Double Rainbow"},
		{"stepandcompleat", "Step-and-Compleat"},
		{"neonink", "Neon Ink"},
		// Not a treatment: the finish rule spells it, as it does for the games
		// that name their finishes rather than filing them as promo types.
		{"coldfoil", "Cold Foil"},
		{"1stedition", "1st Edition"},
	}
	for _, test := range tests {
		got := finishListLabel(backend(), test.finish)
		if got != test.want {
			t.Errorf("finishListLabel(%q) = %q, want %q", test.finish, got, test.want)
		}
	}
}

// Whatever the source, no row in the served list may spell it the other way.
func TestFinishesCacheCapitalisesFoil(t *testing.T) {
	skipWithoutDatastore(t)

	for _, finish := range fetchFinishes(t) {
		if strings.HasSuffix(finish.Label, " foil") {
			t.Errorf("%q is labelled %q, which spells Foil the other way",
				finish.Value, finish.Label)
		}
	}
}

// altFoilTags is curated, because nothing in the data marks which promo types
// are foilings - but where a game spells one out as a foil, the list can be
// held to it: a promo type the game names as a foil (Chocobo Track Foil, say)
// is in the list, or f: cannot reach it and the finish list does not name it.
//
// It catches only the ones a game says "foil" about. A treatment named for
// what it looks like - Double Rainbow, Silver Scroll, Step-and-Compleat - is
// still a judgement, and still has to be added by hand.
func TestFoilTreatmentsCoverTheOnesNamedFoil(t *testing.T) {
	skipWithoutDatastore(t)

	var missing []string
	for _, promoType := range backend().AllPromoTypes {
		label := backend().PromoTypeLabel(promoType)
		if !strings.HasSuffix(strings.ToLower(label), "foil") {
			continue
		}
		if !slices.Contains(altFoilTags, promoType) {
			missing = append(missing, promoType+" ("+label+")")
		}
	}
	if len(missing) != 0 {
		t.Errorf("the game calls these a foil and altFoilTags does not list them, "+
			"so f: cannot reach them: %v", missing)
	}
}

func TestFinishLabel(t *testing.T) {
	tests := []struct {
		name   string
		finish string
		want   string
	}{
		// The three the Foil and Etched flags already describe.
		{"unset", "", ""},
		{"shared nonfoil", matcher.FinishNonfoil, ""},
		{"shared foil", matcher.FinishFoil, ""},
		{"shared etched", matcher.FinishEtched, ""},

		// Every other finish, spelled as TCGplayer names the printing.
		{"flesh and blood rainbow", "rainbowfoil", "Rainbow Foil"},
		{"flesh and blood run", "1steditionrainbowfoil", "1st Edition Rainbow Foil"},
		{"lorcana cold", "coldfoil", "Cold Foil"},
		{"gundam holo", "holofoil", "Holofoil"},
		{"pokemon reverse", "reverseholofoil", "Reverse Holofoil"},
		{"yugioh print run", "1stedition", "1st Edition"},
		{"yugioh unlimited", "unlimited", "Unlimited"},

		// A name the table has no row for keeps the rule.
		{"a finish added since", "galaxyfoil", "Galaxy Foil"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			co := &matcher.CardObject{}
			co.Finish = test.finish
			got := finishLabel(co)
			if got != test.want {
				t.Errorf("finishLabel(%q) = %q, want %q", test.finish, got, test.want)
			}
		})
	}
}

// Every name a finish is listed by is one f: reads back as that finish.
func TestSpellFinishReadsBackThroughTheFilter(t *testing.T) {
	slugs := []string{matcher.FinishEtched}
	for _, finish := range matcher.Finishes {
		slugs = append(slugs, finish.Slug)
	}
	for _, slug := range slugs {
		label := spellFinish(slug)
		got := fixupFinishNG(label)
		if len(got) != 1 || got[0] != slug {
			t.Errorf("spellFinish(%q) = %q, which f: reads as %q", slug, label, got)
		}
	}
}

// Magic's only finishes are nonfoil, foil and etched — its foil types are
// promo types, not finishes — so nothing it stores should reach the naming
// rule and change a title that reads correctly today.
func TestFinishLabelLeavesMagicAlone(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := backend().GetUUIDs()

	named := map[string]string{}
	for _, uuid := range uuids {
		co, err := backend().GetUUID(uuid)
		if err != nil {
			continue
		}
		label := finishLabel(co)
		if label != "" {
			named[co.Finish] = label
		}
	}
	if len(named) != 0 {
		t.Errorf("magic finishes reached the naming rule: %v", named)
	}
}

// The query genQuery builds is what a uuid search is rebuilt into, what the
// recent list shows, and what a favorite links to. It names one printing, so
// it has to find that printing and no other.
func TestTheRebuiltQueryFindsThePrintingItNames(t *testing.T) {
	skipWithoutDatastore(t)

	uuids := backend().GetUUIDs()
	var checked, missed int
	for i, uuid := range uuids {
		// A spread sample: the whole datastore would run the search engine
		// 37,000 times for a property every printing shares.
		if i%211 != 0 {
			continue
		}
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Sealed {
			continue
		}
		checked++

		found, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsWrapper(genQuery(co)))
		if err != nil {
			missed++
			if missed < 5 {
				t.Errorf("%q found nothing: %s", genQuery(co), err)
			}
			continue
		}
		var hit bool
		for _, u := range found {
			if u == uuid {
				hit = true
				break
			}
		}
		if !hit {
			missed++
			if missed < 5 {
				t.Errorf("%q does not find %s (number %q, plain %q)",
					genQuery(co), co.Name, co.Number, co.PlainNumber)
			}
		}
	}
	if checked == 0 {
		t.Skip("no printings in this datastore")
	}
	if missed != 0 {
		t.Errorf("%d of %d rebuilt queries cannot find their own printing", missed, checked)
	}
	t.Logf("%d printings, every rebuilt query finds its own", checked)
}

// The marks a printing prints are the point of the strict form: a starred or
// language-tagged number is what genQuery puts in the query, and cn: would
// strip it back to the plain number and find the wrong printings.
func TestTheRebuiltQueryKeepsTheMarksTheNumberCarries(t *testing.T) {
	skipWithoutDatastore(t)

	var tagged *matcher.CardObject
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Sealed || co.Number == co.PlainNumber {
			continue
		}
		tagged = co
		break
	}
	if tagged == nil {
		t.Skip("this datastore has no printing whose number carries a mark")
	}

	query := genQuery(tagged)
	found, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsWrapper(query))
	if err != nil {
		t.Fatalf("%q found nothing: %s", query, err)
	}
	for _, uuid := range found {
		co, err := backend().GetUUID(uuid)
		if err != nil {
			continue
		}
		if co.Number != tagged.Number {
			t.Errorf("%q also found %s, whose number is %q not %q",
				query, co.Name, co.Number, tagged.Number)
		}
	}
}

// Every value in PromoTypes or Treatments is a value "is:" can filter on
// directly - the same string cardFilterIs compares co.PromoTypes against,
// with no relabelling in between. If this stops holding, a card's own link
// stops finding it.
func TestPromoTypeLinksMatchIsFilter(t *testing.T) {
	skipWithoutDatastore(t)
	plain, chipped := promoTypeCards(t)
	if plain == "" {
		t.Skip("this datastore has no printing carrying a promo type")
	}

	var checked int
	for _, uuid := range []string{plain, chipped} {
		co, err := backend().GetUUID(uuid)
		if err != nil {
			continue
		}
		card := uuid2card(backend(), currentPrices(), uuid, false, nil)
		values := append(append([]string{}, card.PromoTypes...), card.Treatments...)
		for _, value := range values {
			checked++
			if cardFilterIs(backend(), []string{value}, co) {
				t.Errorf("%s (%s): is:%s does not match the card its own link names", co.Name, co.SetCode, value)
			}
		}
	}
	if checked == 0 {
		t.Fatal("found no promo-type links to check")
	}
}

// Rendered through the real templates: PromoTypes and Treatments both carry
// a working "?q=is:<value>" link and show the spelled-out label, not the raw
// token, and mobile's version stops the tap from also opening the card
// drawer the row's own onclick would trigger.
func TestSearchTemplatesLinkPromoTypes(t *testing.T) {
	skipWithoutDatastore(t)
	plain, chipped := promoTypeCards(t)
	if plain == "" {
		t.Skip("this datastore has no printing carrying a promo type")
	}
	// A datastore with no chipped printing has the plain list checked instead.
	uuid := plain
	if chipped != "" {
		uuid = chipped
	}
	card := uuid2card(backend(), currentPrices(), uuid, false, nil)
	value := slices.Concat(card.Treatments, card.PromoTypes)[0]
	label := promoTypeLabel(backend(), value)
	pageVars := PageVars{
		SearchVars: SearchVars{
			SearchRan:   true,
			AllKeys:     []string{uuid},
			SearchQuery: card.Name,
		},
		CardHashes: []string{uuid},
		Metadata:   map[string]GenericCard{uuid: card},
	}

	desktop := renderSearch(t, "search.html", pageVars)
	if !strings.Contains(desktop, `href="?q=is:`+value+`"`) {
		t.Errorf("search.html has no link for is:%s", value)
	}
	if !strings.Contains(desktop, `>`+label+`<`) {
		t.Errorf("search.html does not show the spelled-out label %q for is:%s", label, value)
	}

	mobile := renderSearch(t, "mobile/search.html", pageVars)
	if !strings.Contains(mobile, `href="?q=is:`+value+`" onclick="event.stopPropagation()"`) {
		t.Errorf("mobile/search.html's link for is:%s does not stop the row's own tap handler", value)
	}
	if !strings.Contains(mobile, `>`+label+`<`) {
		t.Errorf("mobile/search.html does not show the spelled-out label %q for is:%s", label, value)
	}
}

// promoTypeCards finds one real card whose PromoTypes carries a token (the
// common case - Prerelease, Bundle, Showcase, and most of the game's
// 130-odd promo types), and one whose alt-foil-style promo type shows as a
// Treatments chip instead (a Surge Foil, a Headliner) - the two distinct
// places a promo type reaches GenericCard.
func promoTypeCards(t *testing.T) (plain, chipped string) {
	t.Helper()
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Sealed || len(co.PromoTypes) == 0 {
			continue
		}
		// Building every card takes seconds, and only a nonfoil printing with
		// an alt-foil promo type can show a chip: the altFoilTags branch in
		// uuid2card, which this has to stay in step with.
		chippable := !co.Foil && !co.Etched && slices.ContainsFunc(co.PromoTypes, isAltFoilTag)
		if plain != "" && !chippable {
			continue
		}
		card := uuid2card(backend(), currentPrices(), uuid, false, nil)
		if plain == "" && len(card.PromoTypes) > 0 {
			plain = uuid
		}
		if chipped == "" && len(card.Treatments) > 0 {
			chipped = uuid
		}
		if plain != "" && chipped != "" {
			return plain, chipped
		}
	}
	return plain, chipped
}

func isAltFoilTag(promoType string) bool {
	return slices.Contains(altFoilTags, promoType)
}

// A promo type already shown as its own chip - the alt-foil styling that
// replaced the Foil/Etched tag, or the Treatments badge beside it - never
// also appears in PromoTypes: the two lists are disjoint by construction,
// not by a later filtering step.
func TestPromoTypesAndTreatmentsAreDisjoint(t *testing.T) {
	skipWithoutDatastore(t)
	_, chipped := promoTypeCards(t)
	if chipped == "" {
		t.Skip("this datastore has no printing with a treatment chip")
	}

	card := uuid2card(backend(), currentPrices(), chipped, false, nil)
	for _, chip := range card.Treatments {
		for _, p := range card.PromoTypes {
			if p == chip {
				t.Errorf("%s: %q is both a Treatments chip and a PromoTypes entry", card.Name, chip)
			}
		}
	}
}

// Showcase, Extended Art and Borderless are a printing's own promo type the
// same as Prerelease or Bundle, so they show whenever co.PromoTypes carries
// them - even on a printing older than PromosForEverybodyYay. Confirmed
// against the pre-refactor code directly (commit 71c32cc54^): of 22,412
// printings whose PromoTypes carried one of these three, its built Variant
// string named the word for all of them, with no date gate - the switch
// that only fired past PromosForEverybodyYay just avoided duplicating what
// an unconditional loop over co.PromoTypes always added regardless.
func TestFrameEffectPromoTypesShowRegardlessOfDate(t *testing.T) {
	skipWithoutDatastore(t)
	var found bool
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Sealed {
			continue
		}
		setDate, err := backend().CardReleaseDate(uuid)
		if err == nil && setDate.After(magic.PromosForEverybodyYay) {
			continue // only the pre-PromosForEverybodyYay case is interesting here
		}
		hasFrame := false
		for _, pt := range co.PromoTypes {
			if pt == "showcase" || pt == "extendedart" || pt == "borderless" {
				hasFrame = true
			}
		}
		if !hasFrame {
			continue
		}
		found = true
		card := uuid2card(backend(), currentPrices(), uuid, false, nil)
		var shown bool
		for _, p := range card.PromoTypes {
			if p == "showcase" || p == "extendedart" || p == "borderless" {
				shown = true
			}
		}
		if !shown {
			t.Errorf("%s (%s): frame effect promo type missing from PromoTypes despite predating PromosForEverybodyYay", co.Name, co.SetCode)
		}
	}
	if !found {
		t.Skip("this datastore has no pre-PromosForEverybodyYay frame effect printing")
	}
}

// promoTypeLabel is what fills a card row's PromoLabels: matcher's
// own spelling, with a space put back where title-casing the token could not
// ("bestof" -> "Best Of"), except a "ff" token (Final Fantasy's "ffi", ...),
// which reads as its own initialism rather than the fuller spelling
// PromoTypeLabels carries for it.
func TestPromoTypeLabel(t *testing.T) {
	for _, tt := range []struct {
		value string
		want  string
	}{
		{"ffi", "FFI"},
		{"ffxvi", "FFXVI"},
	} {
		if got := promoTypeLabel(backend(), tt.value); got != tt.want {
			t.Errorf("promoTypeLabel(%q) = %q, want %q", tt.value, got, tt.want)
		}
	}

	skipWithoutDatastore(t)
	for _, value := range backend().AllPromoTypes {
		if strings.HasPrefix(value, "ff") {
			continue
		}
		if got, want := promoTypeLabel(backend(), value), backend().PromoTypeLabel(value); got != want {
			t.Errorf("promoTypeLabel(%q) = %q, want matcher's own %q", value, got, want)
		}
	}
}

// TestRarityBadgesKeyByName pins that a badge's colors and shapes are keyed
// by matcher.RarityName, the spelling a card carries its rarity in, and
// that a rarity spelled the way a datastore publishes it finds its color.
func TestRarityBadgesKeyByName(t *testing.T) {
	for game, colors := range colorRarityMap {
		for rarity := range colors {
			if rarity != matcher.RarityName(rarity) {
				t.Errorf("%s: %q is not spelled by RarityName", game, rarity)
			}
		}
	}

	// As the datastores publish them
	for _, tt := range []struct {
		game   matcher.Game
		rarity string
	}{
		{matcher.GameOnePiece, "Super Rare"},
		{matcher.GameYuGiOh, "Secret Pharaoh's Rare"},
		{matcher.GameYuGiOh, "Ultra Pharaoh's Rare"},
		{matcher.GameGundam, "LR++"},
	} {
		if colorRarityMap[tt.game][matcher.RarityName(tt.rarity)] == "" {
			t.Errorf("%s %q has no color", tt.game, tt.rarity)
		}
	}

	dirs, err := os.ReadDir("img/setsymbol")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		if !dir.IsDir() {
			continue
		}
		files, err := os.ReadDir("img/setsymbol/" + dir.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			rarity := strings.TrimSuffix(file.Name(), ".svg")
			if rarity != matcher.RarityName(rarity) {
				t.Errorf("%s: shape %q is not named by RarityName", dir.Name(), file.Name())
			}
		}
	}
}

// The set-symbol directory is named for the game, and that name is written by
// whoever edits the config. Only a game the matcher registers may name one:
// any other name, one climbing out of img/setsymbol or the empty one, files no
// badge beyond the fixed fallback.
func TestSetSymbolsOnlyReadUnderTheirOwnDirectory(t *testing.T) {
	for _, game := range []matcher.Game{"../logo", "..", "../..", "/etc", "nosuchgame", ""} {
		t.Run(string(game), func(t *testing.T) {
			defer func(old matcher.Game) { Config().Game = old }(Config().Game)
			defer func(old map[string]rarityBadge) { rarityBadges = old }(rarityBadges)
			Config().Game = game
			rarityBadges = map[string]rarityBadge{}

			loadRarityBadges()

			for key := range rarityBadges {
				// The "" fallback comes from a fixed path and is always fine.
				if key != "" {
					t.Errorf("game %q filed a badge %q read from outside its directory", game, key)
				}
			}
		})
	}
}

// A game that is registered still reads its own symbols.
func TestSetSymbolsLoadForARegisteredGame(t *testing.T) {
	for _, game := range matcher.RegisteredGames() {
		if game == DefaultGame {
			continue // the default returns before reading a directory
		}
		entries, err := os.ReadDir("img/setsymbol/" + string(game))
		if err != nil || len(entries) == 0 {
			continue
		}

		defer func(old matcher.Game) { Config().Game = old }(Config().Game)
		defer func(old map[string]rarityBadge) { rarityBadges = old }(rarityBadges)
		Config().Game = game
		rarityBadges = map[string]rarityBadge{}

		loadRarityBadges()
		if len(rarityBadges) < 2 { // the fallback, plus at least one symbol
			t.Errorf("%s is registered and ships symbols, but loaded %d badges", game, len(rarityBadges))
		}
		return
	}
	t.Skip("no registered game ships set symbols in this checkout")
}

// Published symbols take precedence over glyphs and badges; sets without an
// image retain their existing rendering. Each case hands the partial its
// symbol the way a page's data does.
func TestSetSymbolImages(t *testing.T) {
	oldGame, oldBadges := Config().Game, rarityBadges
	t.Cleanup(func() { Config().Game, rarityBadges = oldGame, oldBadges })
	Config().Game = "onepiece"
	loadRarityBadges()
	tmpl, err := tmplparse.ParseFiles("set-symbol.html", []string{"templates/partials/set-symbol.html"}, funcMap)
	if err != nil {
		t.Fatal(err)
	}
	const sviSymbol = "https://assets.tcgdex.net/univ/sv/sv01/symbol.webp"
	for _, tc := range []struct{ name, code, keyrune, symbol, want string }{
		{"symbol card", "SVI", "", sviSymbol, `src="https://assets.tcgdex.net/univ/sv/sv01/symbol.webp"`},
		{"symbol sized", "SVI", "", sviSymbol, `width="20" height="20"`},
		{"symbol keeps code", "SVI", "", sviSymbol, `alt="SVI"`},
		{"symbol precedes glyph", "SVI", "ss-svi", sviSymbol, `class="set-symbol-art`},
		{"no symbol still badges", "OP01", "", "", `>OP01</text>`},
		{"no symbol keeps glyph", "LEA", "ss-lea", "", `<i class="ss ss-lea`},
		// A published symbol's address is the vendor's to move, and it did:
		// every Pokemon symbol 404ed for nine days once. onerror falls the
		// image back to a hidden copy of the same glyph a set with none at
		// all would show, rather than an empty box.
		{"symbol has a fallback for a failed load", "SVI", "", sviSymbol, `onerror="this.style.display='none';this.nextElementSibling.hidden=false;"`},
		{"symbol's fallback is hidden", "SVI", "", sviSymbol, `<span hidden>`},
		{"symbol's fallback is the same glyph a bare set would draw", "SVI", "ss-svi", sviSymbol, `<span hidden> <i class="ss ss-svi`},
		{"symbol's fallback badges too, where a bare set would", "SVI", "", sviSymbol, `<span hidden> <svg`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arg := map[string]any{"Keyrune": tc.keyrune, "Edition": "", "Code": tc.code, "Rarity": "", "Color": "var(--normal)", "Foil": false, "Symbol": tc.symbol, "Size": 20, "Class": "x"}
			var b bytes.Buffer
			if err := tmpl.ExecuteTemplate(&b, "set-symbol", arg); err != nil {
				t.Fatal(err)
			}
			got := strings.Join(strings.Fields(b.String()), " ")
			if !strings.Contains(got, tc.want) {
				t.Errorf("%q missing %q", got, tc.want)
			}
		})
	}
}

// The printings strip under a card draws each set through the same partial,
// inside a link titled with the set's name.
func TestCardPrintingsDrawTheSetSymbol(t *testing.T) {
	oldGame, oldBadges := Config().Game, rarityBadges
	t.Cleanup(func() { Config().Game, rarityBadges = oldGame, oldBadges })
	Config().Game = "onepiece"
	loadRarityBadges()

	for _, tc := range []struct {
		name   string
		set    matcher.Set
		want   []string
		absent []string
	}{
		{
			name: "keyrune set",
			set:  matcher.Set{Code: "PM10", Name: "Magic 2010 Promos", KeyruneCode: "M10"},
			want: []string{
				`href="/search?q=Bolt+s%3APM10" data-track="ui.sidebar.printing" data-track-value="row"><i class="ss ss-m10 ss-2x ss-fw`,
				`data-mark="★"`,
			},
			absent: []string{`<img`, `<svg`},
		},
		{
			name: "symbol set",
			set:  matcher.Set{Code: "MA", Name: "EX Team Magma vs Team Aqua", Symbol: "https://example.com/ma.png"},
			want: []string{
				`<a class="printing-symbol" title="EX Team Magma vs Team Aqua"`,
				`<img class="set-symbol-art " src="https://example.com/ma.png" alt="MA" title="EX Team Magma vs Team Aqua"`,
				`<span hidden> <svg`,
				`>MA</text>`,
				`data-track="ui.sidebar.printing" data-track-value="row">`,
			},
			absent: []string{`title="MA"`, `class="ss `},
		},
		{
			name:   "quoted name",
			set:    matcher.Set{Code: "QQ", Name: `Duel Decks: "Anthology" & <More>`},
			want:   []string{`<a class="printing-symbol" title="Duel Decks: &#34;Anthology&#34; &amp; &lt;More&gt;"`},
			absent: []string{`"Anthology"`, `<More>`},
		},
		{
			name:   "bare set",
			set:    matcher.Set{Code: "PR-1840", Name: "Deck Exclusives"},
			want:   []string{`<svg`, `>PR-1840</text>`},
			absent: []string{`<img`, `class="ss `},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &matcher.Backend{Sets: map[string]*matcher.Set{tc.set.Code: &tc.set}}
			co := &matcher.CardObject{Card: matcher.Card{Name: "Bolt", Printings: []string{tc.set.Code}}}

			got := strings.Join(strings.Fields(genCardPrintings(b, co)), " ")
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Errorf("%q missing %q", got, want)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(got, absent) {
					t.Errorf("%q has %q", got, absent)
				}
			}
		})
	}
}

func TestSetSymbolMark(t *testing.T) {
	tmpl, err := tmplparse.ParseFiles("set-symbol.html", []string{"templates/partials/set-symbol.html"}, funcMap)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ code, edition, want string }{
		{"PTHB", "Theros Beyond Death Promos", `data-mark="★"`},
		{"FBB", "Foreign Black Border", `data-mark="BB"`},
		{"THB", "Theros Beyond Death", ""},
	} {
		t.Run(tc.code, func(t *testing.T) {
			arg := map[string]any{"Keyrune": "ss-thb", "Edition": tc.edition, "Code": tc.code, "Rarity": "", "Color": "var(--normal)", "Foil": false, "Symbol": "", "Size": 20, "Class": ""}
			var b bytes.Buffer
			if err := tmpl.ExecuteTemplate(&b, "set-symbol", arg); err != nil {
				t.Fatal(err)
			}
			got := b.String()
			if tc.want == "" && strings.Contains(got, "data-mark") {
				t.Errorf("%q has a mark, want none", got)
			}
			if !strings.Contains(got, tc.want) {
				t.Errorf("%q missing %q", got, tc.want)
			}
		})
	}
}

// A printing's chips: its finish from the flags, a game's own finish name in
// its place, an alternate foiling as the finish of a foil printing and as a
// treatment of a nonfoil one, and its other promo types, labelled, all but
// Boosterfun and the ones the datastore does not know.
func TestPrintingChips(t *testing.T) {
	skipWithoutDatastore(t)
	t.Parallel()
	b := backend()
	printing := func(foil, etched bool, finish string, promos ...string) *matcher.CardObject {
		co := &matcher.CardObject{Foil: foil, Etched: etched}
		co.Finish = finish
		co.PromoTypes = promos
		return co
	}
	for _, tc := range []struct {
		name                   string
		co                     *matcher.CardObject
		tag, class             string
		treatments, promoTypes []string
		labels                 map[string]string
	}{
		{"nonfoil", printing(false, false, ""), "", "", nil, nil, nil},
		{"foil", printing(true, false, ""), "Foil", "foil", nil, nil, nil},
		{"etched", printing(false, true, ""), "Etched", "etched", nil, nil, nil},
		{"a game's own finish", printing(true, false, "coldfoil"), "Cold Foil", "foil", nil, nil, nil},
		{"alternate foiling", printing(true, false, "", "galaxyfoil"), "Galaxy", "altfoil", nil, nil, nil},
		{"alternate foiling with a short label", printing(true, false, "", "doublerainbow"), "DblRnbw", "altfoil", nil, nil, nil},
		{"foiling on a nonfoil", printing(false, false, "", "galaxyfoil"), "", "", []string{"galaxyfoil"}, nil, map[string]string{"galaxyfoil": "Galaxy Foil"}},
		{"promo types", printing(false, false, "", "boosterfun", "showcase", "notapromotype"), "", "", nil, []string{"showcase"}, map[string]string{"showcase": "Showcase"}},
	} {
		got := printingChips(b, tc.co)
		if got.finishTag != tc.tag || got.finishClass != tc.class || !slices.Equal(got.treatments, tc.treatments) ||
			!slices.Equal(got.promoTypes, tc.promoTypes) || !maps.Equal(got.labels, tc.labels) {
			t.Errorf("%s: %+v, want %q %q %v %v %v", tc.name, got, tc.tag, tc.class, tc.treatments, tc.promoTypes, tc.labels)
		}
	}
}

// The offline page draws the flags the site does.
func TestOfflineFlagsMatchTheSite(t *testing.T) {
	js, err := os.ReadFile("js/offline/offline-render-shared.js")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(js), "var FLAGS = {")
	table, _, _ := strings.Cut(rest, "};")
	for country, flag := range Country2flag {
		var escaped strings.Builder
		for _, r := range flag {
			fmt.Fprintf(&escaped, `\u{%X}`, r)
		}
		want := country + ": '" + escaped.String() + "'"
		if !strings.Contains(table, want) {
			t.Errorf("FLAGS in js/offline/offline-render-shared.js lacks %s", want)
		}
	}
	if got := strings.Count(table, ": '"); got != len(Country2flag) {
		t.Errorf("FLAGS has %d flags, Country2flag %d", got, len(Country2flag))
	}
}

// respelledBackend holds a nonfoil and a foil, which older links and lists
// name as "card_n" and "foil_f".
func respelledBackend() *matcher.Backend {
	b := &matcher.Backend{UUIDs: map[string]*matcher.CardObject{}}
	for id, finish := range map[string]string{"card": matcher.FinishNonfoil, "foil": matcher.FinishFoil} {
		b.UUIDs[id] = &matcher.CardObject{Card: matcher.Card{UUID: id, Name: id, Finish: finish}, Foil: finish == matcher.FinishFoil}
	}
	return b
}

// Every place an id reaches the site from outside reads another spelling of
// it as the card it names.
func TestOutsideIDsAreRespelled(t *testing.T) {
	b := respelledBackend()
	got := map[string]string{
		"/go/ link":    externalUUID(b, "foil_f"),
		"id: search":   strings.Join(fixupIDs(b, "card_n,foil_f"), ","),
		"API path":     strings.Join(finishUUIDs(b, "card_n"), ","),
		"chart target": magicTarget(b, 1, timeseries.VariantInfo{BanUUID: "foil_f"}).SearchID,
	}
	got["price mover"], _, _ = moverCardID(b, timeseries.MoverRow{BanUUID: "card_n"})
	got["chart row"], _ = chartSearchID(b, "foil_f", nil)
	card, _, _ := alertCardSnapshot(b, "foil_f")
	got["alert"] = card.Name
	for _, row := range sharedRows(b, emptyPrices, json.RawMessage(`[{"id":"card_n"}]`)) {
		got["shared favorites"] += row.ID
	}
	hashes := []string{"card_n", "foil", "unknown_f"}
	currentIDs(b, hashes)
	got["upload"] = strings.Join(hashes, ",")
	roster, _ := parseChartIDs(b, "card,card_n,foil_f,foil")
	got["chart roster"] = strings.Join(roster, ",")
	row, _ := newUploadParser(b, emptyPrices).ParseRow(map[string]int{"id": 0}, []string{"foil_f"})
	got["uploaded file"] = row.Card.ID
	preview := uploadSharePreview(b, userstate.UploadShare{Rows: "card_n\t2\n"})
	if preview == nil {
		t.Error("a share of the other spelling has no link preview")
	}

	want := map[string]string{
		"/go/ link": "foil", "id: search": "card,foil", "API path": "card", "chart target": "foil", "price mover": "card",
		"chart row": "foil", "alert": "foil", "shared favorites": "card", "upload": "card,foil,unknown_f",
		"chart roster": "card,foil", "uploaded file": "foil",
	}
	for place, id := range want {
		if got[place] != id {
			t.Errorf("%s: %q, want %q", place, got[place], id)
		}
	}
	if !isValidChartID(b, "card_n") {
		t.Error("the other spelling is not a chart id")
	}
}
