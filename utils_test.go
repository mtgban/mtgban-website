package main

import (
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/mtgban/go-mtgban/matcher"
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

func TestGetSearchBlocklists(t *testing.T) {
	r := httptest.NewRequest("GET", "/data/prices/", nil)
	r.Header.Set("Cookie", "SearchSellersList=TCGMarket,SCG,; SearchVendorsList=CK,")

	sig := base64.StdEncoding.EncodeToString([]byte("SearchDisabled=CONFIG_SELLER&SearchBuylistDisabled=CONFIG_VENDOR"))
	retail, buylist, personalized := getSearchBlocklists(r, sig)

	if got, want := retail, []string{"CONFIG_SELLER", "TCGMarket", "SCG"}; !equalStrings(got, want) {
		t.Errorf("retail blocklist = %#v, want %#v", got, want)
	}
	if got, want := buylist, []string{"CONFIG_VENDOR", "CK"}; !equalStrings(got, want) {
		t.Errorf("buylist blocklist = %#v, want %#v", got, want)
	}
	if !personalized {
		t.Error("store preferences should mark the response personalized")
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
