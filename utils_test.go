package main

import (
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"testing"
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
