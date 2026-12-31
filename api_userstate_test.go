package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/internal/access"
)

// Anonymous request (no signature) must get 401 regardless of DB state.
func TestUserStateAPIAnonymous(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/userstate/", nil)
	w := httptest.NewRecorder()
	newSite().UserStateAPI(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for anonymous, got %d", w.Code)
	}
}

// Each game site keeps its own synced favorites/recents: non-default games
// namespace the sync identity, the default game keeps the bare email so
// pre-scoping rows stay reachable.
func TestUserStateIdentityPerGame(t *testing.T) {
	prevGame := Config().Game
	t.Cleanup(func() { Config().Game = prevGame })

	Config().Game = DefaultGame
	if got := userStateIdentity("a@b.c"); got != "a@b.c" {
		t.Errorf("default game identity = %q, want bare email", got)
	}

	Config().Game = "lorcana"
	lorcana := userStateIdentity("a@b.c")
	if lorcana == "a@b.c" {
		t.Error("non-default game should namespace the identity")
	}

	Config().Game = "gundam"
	if userStateIdentity("a@b.c") == lorcana {
		t.Error("different games should not share a namespace")
	}
}

// A tier without SearchBackpackMax, or with a value that is not a count,
// keeps the default size, and none goes past the most a sync body carries.
func TestBackpackMaxFromValues(t *testing.T) {
	cases := []struct {
		value string
		want  int
	}{
		{"", defaultBackpackMax},
		{"500", 500},
		{"5000", maxBackpackMax},
		{"0", defaultBackpackMax},
		{"-3", defaultBackpackMax},
		{"lots", defaultBackpackMax},
	}
	for _, tc := range cases {
		v := url.Values{}
		if tc.value != "" {
			v.Set("SearchBackpackMax", tc.value)
		}
		got := backpackMaxFromValues(v)
		if got != tc.want {
			t.Errorf("backpackMaxFromValues(%q) = %d, want %d", tc.value, got, tc.want)
		}
	}
}

// SearchBackpackMax must be signed, and the Search entry must carry it to
// the values.
func TestSearchBackpackMaxIsAnACLProperty(t *testing.T) {
	if !slices.Contains(OptionalFields, "SearchBackpackMax") {
		t.Fatal("OptionalFields lacks SearchBackpackMax")
	}
	table := access.Table{"Admin": {"Search": {"SearchBackpackMax": "500"}}, "Legacy": {"Search": {}}}
	if got := backpackMaxFromValues(aclValuesIn(table, "Admin", nil)); got != 500 {
		t.Errorf("admin backpack = %d, want 500", got)
	}
	if got := backpackMaxFromValues(aclValuesIn(table, "Legacy", nil)); got != defaultBackpackMax {
		t.Errorf("legacy backpack = %d, want %d", got, defaultBackpackMax)
	}
}

// SearchBackpackTabs is 1 where unset or not a count, and never so many
// that the backpacks together pass what one sync body carries.
func TestBackpackTabsFromValues(t *testing.T) {
	cases := []struct {
		tabs, size string
		want       int
	}{
		{"", "", 1},
		{"3", "", 3},
		{"90", "", maxBackpackTotal / defaultBackpackMax},
		{"20", "400", 17},
		{"9", "1000", 7},
		{"3", "1000", 3},
		{"0", "", 1},
		{"lots", "", 1},
	}
	for _, tc := range cases {
		v := url.Values{}
		if tc.tabs != "" {
			v.Set("SearchBackpackTabs", tc.tabs)
		}
		if tc.size != "" {
			v.Set("SearchBackpackMax", tc.size)
		}
		got := backpackTabsFromValues(v)
		if got != tc.want {
			t.Errorf("backpackTabsFromValues(%q, %q) = %d, want %d", tc.tabs, tc.size, got, tc.want)
		}
	}
}

// SearchBackpackTabs must be signed, and the Search entry must carry it to
// the values.
func TestSearchBackpackTabsIsAnACLProperty(t *testing.T) {
	if !slices.Contains(OptionalFields, "SearchBackpackTabs") {
		t.Fatal("OptionalFields lacks SearchBackpackTabs")
	}
	table := access.Table{"Admin": {"Search": {"SearchBackpackTabs": "4"}}, "Legacy": {"Search": {}}}
	if got := backpackTabsFromValues(aclValuesIn(table, "Admin", nil)); got != 4 {
		t.Errorf("admin backpacks = %d, want 4", got)
	}
	if got := backpackTabsFromValues(aclValuesIn(table, "Legacy", nil)); got != 1 {
		t.Errorf("legacy backpacks = %d, want 1", got)
	}
}

// UserStateAPI hands the hook its request: the limiter's refusal is counted
// with the reader's signed dimensions.
func TestUserStateAPIHandsItsRequestToTheHook(t *testing.T) {
	withSigMode(t, true, false)
	saved := UserStateDB
	t.Cleanup(func() { UserStateDB = saved })
	UserStateDB = nil
	rows := withFeatureCounter(t)
	sig := devSig("userstate-hook-"+strconv.FormatInt(time.Now().UnixNano(), 36)+"@example.com", "Legacy")

	code := 0
	for range 100 {
		req := httptest.NewRequest(http.MethodGet, "/api/userstate/", nil)
		req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
		w := httptest.NewRecorder()
		newSite().UserStateAPI(w, req)
		code = w.Code
		if code == http.StatusTooManyRequests {
			break
		}
	}
	if code != http.StatusTooManyRequests {
		t.Fatalf("no 429 in 100 calls, last %d", code)
	}
	got := find(rows.rows(), "ratelimit.reject")
	if len(got) != 1 || got[0].Value != "userstate" || !got[0].Signed || got[0].N != 1 {
		t.Fatalf("ratelimit.reject rows %+v, want one userstate, signed", got)
	}
}

// A page served on a lapsed signature still syncs once it is renewed, so it
// carries the tier's backpack limits off the cookie, not the defaults a
// cut-down backpack would be saved to.
func TestPageLimitsComeOffTheCookie(t *testing.T) {
	signingEnabled(t, false)
	lapsed := signedAs(t, url.Values{"UserEmail": {"grace@example.com"}, "SearchBackpackMax": {"1000"}, "SearchBackpackTabs": {"7"}}, time.Now().Add(-time.Hour))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: signatureCookie, Value: lapsed})
	pageVars := genPageNav(testSite, req, "Home", verifiedSignature(req))
	if !pageVars.ScriptSignedIn || pageVars.BackpackMax != 1000 || pageVars.BackpackTabs != 7 {
		t.Errorf("signed in %v, limits %d x %d, want true, 1000 x 7", pageVars.ScriptSignedIn, pageVars.BackpackMax, pageVars.BackpackTabs)
	}
	if len(pageVars.ScriptUser) != 12 || strings.Contains(pageVars.ScriptUser, "grace") {
		t.Errorf("ScriptUser = %q, want 12 characters of a hash", pageVars.ScriptUser)
	}
	anon := genPageNav(testSite, httptest.NewRequest(http.MethodGet, "/offline", nil), "Offline", "")
	if anon.ScriptUser != "" {
		t.Errorf("ScriptUser = %q with no cookie, want none", anon.ScriptUser)
	}
}

func TestCardIDsAPI(t *testing.T) {
	s := newSite()
	ask := func(method, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.CardIDsAPI(w, httptest.NewRequest(method, "/api/card-ids", strings.NewReader(body)))
		return w
	}
	// An empty answer now would tell the browser its ids are current.
	if w := ask(http.MethodPost, `["card_n"]`); w.Code != http.StatusServiceUnavailable {
		t.Errorf("before the datastore = %d, want 503", w.Code)
	}
	s.ds.Store(&datastore{backend: respelledBackend()})
	w := ask(http.MethodPost, `["card_n","card","foil_f","card_f","gone"]`)
	if want := `{"card_n":"card","foil_f":"foil"}` + "\n"; w.Code != http.StatusOK || w.Body.String() != want {
		t.Errorf("answer = %d %s, want %s", w.Code, w.Body, want)
	}
	if w := ask(http.MethodPost, `{`); w.Code != http.StatusBadRequest {
		t.Errorf("bad body = %d, want 400", w.Code)
	}
	if w := ask(http.MethodGet, ""); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET = %d, want 405", w.Code)
	}
}
