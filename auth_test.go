package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"html"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/apihandoff"
	"github.com/mtgban/mtgban-website/apisig"
	"github.com/mtgban/mtgban-website/internal/access"
	"github.com/mtgban/mtgban-website/internal/infrastructure"
	"github.com/mtgban/mtgban-website/internal/pledge"
	"github.com/mtgban/mtgban-website/observability"
	"github.com/mtgban/mtgban-website/ratelimit"
	"github.com/mtgban/mtgban-website/userstate"
	"golang.org/x/time/rate"
)

// Golden vectors for the API signature format. The gateway repo mints
// signatures the game backends verify, so these bytes must never change.
const (
	goldenSecret = "golden-secret"

	// GET + Expires + DefaultServerURL + url.Values.Encode() of
	// API, APImode, Expires, UserEmail (sorted by key by Encode).
	goldenDataWithExpiry = "GET1800000000http://www.mtgban.comAPI=BASE_ACCESS&APImode=retail%2Cbuylist&Expires=1800000000&UserEmail=golden%40example.com"
	goldenSigWithExpiry  = "u/Ep9NoOIBriYtarJXp5WYSlkQM="

	goldenDataNoExpiry = "GEThttp://www.mtgban.comAPI=ALL_ACCESS&APImode=all&UserEmail=golden%40example.com"
	goldenSigNoExpiry  = "MmcFVf0N2PrK3o8zk9O5YdDqz4g="
)

func TestAPISignatureGolden(t *testing.T) {
	cases := []struct {
		name, data, want string
	}{
		{"with expiry", goldenDataWithExpiry, goldenSigWithExpiry},
		{"no expiry", goldenDataNoExpiry, goldenSigNoExpiry},
	}
	for _, c := range cases {
		got := signHMACSHA1Base64([]byte(goldenSecret), []byte(c.data))
		if got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

// Every field an API key signs must be one the middleware verifies, or a
// minted key fails closed on this site.
func TestOptionalFieldsCoverAPIFields(t *testing.T) {
	for _, name := range apisig.APIFields {
		if !slices.Contains(OptionalFields, name) {
			t.Errorf("OptionalFields lacks %q", name)
		}
	}
}

// TestEnforceAPISigningAcceptsGoldenBlob runs the real middleware over the
// golden blob: accepted when valid, on any API path and with no server URL
// configured, refused when tampered, and refused when Expires is unparseable
// even though the signature over it is good.
func TestEnforceAPISigningAcceptsGoldenBlob(t *testing.T) {
	withSigMode(t, false, true)

	withAPIUserSecret(t, "golden@example.com", goldenSecret)

	blob := "QVBJPUFMTF9BQ0NFU1MmQVBJbW9kZT1hbGwmU2lnbmF0dXJlPU1tY0ZWZjBOMlBySzNvOHprOU81WWREcXo0ZyUzRCZVc2VyRW1haWw9Z29sZGVuJTQwZXhhbXBsZS5jb20="
	const wantErr = `{"error":"invalid or expired signature"}`

	called := false
	h := enforceAPISigning(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))

	// Each leg gets its own IP so the shared rate limiter cannot deny one.
	serve := func(path, sig, ip string) *httptest.ResponseRecorder {
		t.Helper()
		called = false
		req := httptest.NewRequest("GET", path+"?sig="+url.QueryEscape(sig), nil)
		req.RemoteAddr = ip + ":1234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	for i, path := range []string{"/api/mtgban/stores.json", "/api/load/tcg_sealed"} {
		rec := serve(path, blob, "192.0.2.1"+strconv.Itoa(i))
		if !called || rec.Code != http.StatusOK {
			t.Fatalf("%s: valid blob rejected: code %d body %s", path, rec.Code, rec.Body.String())
		}
	}

	rec := serve("/api/mtgban/stores.json", blob[:len(blob)-8]+"AAAAAAA=", "192.0.2.2")
	if called || rec.Code != http.StatusUnauthorized || strings.TrimSpace(rec.Body.String()) != wantErr {
		t.Errorf("tampered blob accepted: code %d body %q", rec.Code, rec.Body.String())
	}

	// A valid signature over an unparseable Expires still has to be refused.
	v, err := apisig.Decode(blob)
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{}
	q.Set("API", v.Get("API"))
	q.Set("APImode", v.Get("APImode"))
	q.Set("UserEmail", v.Get("UserEmail"))
	q.Set("Expires", "soon")
	v.Set("Expires", "soon")
	v.Set("Signature", apisig.Sign([]byte(goldenSecret), []byte("GET"+"soon"+apisig.DefaultLink+q.Encode())))
	badExpires := base64.StdEncoding.EncodeToString([]byte(v.Encode()))

	rec = serve("/api/mtgban/stores.json", badExpires, "192.0.2.3")
	if called || rec.Code != http.StatusUnauthorized || strings.TrimSpace(rec.Body.String()) != wantErr {
		t.Errorf("bad Expires accepted: code %d body %q", rec.Code, rec.Body.String())
	}
}

// Every refusal is a JSON error with a failure status, so a caller testing
// the status alone, as the scraper pinging /api/load/ does, sees it.
func TestEnforceAPISigningRefusesWithAStatus(t *testing.T) {
	prevLimiter := APIRateLimiter
	t.Cleanup(func() {
		APIRateLimiter = prevLimiter
	})
	withSigMode(t, false, true)
	h := enforceAPISigning(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	serve := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", target, nil)
		req.RemoteAddr = "192.0.2.90:1234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	check := func(name string, rec *httptest.ResponseRecorder, status int) {
		t.Helper()
		if rec.Code != status || rec.Header().Get("Content-Type") != "application/json" || !strings.Contains(rec.Body.String(), `"error":`) {
			t.Errorf("%s: %d %q %q, want %d and a JSON error", name, rec.Code, rec.Header().Get("Content-Type"), rec.Body.String(), status)
		}
	}

	APIRateLimiter = ratelimit.NewLimiter(1000, 1000)
	check("undecodable", serve("/api/load/cardkingdom?sig=not-base64!"), http.StatusUnauthorized)
	check("unsigned load", serve("/api/load/cardkingdom"), http.StatusUnauthorized)

	APIRateLimiter = ratelimit.NewLimiter(0, 0)
	check("limited", serve("/api/load/cardkingdom"), http.StatusTooManyRequests)
}

// A path that only begins an open sub-page's link is not that sub-page:
// "/open-" is not "/open-sub", and needs the signature.
func TestAnyTierMatchesWholePaths(t *testing.T) {
	const marker = "ANY-BODY"
	handler := anyTierNav(t, marker)

	for _, path := range []string{"/open-"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if strings.Contains(rec.Body.String(), marker) {
			t.Errorf("%s served without a signature", path)
		}
	}
}

// benchSig builds a signature shaped like production ones: every nav
// permission, the optional fields, expiry, and the HMAC blob.
func benchSig(seed string) string {
	v := url.Values{}
	for _, opt := range OptionalFields {
		v.Set(opt, "some,option,values")
	}
	for _, feat := range OrderNav {
		v.Set(feat, "true")
	}
	// After the loops: UserEmail and UserTier are themselves OptionalFields.
	// Expiry must stay in the future or genPageNav skips its feature loop.
	v.Set("Expires", strconv.FormatInt(time.Now().AddDate(1, 0, 0).Unix(), 10))
	v.Set("UserEmail", "someone"+seed+"@example.com")
	v.Set("UserTier", "Vintage")
	v.Set("Signature", "aGVsbG8gd29ybGQgdGhpcyBpcyBhIGZha2UgaG1hYyBzaWduYXR1cmU=")
	return base64.StdEncoding.EncodeToString([]byte(v.Encode()))
}

func TestGetParamFromSig(t *testing.T) {
	sig := benchSig("")
	if got := GetParamFromSig(sig, "UserTier"); got != "Vintage" {
		t.Errorf("UserTier = %q, want Vintage", got)
	}
	if got := GetParamFromSig(sig, "Search"); got != "true" {
		t.Errorf("Search = %q, want true", got)
	}
	if got := GetParamFromSig(sig, "NoSuchParam"); got != "" {
		t.Errorf("NoSuchParam = %q, want empty", got)
	}
	if got := GetParamFromSig("", "UserTier"); got != "" {
		t.Errorf("empty sig = %q, want empty", got)
	}
	if got := GetParamFromSig("not!!base64", "UserTier"); got != "" {
		t.Errorf("invalid sig = %q, want empty", got)
	}
	// Many distinct sigs (settings changes, many users) must all read back
	// correctly, whatever reuse the parsing path may employ.
	for i := range 600 {
		s := benchSig(strconv.Itoa(i))
		want := "someone" + strconv.Itoa(i) + "@example.com"
		if got := GetParamFromSig(s, "UserEmail"); got != want {
			t.Fatalf("sig %d: UserEmail = %q, want %q", i, got, want)
		}
	}
}

// Meaningful under -race: page requests read the same sig from the handler
// goroutine while API calls with other sigs run alongside.
func TestGetParamFromSigConcurrent(t *testing.T) {
	shared := benchSig("shared")
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 500 {
				GetParamFromSig(shared, "UserTier")
				GetParamFromSig(benchSig(strconv.Itoa(g*1000+i)), "UserEmail")
			}
		})
	}
	wg.Wait()
	if got := GetParamFromSig(shared, "UserTier"); got != "Vintage" {
		t.Errorf("shared sig after churn = %q, want Vintage", got)
	}
}

// One sig-param read, as handlers do for their feature flags.
func BenchmarkGetParamFromSig(b *testing.B) {
	sig := benchSig("")
	b.ReportAllocs()
	for b.Loop() {
		GetParamFromSig(sig, "UserEmail")
	}
}

// The full nav build for a signed-in user, as every handler runs it (and as
// the signing middleware ran it a second time).
func BenchmarkGenPageNav(b *testing.B) {
	sig := benchSig("")
	b.ReportAllocs()
	for b.Loop() {
		genPageNav(testSite, nil, "Search", sig)
	}
}

// A grant's Overrides applies after its tier's own table, so it wins on the
// keys it names and leaves everything else the tier set untouched; nil
// overrides, a grant's usual case, change nothing; and an override can turn
// on a page the tier never granted, for that one signed user.
func TestApplyACL(t *testing.T) {
	for _, tc := range []struct {
		name            string
		tier, overrides map[string]map[string]string
		want            map[string]string
	}{
		{
			"overrides win",
			map[string]map[string]string{"Search": {"SearchOfflineMode": "false"}, "Upload": {"UploadOptimizer": "true"}},
			map[string]map[string]string{"Search": {"SearchOfflineMode": "true"}},
			map[string]string{"SearchOfflineMode": "true", "UploadOptimizer": "true", "Search": "true", "Upload": "true"},
		},
		{
			"nil overrides",
			map[string]map[string]string{"Search": {"SearchOfflineMode": "false"}}, nil,
			map[string]string{"SearchOfflineMode": "false", "Search": "true"},
		},
		{
			"a new page",
			map[string]map[string]string{"Search": {}}, map[string]map[string]string{"Global": {}},
			map[string]string{"Search": "true", "Global": "true"},
		},
	} {
		v := url.Values{}
		applyACL(v, tc.tier)
		applyACL(v, tc.overrides)
		for key, want := range tc.want {
			if got := v.Get(key); got != want {
				t.Errorf("%s: %s = %q, want %q", tc.name, key, got, want)
			}
		}
	}
}

func TestRenewalValue(t *testing.T) {
	for o, want := range map[renewalOutcome]string{
		renewalNotRenewed: "not_renewed", renewalRenewed: "renewed", renewalEnded: "ended",
		renewalRefused: "refused", renewalGone: "gone", renewalSessionGone: "session_gone",
	} {
		if got := renewalValue(o); got != want {
			t.Errorf("renewalValue(%d) = %q, want %q", o, got, want)
		}
	}
	entry, _ := observability.Lookup("auth.renew")
	if len(entry.Enum) != 6 {
		t.Errorf("auth.renew has %d values for 6 outcomes", len(entry.Enum))
	}
}

func TestHandoffPurpose(t *testing.T) {
	for p, want := range map[string]string{
		apihandoff.PurposeTrial: "trial", apihandoff.PurposeLogin: "login", "": "unknown", "x": "unknown",
	} {
		if got := handoffPurpose(p); got != want {
			t.Errorf("handoffPurpose(%q) = %q, want %q", p, got, want)
		}
	}
}

// A callback with no code, or for a login this browser did not start.
func TestACallbackThatCannotLogInIsCounted(t *testing.T) {
	captureAdminLog(t)
	rows := withFeatureCounter(t)
	r := httptest.NewRequest(http.MethodGet, "/auth", nil)
	r.Host = "mtgban.com"
	testSite.Auth(httptest.NewRecorder(), r)
	r = httptest.NewRequest(http.MethodGet, "/auth?code=x&state=%2F%3Bn1", nil)
	r.Host = "mtgban.com"
	testSite.Auth(httptest.NewRecorder(), r)
	got := rows.rows()
	wantRow(t, got, "", "auth.login", "no_code", 1)
	wantRow(t, got, "", "auth.login", "not_started", 1)
}

// A code Patreon will not exchange is a failed login; a handoff's is not one.
func TestACallbackPatreonFailedIsCounted(t *testing.T) {
	setGatewaySecret(t, "handoff-secret")
	handoffSetup(t)
	rows := withFeatureCounter(t)
	state := handoffStatePrefix + url.Values{"p": {apihandoff.PurposeTrial}, "n": {"n1"}}.Encode()
	for _, q := range []string{"code=x&state=%2F%3Bn1", url.Values{"code": {"x"}, "state": {state}}.Encode()} {
		r := httptest.NewRequest(http.MethodGet, "/auth?"+q, nil)
		r.Host = "mtgban.com"
		r.AddCookie(&http.Cookie{Name: loginCookie, Value: "n1"})
		testSite.Auth(httptest.NewRecorder(), r)
	}
	got := rows.rows()
	wantRow(t, got, "", "auth.login", "fail_patreon", 1)
	wantRow(t, got, "refused", "apiplans.handoff", "trial", 1)
	if n := len(find(got, "auth.login")); n != 1 {
		t.Errorf("auth.login rows = %d, want the site login's only", n)
	}
}

func TestLogoutIsCounted(t *testing.T) {
	rows := withFeatureCounter(t)
	testSite.Home(httptest.NewRecorder(), siteRequest("/?errmsg=logout"))
	testSite.User(httptest.NewRecorder(), accountPost("logout-everywhere"))
	got := rows.rows()
	wantRow(t, got, "", "auth.logout", "here", 1)
	wantRow(t, got, "", "auth.logout", "everywhere", 1)
}

func TestRefreshIsCounted(t *testing.T) {
	rows := withFeatureCounter(t)
	testSite.User(httptest.NewRecorder(), accountPost("refresh"))
	got := rows.rows()
	wantRow(t, got, "", "account.refresh", "", 1)
	wantNoRow(t, got, "auth.renew")
}

// A cross-site post is refused before it is read, and counts nothing.
func TestARefusedAccountPostIsNotCounted(t *testing.T) {
	rows := withFeatureCounter(t)
	r := accountPost("refresh")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	testSite.User(httptest.NewRecorder(), r)
	wantNoRow(t, rows.rows(), "account.refresh")
}

// accountPost is a same-origin press of action on the Account page.
func accountPost(action string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/user", strings.NewReader(url.Values{"action": {action}}.Encode()))
	r.Host = "mtgban.com"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	return r
}

func TestAPIPlansViewIsCounted(t *testing.T) {
	shown := ""
	for _, p := range apiProducts.Packages {
		if !p.IsHistory() {
			shown = p.Key
		}
	}
	rows := withFeatureCounter(t)
	for _, target := range []string{"/api-plans", "/api-plans?invite=x", "/api-plans?change=1", "/api-plans?package=" + shown, "/api-plans?package=bogus"} {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.Header.Set("Sec-Fetch-Dest", "document")
		testSite.APIPlans(httptest.NewRecorder(), r)
	}
	r := httptest.NewRequest(http.MethodGet, "/api-plans", nil)
	r.Header.Set("Sec-Fetch-Dest", "empty")
	testSite.APIPlans(httptest.NewRecorder(), r)
	got := rows.rows()
	wantRow(t, got, "", "apiplans.view", "plain", 2)
	wantRow(t, got, "", "apiplans.view", "prefilled", 3)
}

func TestHandoffStepsAreCounted(t *testing.T) {
	t.Run("start", func(t *testing.T) {
		setGatewaySecret(t, "handoff-secret")
		handoffSetup(t)
		rows := withFeatureCounter(t)
		patreonRedirect(t, handoffStart(t, testSite.APILogin, "/api-login", ""))
		wantRow(t, rows.rows(), "start", "apiplans.handoff", "login", 1)
	})
	t.Run("off", func(t *testing.T) {
		setGatewaySecret(t, "")
		handoffSetup(t)
		rows := withFeatureCounter(t)
		handoffStart(t, testSite.APILogin, "/api-login", "")
		got := rows.rows()
		wantRow(t, got, "refused", "apiplans.handoff", "login", 1)
		if n := len(find(got, "apiplans.handoff")); n != 1 {
			t.Errorf("apiplans.handoff rows = %d, want the refusal only", n)
		}
	})
	t.Run("finish", func(t *testing.T) {
		setGatewaySecret(t, "handoff-secret")
		handoffSetup(t)
		rows := withFeatureCounter(t)
		handoffFinish(t, handoffState{purpose: apihandoff.PurposeLogin, nonce: "n1"}, "", ann, "Legacy", nil)
		handoffFinish(t, handoffState{purpose: apihandoff.PurposeTrial, nonce: "n1"}, "n1", ann, "Legacy", nil)
		handoffFinish(t, handoffState{purpose: "x", nonce: "n1"}, "n1", ann, "Legacy", nil)
		got := rows.rows()
		wantRow(t, got, "refused", "apiplans.handoff", "login", 1)
		wantRow(t, got, "ok", "apiplans.handoff", "trial", 1)
		wantRow(t, got, "refused", "apiplans.handoff", "unknown", 1)
	})
}

// Two presses of Refresh now: the first calls Patreon and renews, the second
// finds the sessions resting and counts no renewal.
func TestRenewalIsCountedAsItsOutcome(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)
	rows := withFeatureCounter(t)

	first := rig.account("refresh", browser(young, session)...)
	wantRedirect(t, first, "/user?refreshed=yes")
	renewed := setCookies(first)[signatureCookie].Value
	second := rig.account("refresh", browser(renewed, session)...)
	wantRedirect(t, second, "/user?refreshed=no")

	got := rows.rows()
	wantRow(t, got, "", "auth.renew", "renewed", 1)
	if n := len(find(got, "auth.renew")); n != 1 {
		t.Errorf("auth.renew rows = %d, want the one call to Patreon", n)
	}
	wantRow(t, got, "", "account.refresh", "", 2)
}

// Two presses at once: the one turned away by the held lease counts nothing.
func TestARenewalTurnedAwayAtTheLeaseIsNotCounted(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)
	rows := withFeatureCounter(t)

	other := make(chan struct{})
	rig.stub.beforeToken = func() { holdUntil(t, other) }
	var finished atomic.Int32
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			rig.account("refresh", browser(young, session)...)
			if finished.Add(1) == 1 {
				close(other)
			}
		})
	}
	wg.Wait()

	got := rows.rows()
	if rig.stub.calls() != 1 {
		t.Fatalf("%d refreshes, want one", rig.stub.calls())
	}
	wantRow(t, got, "", "auth.renew", "renewed", 1)
	if n := len(find(got, "auth.renew")); n != 1 {
		t.Errorf("auth.renew rows = %d, want the one call to Patreon", n)
	}
}

// A login Patreon names a pledged reader for is ok; one with no pledge is fail_tier;
// one whose tier lookup Patreon fails is fail_patreon.
func TestALoginIsCountedByItsEnd(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	rig.stub.token = &stubAnswer{http.StatusOK, `{"access_token":"access-x","refresh_token":"refresh-x","expires_in":100,"scope":"identity","token_type":"Bearer"}`}
	rows := withFeatureCounter(t)

	nonce := &http.Cookie{Name: loginCookie, Value: "n1"}
	testSite.Auth(httptest.NewRecorder(), rig.request(http.MethodGet, "/auth?code=x&state=%2F%3Bn1", nonce))
	rig.stub.member = &stubAnswer{http.StatusBadGateway, ""}
	failed := httptest.NewRecorder()
	testSite.Auth(failed, rig.request(http.MethodGet, "/auth?code=x&state=%2F%3Bn1", nonce))
	if where := failed.Header().Get("Location"); where != "/?errmsg=TierNotFound" {
		t.Errorf("a failed tier lookup went to %q", where)
	}
	rig.stub.member = nil
	rig.stub.membership = false
	testSite.Auth(httptest.NewRecorder(), rig.request(http.MethodGet, "/auth?code=x&state=%2F%3Bn1", nonce))

	got := rows.rows()
	wantRow(t, got, "", "auth.login", "ok", 1)
	wantRow(t, got, "", "auth.login", "fail_patreon", 1)
	wantRow(t, got, "", "auth.login", "fail_tier", 1)
}

// Pledge reads this deployment's grant list and admin log: a grant decides a
// reader's tier without asking Patreon, however its email is cased, and the
// admin log says so.
func TestPledgeReadsTheDeploymentsGrantsAndLog(t *testing.T) {
	savedAccess := Access
	t.Cleanup(func() { Access = savedAccess })
	files := map[string]string{
		"acl":    `{}`,
		"grants": `[{"email":"Ann@Example.com","name":"Ann","category":"friend","tier":"Vintage"}]`,
	}
	Access = access.New(access.Hooks{
		Open: func(_ context.Context, path string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(files[path])), nil
		},
	})
	err := Access.Load(context.Background(), access.Sources{TablePath: "acl", GrantsPath: "grants"})
	if err != nil {
		t.Fatal(err)
	}

	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	savedLog := LogPages["Admin"]
	t.Cleanup(func() { LogPages["Admin"] = savedLog })
	var logged strings.Builder
	LogPages["Admin"] = log.New(&logged, "", 0)

	user := &pledge.User{UserID: "u1", Email: "ann@example.com"}
	tier, _, granted, verdict, err := Pledge.Resolve(context.Background(), nil, user)
	if err != nil || verdict != pledge.Entitled || !granted || tier != "Vintage" {
		t.Errorf("Resolve = %q granted %v verdict %v error %v, want the grant's Vintage", tier, granted, verdict, err)
	}
	if !strings.Contains(logged.String(), "Granted Ann (Ann@Example.com) Vintage tier for friend") {
		t.Errorf("admin log %q does not name the grant", logged.String())
	}

	user = &pledge.User{UserID: "u2", Email: "bob@example.com"}
	_, _, granted, verdict, err = Pledge.Resolve(context.Background(), nil, user)
	if err != nil || verdict != pledge.NotEntitled || granted {
		t.Errorf("Resolve for a reader with no grant or membership = granted %v verdict %v error %v, want not entitled", granted, verdict, err)
	}
}

// anyTierNav installs one page granted to the ACL "Any" tier (with a
// sub-page) and one gated page, and returns the handler enforceSigning
// wraps, whose body carries marker. The ACL knows the open page by its
// registry key, which its name does not match, as with the Screener.
func anyTierNav(t *testing.T, marker string) http.Handler {
	t.Helper()
	savedNavs, savedOrder := ExtraNavs, OrderNav
	savedLimiter, savedOpen, savedAnon, savedAccess := UserRateLimiter, OpenUserRateLimiter, AnonRateLimiter, Access
	t.Cleanup(func() {
		ExtraNavs, OrderNav = savedNavs, savedOrder
		UserRateLimiter, OpenUserRateLimiter, AnonRateLimiter, Access = savedLimiter, savedOpen, savedAnon, savedAccess
	})
	UserRateLimiter = ratelimit.NewLimiter(UserRequestsPerSec, 1)
	OpenUserRateLimiter = ratelimit.NewLimiter(OpenUserRequestsPerSec, 2)
	AnonRateLimiter = ratelimit.NewLimiter(AnonRequestsPerSec, AnonRequestBurst)
	withSigMode(t, true, true)
	ExtraNavs = map[string]*NavElem{
		"Open": {Name: "Open (Beta)", Link: "/open", Page: "home.html", SubPages: []NavElem{
			{Name: "OpenSub", Link: "/open-sub", ShouldHide: func(*site) bool { return true }},
		}},
		"Gated": {Name: "Gated", Link: "/gated", Page: "home.html"},
	}
	OrderNav = []string{"Open", "Gated"}

	files := map[string]string{
		"acl":    `{"Any": {"Open": {}}, "Legacy": {"Open": {}, "Gated": {}}}`,
		"grants": `[]`,
	}
	Access = access.New(access.Hooks{
		Open: func(_ context.Context, path string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(files[path])), nil
		},
	})
	if err := Access.Load(context.Background(), access.Sources{TablePath: "acl", GrantsPath: "grants"}); err != nil {
		t.Fatal(err)
	}
	return enforceSigning(testSite, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(marker))
	}))
}

// withBrowserToken gives req a browser check token for its address.
func withBrowserToken(req *http.Request) {
	token := browserToken(limitedAddress(req), time.Now().Add(time.Hour).Unix())
	req.AddCookie(&http.Cookie{Name: browserCookie, Value: token})
}

func TestAnyTierPageNeedsNoSignature(t *testing.T) {
	const marker = "ANY-BODY"
	handler := anyTierNav(t, marker)

	for _, path := range []string{"/open", "/open-sub"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		withBrowserToken(req)
		handler.ServeHTTP(rec, req)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), marker) {
			t.Errorf("%s: %d %q", path, rec.Code, rec.Body.String())
		}
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/gated", nil))
	if strings.Contains(rec.Body.String(), marker) {
		t.Error("gated page served without a signature")
	}
}

// An open page counts a reader with no signature by address, past a burst of
// AnonRequestBurst, and a signed reader against OpenUserRateLimiter, whose
// burst of 2 here outlasts UserRateLimiter's 1.
// A throttled reader gets the refusal page, served 200 like the page limiter's.
// A cookie that ran out within grace_days, with its session, names its reader
// as signing reads it: no browser check, and the reader's own budget. Past
// grace_days or with no session it names nobody.
func TestOpenPageRateLimit(t *testing.T) {
	const marker = "ANY-BODY"
	handler := anyTierNav(t, marker)
	t.Setenv("BAN_SECRET", "test-secret")
	renewalConfig(t, infrastructure.PatreonRenewal{AfterDays: 8, GraceDays: 3}, "client-id")
	savedDB := UserStateDB
	t.Cleanup(func() { UserStateDB = savedDB })
	UserStateDB = &userstate.Client{}
	signed := signedAs(t, url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}}, time.Now().Add(time.Hour))
	lapsed := signedAs(t, url.Values{"UserEmail": {"lapsed@example.com"}, "UserTier": {"Test"}}, time.Now().Add(-time.Hour))
	stale := signedAs(t, url.Values{"UserEmail": {"stale@example.com"}, "UserTier": {"Test"}}, time.Now().Add(-4*24*time.Hour))

	served := func(addr, sig string) bool {
		req := httptest.NewRequest("GET", "/open", nil)
		req.RemoteAddr = addr
		if sig != "" {
			req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
			req.AddCookie(&http.Cookie{Name: "BAN_SESSION", Value: "session"})
		} else {
			withBrowserToken(req)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return strings.Contains(rec.Body.String(), marker)
	}

	for i := range AnonRequestBurst {
		if !served("203.0.113.7:1000", "") {
			t.Fatalf("anonymous request %d within the burst was refused", i+1)
		}
	}
	for _, tc := range []struct {
		name, addr, sig string
		want            bool
	}{
		{"anonymous past the burst", "203.0.113.7:2000", "", false},
		{"another address", "203.0.113.8:1000", "", true},
		{"signed, from the throttled address", "203.0.113.7:3000", signed, true},
		{"signed, within OpenUserRateLimiter's burst of 2", "203.0.113.7:4000", signed, true},
		{"signed, past it", "203.0.113.7:5000", signed, false},
		{"in grace, from the throttled address", "203.0.113.7:6000", lapsed, true},
		{"in grace, within the burst of 2", "203.0.113.7:7000", lapsed, true},
		{"in grace, past it", "203.0.113.7:8000", lapsed, false},
		{"past grace_days, at another address", "203.0.113.9:1000", stale, false},
	} {
		got := served(tc.addr, tc.sig)
		if got != tc.want {
			t.Errorf("%s: page served %v, want %v", tc.name, got, tc.want)
		}
	}

	// A lapsed cookie with no session to renew it names nobody.
	unrenewable := signedAs(t, url.Values{"UserEmail": {"nosession@example.com"}, "UserTier": {"Test"}}, time.Now().Add(-time.Hour))
	req := httptest.NewRequest("GET", "/open", nil)
	req.RemoteAddr = "203.0.113.10:1000"
	req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: unrenewable})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), marker) {
		t.Error("in grace with no session: page served, want the browser check")
	}
}

func TestAnyTierPageIsInNavForEveryone(t *testing.T) {
	anyTierNav(t, "")
	pageVars := genPageNav(testSite, httptest.NewRequest("GET", "/open", nil), "Open", "")
	var names []string
	for _, n := range pageVars.Nav {
		names = append(names, n.Name)
	}
	joined := strings.Join(names, ",")
	if !strings.Contains(joined, "Open") {
		t.Errorf("nav %s lacks the Any-tier page", joined)
	}
	if strings.Contains(joined, "OpenSub") || strings.Contains(joined, "Gated") {
		t.Errorf("nav %s shows a hidden sub-page or a gated page to an anonymous reader", joined)
	}
}

// pageTokenValid says the browser check page in body sets a token that holds
// for a request from addr.
func pageTokenValid(body, addr string) bool {
	_, rest, ok := strings.Cut(body, browserCookie+"=")
	if !ok {
		return false
	}
	token, _, _ := strings.Cut(rest, ";")
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = addr
	req.AddCookie(&http.Cookie{Name: browserCookie, Value: token})
	return browserTokenValid(req)
}

// retimed moves a browser check token's expiry a day on, keeping its HMAC.
func retimed(token string) string {
	expires, mac, _ := strings.Cut(token, ".")
	n, _ := strconv.ParseInt(expires, 10, 64)
	return fmt.Sprintf("%d.%s", n+86400, mac)
}

// tokenFrom is the browser check token for a request from remote.
func tokenFrom(remote string, expires time.Time) string {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = remote
	return browserToken(limitedAddress(req), expires.Unix())
}

// An open page answers a client with no signature and no browser token with
// the check page, unless it says it is a bot or a link previewer; the page
// itself goes to anyone who carries a token for their address, an IPv6 one
// by its /64, or a signature. A method the page does not take is refused
// before the check, and a POST it takes is checked like a GET.
func TestNeedsBrowserCheck(t *testing.T) {
	const marker = "ANY-BODY"
	handler := anyTierNav(t, marker)
	// Every row comes from one address; the open page limit is not under test.
	AnonRateLimiter = ratelimit.NewLimiter(AnonRequestsPerSec, 100)
	t.Setenv("BAN_SECRET", "test-secret")
	signed := signedAs(t, url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}}, time.Now().Add(time.Hour))
	const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/153.0.0.0 Safari/537.36"

	for _, tc := range []struct {
		name, method, ua, cookie, value, addr string
		checked, refused, canPOST             bool
	}{
		{name: "browser", method: "GET", ua: chrome, checked: true},
		{name: "no user agent", method: "GET", checked: true},
		{name: "browser token", method: "GET", ua: chrome, cookie: browserCookie, value: browserToken(limitedAddress(httptest.NewRequest("GET", "/", nil)), time.Now().Add(time.Hour).Unix())},
		{name: "made-up cookie", method: "GET", ua: chrome, cookie: browserCookie, value: "1", checked: true},
		{name: "token for another address", method: "GET", ua: chrome, cookie: browserCookie, value: browserToken("203.0.113.9", time.Now().Add(time.Hour).Unix()), checked: true},
		{name: "expired token", method: "GET", ua: chrome, cookie: browserCookie, value: browserToken(limitedAddress(httptest.NewRequest("GET", "/", nil)), time.Now().Add(-time.Minute).Unix()), checked: true},
		{name: "token with a later expiry written in", method: "GET", ua: chrome, cookie: browserCookie, value: retimed(browserToken(limitedAddress(httptest.NewRequest("GET", "/", nil)), time.Now().Add(-time.Minute).Unix())), checked: true},
		{name: "signed", method: "GET", ua: chrome, cookie: "BAN_SIG", value: signed},
		{name: "forged signature", method: "GET", ua: chrome, cookie: "BAN_SIG", value: "Zm9vPWJhcg==", checked: true},
		{name: "declared bot", method: "GET", ua: "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)"},
		{name: "Apple previewer", method: "GET", ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_1) AppleWebKit/601.2.4 (KHTML, like Gecko) Version/9.0.1 Safari/601.2.4 facebookexternalhit/1.1 Facebot Twitterbot/1.0"},
		{name: "WhatsApp previewer", method: "GET", ua: "WhatsApp/2.23.20.0 A"},
		{name: "Bluesky previewer", method: "GET", ua: "Mozilla/5.0 (compatible; Bluesky Cardyb/1.1; +mailto:support@bsky.app)"},
		{name: "token from the same /64", method: "GET", ua: chrome, cookie: browserCookie, value: tokenFrom("[2001:db8::1]:1234", time.Now().Add(time.Hour)), addr: "[2001:db8::2]:1234"},
		{name: "token from another /64", method: "GET", ua: chrome, cookie: browserCookie, value: tokenFrom("[2001:db8:0:1::1]:1234", time.Now().Add(time.Hour)), addr: "[2001:db8::2]:1234", checked: true},
		{name: "post to a page that takes none", method: "POST", ua: chrome, refused: true},
		{name: "head", method: "HEAD", ua: chrome, refused: true},
		{name: "put", method: "PUT", ua: chrome, refused: true},
		{name: "post to a page that takes it", method: "POST", ua: chrome, canPOST: true, checked: true},
		{name: "post with a token to a page that takes it", method: "POST", ua: chrome, cookie: browserCookie, value: tokenFrom("192.0.2.7:1234", time.Now().Add(time.Hour)), addr: "192.0.2.7:1234", canPOST: true},
	} {
		ExtraNavs["Open"].CanPOST = tc.canPOST
		req := httptest.NewRequest(tc.method, "/open", nil)
		if tc.addr != "" {
			req.RemoteAddr = tc.addr
		}
		req.Header.Set("User-Agent", tc.ua)
		if tc.cookie != "" {
			req.AddCookie(&http.Cookie{Name: tc.cookie, Value: tc.value})
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		body := rec.Body.String()
		if tc.refused {
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s: status %d, want 405", tc.name, rec.Code)
			}
			continue
		}
		gotChecked := rec.Code == http.StatusForbidden && pageTokenValid(body, req.RemoteAddr) && strings.Contains(body, `<a href="/">log in with Patreon</a>`)
		if gotChecked != tc.checked || strings.Contains(body, marker) == tc.checked {
			t.Errorf("%s: status %d, check page %v, page served %v; want check page %v", tc.name, rec.Code, gotChecked, strings.Contains(body, marker), tc.checked)
		}
	}

	// Dev without signature checks lets everything through, as adminOnly does.
	withSigMode(t, true, false)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/open", nil))
	if !strings.Contains(rec.Body.String(), marker) {
		t.Errorf("dev without -sig: status %d, page not served", rec.Code)
	}
}

// A page open to everyone names no user in the navbar, found in the ACL by
// its registry key as navOffers and the signing gate find it.
func TestAnyTierPageNamesNoUser(t *testing.T) {
	anyTierNav(t, "")
	for _, c := range []struct{ page, user string }{
		{"Open (Beta)", ""},
		{"Gated", "Anonymous"},
	} {
		got := genPageNav(testSite, nil, c.page, "").UserNav.Short
		if got != c.user {
			t.Errorf("%s: user %q, want %q", c.page, got, c.user)
		}
	}
}

// The navbar offers no page the registry lacks, such as a misspelt name,
// even on a development build, which offers every page it has.
func TestNavOffersNoUnknownPage(t *testing.T) {
	withSigMode(t, true, false)
	if navOffers(testSite, url.Values{}, "NoSuchPage") {
		t.Error("the navbar offers a page the registry lacks")
	}
}

// signing records an open page and a signed gated page once each, and a
// refused request not at all.
func TestSigningRecordsEachPageOnce(t *testing.T) {
	handler := anyTierNav(t, "BODY")
	// The verifier hashes only SignedFields, built from the real nav.
	savedFields := SignedFields
	SignedFields = append(slices.Clone(SignedFields), "Gated")
	t.Cleanup(func() { SignedFields = savedFields })
	signed := signedAs(t, url.Values{"UserTier": {"Legacy"}, "Gated": {"true"}}, time.Now().Add(time.Hour))

	for _, c := range []struct {
		path, sig string
		want      int
	}{
		{"/open", "", 1},
		{"/gated", signed, 1},
		{"/gated", "", 0},
	} {
		hits := countHits(t)
		req := httptest.NewRequest(http.MethodGet, c.path, nil)
		withBrowserToken(req)
		if c.sig != "" {
			req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: c.sig})
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if len(*hits) != c.want {
			t.Errorf("%s signed=%v: hits %v, want %d (body %q)", c.path, c.sig != "", *hits, c.want, rec.Body.String())
		}
	}
}

func TestUserRateLimitAllowsDeferredPagePair(t *testing.T) {
	// The limiter the server uses, on a key no request sends, fresh each run.
	key := fmt.Sprintf("test:deferred-page-pair:%d", time.Now().UnixNano())

	for request := 1; request <= UserRequestBurst; request++ {
		if !UserRateLimiter.Allow(key) {
			t.Fatalf("request %d was rate limited", request)
		}
	}
	if UserRateLimiter.Allow(key) {
		t.Errorf("request %d was allowed, want burst limit %d", UserRequestBurst+1, UserRequestBurst)
	}
}

// An invite link names nobody, so it is limited by its own signature rather
// than in the bucket every request with no signature shares - and not by the
// address, which a client can rotate through X-Forwarded-For.
func TestUserRateLimitGivesAnInviteItsOwnBucket(t *testing.T) {
	signingEnabled(t, true)
	savedLimiter := UserRateLimiter
	t.Cleanup(func() { UserRateLimiter = savedLimiter })
	UserRateLimiter = ratelimit.NewLimiter(UserRequestsPerSec, UserRequestBurst)

	reached := 0
	handler := enforceSigning(testSite, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached++
	}))

	for range UserRequestBurst + 1 {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/limited", nil))
	}

	invite := sign("Pioneer", nil, nil, time.Hour)
	for i := range UserRequestBurst + 2 {
		req := httptest.NewRequest(http.MethodGet, "/limited", nil)
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i))
		req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: invite})
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	if reached != UserRequestBurst {
		t.Errorf("an invite reached the page %d times in one burst, want %d", reached, UserRequestBurst)
	}
}

// A forged cookie naming a subscriber's email is limited in the shared bucket,
// not theirs: however many such requests arrive, the subscriber's own burst is
// still whole.
func TestUserRateLimitKeepsAForgedEmailOutOfItsOwnersBucket(t *testing.T) {
	signingEnabled(t, true)
	savedLimiter := UserRateLimiter
	t.Cleanup(func() { UserRateLimiter = savedLimiter })
	UserRateLimiter = ratelimit.NewLimiter(UserRequestsPerSec, UserRequestBurst)

	reached := 0
	handler := enforceSigning(testSite, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached++
	}))
	serve := func(sig string) {
		req := httptest.NewRequest(http.MethodGet, "/limited", nil)
		req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}

	ann := &pledge.User{Email: "ann@example.com", FullName: "Ann", EmailVerified: true}
	forged := url.Values{"UserEmail": {"ann@example.com"}, "Expires": {"99999999999"}, "Signature": {"forged"}}
	for range UserRequestBurst + 1 {
		serve(base64.StdEncoding.EncodeToString([]byte(forged.Encode())))
	}
	for range UserRequestBurst {
		serve(sign("Pioneer", ann, nil, time.Hour))
	}
	if reached != UserRequestBurst {
		t.Errorf("ann reached the page %d times after forged requests in her name, want %d", reached, UserRequestBurst)
	}
}

// apiLimited serves the API middleware a fresh one-request limiter and reports,
// for each request, whether it got through.
func apiLimited(t *testing.T, reqs ...*http.Request) []bool {
	t.Helper()
	prevLimiter := APIRateLimiter
	t.Cleanup(func() {
		APIRateLimiter = prevLimiter
	})
	APIRateLimiter = ratelimit.NewLimiter(rate.Every(time.Hour), 1)

	h := enforceAPISigning(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	var got []bool
	for _, req := range reqs {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		got = append(got, rec.Code != http.StatusTooManyRequests)
	}
	return got
}

// What nginx hands the site: the client's own X-Forwarded-For with the peer
// it saw appended, and the socket on loopback.
func viaNginx(target, clientXFF, peer string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.RemoteAddr = "127.0.0.1:40000"
	xff := peer
	if clientXFF != "" {
		xff = clientXFF + ", " + peer
	}
	req.Header.Set("X-Forwarded-For", xff)
	req.Header.Set("X-Real-Ip", peer)
	return req
}

// A caller who writes a new X-Forwarded-For on each request still spends
// one bucket: the key is the peer nginx appended.
func TestAPIRateLimitIgnoresASpoofedForwardedFor(t *testing.T) {
	withSigMode(t, false, true)
	got := apiLimited(t,
		viaNginx("/api/mtgban/stores.json", "203.0.113.1", "198.51.100.7"),
		viaNginx("/api/mtgban/stores.json", "203.0.113.2", "198.51.100.7"),
	)
	if !got[0] || got[1] {
		t.Errorf("allowed %v, want the second spoofed request limited", got)
	}
}

// The API gateway replaces X-Forwarded-For with the client it resolved, so
// a request it signed is keyed on that first entry, not on the gateway's
// own address, and its customers keep a bucket each.
func TestAPIRateLimitKeysGatewayRequestsOnTheirClient(t *testing.T) {
	withSigMode(t, false, true)
	withAPIUserSecret(t, apiGatewayUser, "gateway-secret")
	sig := url.QueryEscape(apisig.Mint([]byte("gateway-secret"), signatureLink(), apisig.Claims{
		API:     "ALL_ACCESS",
		Fields:  url.Values{"UserEmail": {apiGatewayUser}},
		Expires: time.Now().Add(time.Hour).Unix(),
	}))
	target := "/api/mtgban/stores.json?sig=" + sig
	const gateway = "198.51.100.50"
	got := apiLimited(t,
		viaNginx(target, "203.0.113.1", gateway),
		viaNginx(target, "203.0.113.2", gateway),
		viaNginx(target, "203.0.113.2", gateway),
	)
	if !got[0] || !got[1] || got[2] {
		t.Errorf("allowed %v, want one request per gateway client", got)
	}

	// A signature the gateway did not make keeps the peer's key.
	forged := url.QueryEscape(apisig.Mint([]byte("not-the-secret"), signatureLink(), apisig.Claims{
		API:     "ALL_ACCESS",
		Fields:  url.Values{"UserEmail": {apiGatewayUser}},
		Expires: time.Now().Add(time.Hour).Unix(),
	}))
	got = apiLimited(t,
		viaNginx("/api/mtgban/stores.json?sig="+forged, "203.0.113.1", "198.51.100.7"),
		viaNginx("/api/mtgban/stores.json?sig="+forged, "203.0.113.2", "198.51.100.7"),
	)
	if !got[0] || got[1] {
		t.Errorf("forged gateway signature: allowed %v, want the second limited", got)
	}
}

// What App Platform hands the site: the socket on its private ingress, the
// client in DO-Connecting-IP, and X-Forwarded-For ending with a public hop
// that many clients share.
func viaAppPlatform(target, clientXFF, client string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.RemoteAddr = "10.244.0.9:40000"
	xff := client + ", 172.70.1.1"
	if clientXFF != "" {
		xff = clientXFF + ", " + xff
	}
	req.Header.Set("X-Forwarded-For", xff)
	req.Header.Set("DO-Connecting-IP", client)
	return req
}

// With $BAN_CLIENT_IP_HEADER set, each client keeps its own bucket though
// they share the last X-Forwarded-For hop, and a spoofed first entry still
// spends the client's.
func TestAPIRateLimitKeysAppPlatformOnTheConnectingIP(t *testing.T) {
	withSigMode(t, false, true)
	t.Setenv("BAN_CLIENT_IP_HEADER", "DO-Connecting-IP")
	got := apiLimited(t,
		viaAppPlatform("/api/mtgban/stores.json", "203.0.113.1", "198.51.100.7"),
		viaAppPlatform("/api/mtgban/stores.json", "203.0.113.2", "198.51.100.7"),
		viaAppPlatform("/api/mtgban/stores.json", "", "198.51.100.8"),
	)
	if want := []bool{true, false, true}; !slices.Equal(got, want) {
		t.Errorf("allowed %v, want %v", got, want)
	}

	// Unset, as behind nginx, the header the client sent is ignored.
	t.Setenv("BAN_CLIENT_IP_HEADER", "")
	spoofed := func(client string) *http.Request {
		req := viaNginx("/api/mtgban/stores.json", "", "198.51.100.7")
		req.Header.Set("DO-Connecting-IP", client)
		return req
	}
	got = apiLimited(t, spoofed("203.0.113.1"), spoofed("203.0.113.2"))
	if !got[0] || got[1] {
		t.Errorf("unset: allowed %v, want the second limited", got)
	}
}

// An IPv6 caller holds a whole /64, so the limiter counts the /64, not each
// address in it; IPv4 addresses keep a bucket each.
func TestAPIRateLimitKeysIPv6OnItsSlash64(t *testing.T) {
	withSigMode(t, false, true)
	got := apiLimited(t,
		viaNginx("/api/mtgban/stores.json", "", "2001:db8:1:2::1"),
		viaNginx("/api/mtgban/stores.json", "", "2001:db8:1:2:aaaa:bbbb:cccc:dddd"),
		viaNginx("/api/mtgban/stores.json", "", "2001:db8:1:3::1"),
		viaNginx("/api/mtgban/stores.json", "", "198.51.100.7"),
		viaNginx("/api/mtgban/stores.json", "", "198.51.100.8"),
	)
	if want := []bool{true, false, true, true, true}; !slices.Equal(got, want) {
		t.Errorf("allowed %v, want %v", got, want)
	}
}

// Picking the key reads only the query string: a POST the limiter refuses
// must not have had its body parsed first.
func TestAPIRateLimitDoesNotParseTheBodyFirst(t *testing.T) {
	withSigMode(t, false, true)
	withAPIUserSecret(t, apiGatewayUser, "gateway-secret")
	post := func() *http.Request {
		req := viaNginx("/api/mtgban/stores.json", "203.0.113.1", "198.51.100.7")
		req.Method = http.MethodPost
		req.Body = io.NopCloser(strings.NewReader("sig=x&pad=" + strings.Repeat("a", 1<<16)))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}
	first, refused := post(), post()
	got := apiLimited(t, first, refused)
	if !got[0] || got[1] {
		t.Fatalf("allowed %v, want the second limited", got)
	}
	if refused.Form != nil || refused.PostForm != nil {
		t.Error("the refused request's body was parsed before the limiter")
	}
}

// clientAddress keeps an IPv6 address whole, where the limiter keys on its
// /64, and reads $BAN_CLIENT_IP_HEADER the same way.
func TestClientAddressKeepsTheWholeAddress(t *testing.T) {
	withSigMode(t, false, true)
	req := viaNginx("/invite/abcdefgh", "", "2001:db8:1:2:aaaa:bbbb:cccc:dddd")
	ip, err := clientAddress(req)
	if err != nil || ip.String() != "2001:db8:1:2:aaaa:bbbb:cccc:dddd" {
		t.Errorf("clientAddress = %v, %v", ip, err)
	}
	masked, err := apiLimitAddress(req)
	if err != nil || masked.String() != "2001:db8:1:2::" {
		t.Errorf("apiLimitAddress = %v, %v", masked, err)
	}

	t.Setenv("BAN_CLIENT_IP_HEADER", "DO-Connecting-IP")
	ip, err = clientAddress(viaAppPlatform("/invite/abcdefgh", "203.0.113.1", "198.51.100.7"))
	if err != nil || ip.String() != "198.51.100.7" {
		t.Errorf("App Platform: clientAddress = %v, %v", ip, err)
	}
}

func TestAuthRedirect(t *testing.T) {
	tests := []struct {
		name  string
		state string
		want  string
	}{
		{
			name:  "removes error from relative path",
			state: "/?errmsg=TierNotFound;baninc",
			want:  "/",
		},
		{
			name:  "preserves other query parameters",
			state: "/search?q=sol&errmsg=UserNotFound;baninc",
			want:  "/search?q=sol",
		},
		{
			name:  "preserves fragments",
			state: "/search?q=sol&errmsg=UserNotFound#results;baninc",
			want:  "/search?q=sol#results",
		},
		{
			name:  "empty state goes home",
			state: ";baninc",
			want:  "/",
		},
		{
			name:  "rejects absolute URL",
			state: "https://evil.example/?errmsg=TierNotFound;baninc",
			want:  "/",
		},
		{
			name:  "rejects protocol relative URL",
			state: "//evil.example/?errmsg=TierNotFound;baninc",
			want:  "/",
		},
		{
			name:  "rejects backslash host separator",
			state: `/\\evil.example/?errmsg=TierNotFound;baninc`,
			want:  "/",
		},
		{
			name:  "logout goes home",
			state: "https://mtgban.com/?errmsg=logout;baninc",
			want:  "/",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := authRedirect(tt.state); got != tt.want {
				t.Fatalf("authRedirect(%q) = %q, want %q", tt.state, got, tt.want)
			}
		})
	}
}

// startLogin follows a Log in link for path on mtgban.com, as a browser
// holding cookies, and returns the state it sends Patreon and the nonce
// cookie it sets.
func startLogin(t *testing.T, path string, cookies ...*http.Cookie) (string, *http.Cookie) {
	t.Helper()
	req := siteRequest("/auth?login=" + url.QueryEscape(path))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	testSite.Auth(rec, req)
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusFound || !strings.HasPrefix(loc.String(), patreonAuthorizeURL+"?") {
		t.Fatalf("status %d location %q, want Patreon's authorize page", rec.Code, rec.Header().Get("Location"))
	}
	if got := loc.Query().Get("redirect_uri"); got != "https://mtgban.com/auth" {
		t.Errorf("redirect_uri = %q", got)
	}
	nonce := setCookies(rec)[loginCookie]
	if nonce == nil {
		t.Fatal("no login cookie set")
	}
	return loc.Query().Get("state"), nonce
}

// A site login finishes in the browser that started it, back at the page it
// began on, and in no other: that one lands on the home page's message with
// nothing exchanged and nobody signed in.
func TestALoginFinishesWhereItStarted(t *testing.T) {
	signingEnabled(t, true)
	captureAdminLog(t)
	renewalConfig(t, renewalBlock, "client-id")
	savedDB := UserStateDB
	t.Cleanup(func() { UserStateDB = savedDB })
	UserStateDB = nil
	stub := newPatreonStub(t, nil, ann)
	stub.token = &stubAnswer{http.StatusOK, `{"access_token":"access-x","refresh_token":"refresh-x","expires_in":100,"scope":"identity","token_type":"Bearer"}`}
	state, nonce := startLogin(t, "/search?q=sol ring&errmsg=TierNotFound#top")
	if !nonce.HttpOnly || !nonce.Secure || nonce.SameSite != http.SameSiteLaxMode || nonce.Path != "/auth" || nonce.Domain != "" || nonce.MaxAge <= 0 {
		t.Errorf("login cookie %+v", nonce)
	}
	// A second tab's login leaves the first one's able to finish
	second, again := startLogin(t, "/graded?q=a;b", nonce)
	if again.Value != nonce.Value {
		t.Error("a second login replaced the first one's nonce")
	}
	_, other := startLogin(t, "/")
	if other.Value == nonce.Value {
		t.Error("two browsers were given one nonce")
	}

	for _, tc := range []struct {
		name, state string
		cookie      *http.Cookie
		want        string
	}{
		{"first tab", state, nonce, "/search?q=sol+ring#top"},
		{"second tab", second, nonce, "/graded?q=a"},
		{"no cookie", state, nil, "/?errmsg=LoginNotStarted"},
		{"another browser", state, other, "/?errmsg=LoginNotStarted"},
		{"state with no nonce", "/search;", nonce, "/?errmsg=LoginNotStarted"},
		{"no nonce and no cookie", "/search;", nil, "/?errmsg=LoginNotStarted"},
		{"no state", "", nil, "/?errmsg=LoginNotStarted"},
	} {
		calls := stub.calls()
		req := siteRequest("/auth?code=x&state=" + url.QueryEscape(tc.state))
		if tc.cookie != nil {
			req.AddCookie(tc.cookie)
		}
		rec := httptest.NewRecorder()
		testSite.Auth(rec, stub.reach(req))
		refused := strings.Contains(tc.want, "errmsg")
		if got := rec.Header().Get("Location"); rec.Code != http.StatusFound || got != tc.want {
			t.Errorf("%s: status %d location %q, want %q", tc.name, rec.Code, got, tc.want)
		}
		if signedIn := setCookies(rec)[signatureCookie] != nil; signedIn == refused {
			t.Errorf("%s: signed in %v", tc.name, signedIn)
		}
		if refused && stub.calls() != calls {
			t.Errorf("%s: Patreon was asked", tc.name)
		}
	}
}

const iPhoneUserAgent = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1"

// The page a refused login lands on says so and offers a new one, on a
// desktop and on a phone.
func TestALoginNotStartedHereCanBeRetried(t *testing.T) {
	handoffSetup(t)
	withSigMode(t, true, true) // dev, to render from the templates on disk
	for _, ua := range []string{"", iPhoneUserAgent} {
		req := siteRequest("/?errmsg=LoginNotStarted")
		req.Header.Set("User-Agent", ua)
		rec := httptest.NewRecorder()
		testSite.Home(rec, req)
		for _, want := range []string{"That login did not finish in this browser.", `return "/auth?login=" + `, `href="javascript:window.location = getPatreonURL(`} {
			if !strings.Contains(rec.Body.String(), want) {
				t.Errorf("user agent %q: the page lacks %q", ua, want)
			}
		}
	}
}

// A login that cannot be sent to Patreon goes home with the reason.
func TestALoginWithNoPatreonClientGoesHome(t *testing.T) {
	handoffSetup(t)
	Config().Patreon.Client = nil
	rec := httptest.NewRecorder()
	testSite.Auth(rec, siteRequest("/auth?login=%2Fsearch"))
	if got := rec.Header().Get("Location"); rec.Code != http.StatusFound || got != "/?errmsg=TokenNotFound" {
		t.Errorf("status %d location %q, want home with the reason", rec.Code, got)
	}
}

// openUserStateClient opens the Postgres the userstate tests use, when
// USERSTATE_TEST is set, and closes it after the test.
func openUserStateClient(t *testing.T) *userstate.Client {
	t.Helper()
	if os.Getenv("USERSTATE_TEST") == "" {
		t.Skip("USERSTATE_TEST not set; skipping DB integration test")
	}
	// USERSTATE_TEST_HOST, _PORT, _USER, _PASSWORD and _DB name the server,
	// each defaulting to the local one's.
	port, err := strconv.Atoi(userStateTestEnv("USERSTATE_TEST_PORT", "5432"))
	if err != nil {
		t.Fatalf("USERSTATE_TEST_PORT: %v", err)
	}
	client, err := userstate.NewClient(userstate.SQLConfig{
		Host: userStateTestEnv("USERSTATE_TEST_HOST", "127.0.0.1"), Port: port, User: userStateTestEnv("USERSTATE_TEST_USER", "mtgban"),
		Password: userStateTestEnv("USERSTATE_TEST_PASSWORD", "mtgban"), DBName: userStateTestEnv("USERSTATE_TEST_DB", "user_state"), SSLMode: "disable",
	})
	if err != nil {
		t.Fatalf("userstate.NewClient: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// testUserStateDB serves the test's own client as UserStateDB for the test.
func testUserStateDB(t *testing.T) *userstate.Client {
	t.Helper()
	client := openUserStateClient(t)
	saved := UserStateDB
	UserStateDB = client
	t.Cleanup(func() { UserStateDB = saved })
	return client
}

// userStateTestEnv is the named variable when it is set, empty included, else def.
func userStateTestEnv(name, def string) string {
	v, ok := os.LookupEnv(name)
	if !ok {
		return def
	}
	return v
}

// captureAdminLog sends the admin log to the returned builder for the test.
func captureAdminLog(t *testing.T) *strings.Builder {
	t.Helper()
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	saved := LogPages["Admin"]
	t.Cleanup(func() { LogPages["Admin"] = saved })
	var logged strings.Builder
	LogPages["Admin"] = log.New(&logged, "", 0)
	return &logged
}

// sessionReader is a Patreon reader no other test shares a row with; the
// rows their logins leave are deleted after the test.
func sessionReader(t *testing.T, db *userstate.Client, name string) *pledge.User {
	t.Helper()
	user := &pledge.User{
		UserID:        fmt.Sprintf("patreon-%s-%d", name, time.Now().UnixNano()),
		Email:         fmt.Sprintf("%s-%d@example.com", name, time.Now().UnixNano()),
		FullName:      "Session " + name,
		EmailVerified: true,
	}
	if db != nil {
		t.Cleanup(func() {
			// t.Context() is already canceled when a cleanup runs
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := db.DeletePatreonSessions(ctx, userstate.HashEmail(user.Email))
			if err != nil {
				t.Errorf("deleting %s's sessions: %v", name, err)
			}
		})
	}
	return user
}

// loginOf is the session row a login of user leaves holding token, issued
// to the client the tests configure.
func loginOf(user *pledge.User, token string) userstate.PatreonLogin {
	return userstate.PatreonLogin{
		EmailHash:    userstate.HashEmail(user.Email),
		PatreonUser:  user.UserID,
		ClientID:     "client-id",
		RefreshToken: token,
	}
}

// siteRequest is a browser's request for path on mtgban.com.
func siteRequest(path string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = "mtgban.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	return req
}

// siteLogin runs the callback's site half for the reader Patreon named,
// as a browser on mtgban.com that started the login at state, holding
// cookies.
func siteLogin(t *testing.T, state string, user *pledge.User, refreshToken string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	signingEnabled(t, false)
	req := siteRequest("/auth?code=x")
	for _, c := range cookies {
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	rec := httptest.NewRecorder()
	testSite.finishSiteLogin(rec, req, state, user, "Legacy", nil, false, patreonLogin{
		clientID:     "client-id",
		refreshToken: refreshToken,
		exchanged:    time.Now(),
	})
	return rec
}

// siteLogout is the browser on mtgban.com asking for the logout page while
// it holds cookies.
func siteLogout(t *testing.T, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := siteRequest("/?errmsg=logout")
	for _, c := range cookies {
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	rec := httptest.NewRecorder()
	testSite.Home(rec, req)
	return rec
}

// setCookies is the Set-Cookie headers rec carries, by cookie name.
func setCookies(rec *httptest.ResponseRecorder) map[string]*http.Cookie {
	cookies := map[string]*http.Cookie{}
	for _, c := range rec.Result().Cookies() {
		cookies[c.Name] = c
	}
	return cookies
}

// sessionRow is a patreon_sessions row as the login left it.
type sessionRow struct {
	id, token string
	daysLeft  float64
}

// sessionRowsOf is the sessions emailHash holds.
func sessionRowsOf(t *testing.T, db *userstate.Client, emailHash string) []sessionRow {
	t.Helper()
	rows, err := db.DB().QueryContext(t.Context(), `
		SELECT session_id, refresh_token, extract(epoch FROM expires_at - now()) / 86400
		  FROM patreon_sessions WHERE email_hash = $1`, emailHash)
	if err != nil {
		t.Fatalf("reading the sessions: %v", err)
	}
	defer rows.Close()
	var got []sessionRow
	for rows.Next() {
		var row sessionRow
		err = rows.Scan(&row.id, &row.token, &row.daysLeft)
		if err != nil {
			t.Fatalf("scanning a session: %v", err)
		}
		got = append(got, row)
	}
	if rows.Err() != nil {
		t.Fatalf("reading the sessions: %v", rows.Err())
	}
	return got
}

// sessionCookieWant checks the BAN_SESSION cookie a login set, and returns it.
func sessionCookieWant(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cookie := setCookies(rec)[sessionCookie]
	if cookie == nil {
		t.Fatalf("no %s cookie in %v", sessionCookie, rec.Header()["Set-Cookie"])
	}
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "mtgban.com" {
		t.Errorf("session cookie %+v, want HttpOnly Secure Lax on mtgban.com at /", cookie)
	}
	if cookie.MaxAge != signatureCookieDays*24*60*60 {
		t.Errorf("session cookie lives %ds, want %d days", cookie.MaxAge, signatureCookieDays)
	}
	if cookie.Value == "" {
		t.Error("session cookie holds no id")
	}
	return cookie
}

// A login with a refresh token keeps a row for it and binds the browser to
// the row with an HttpOnly cookie beside the signature.
func TestFinishSiteLoginKeepsASession(t *testing.T) {
	db := testUserStateDB(t)
	captureAdminLog(t)
	user := sessionReader(t, db, "keeps")

	rec := siteLogin(t, "/upload", user, "refresh-keeps")
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/upload" {
		t.Errorf("status %d to %q, want a redirect to /upload", rec.Code, rec.Header().Get("Location"))
	}
	cookies := setCookies(rec)
	if cookies[signatureCookie] == nil || len(rec.Result().Cookies()) != 2 {
		t.Fatalf("cookies %v, want %s and %s", rec.Header()["Set-Cookie"], signatureCookie, sessionCookie)
	}
	values, ok := signatureIsValid(cookies[signatureCookie].Value)
	if !ok || values.Get("UserEmail") != user.Email {
		t.Errorf("signature %v (valid %v) does not name %s", values, ok, user.Email)
	}
	session := sessionCookieWant(t, rec)

	rows := sessionRowsOf(t, db, userstate.HashEmail(user.Email))
	if len(rows) != 1 {
		t.Fatalf("%d rows for the reader, want 1", len(rows))
	}
	if rows[0].id != session.Value || rows[0].token != "refresh-keeps" {
		t.Errorf("row %+v does not match the cookie %q and the token", rows[0], session.Value)
	}
	if rows[0].daysLeft < 89 || rows[0].daysLeft > 90 {
		t.Errorf("row has %.1f days left, want the default 90", rows[0].daysLeft)
	}
}

// The deployment's max_session_days sets how long the row lasts.
func TestFinishSiteLoginSessionLastsMaxSessionDays(t *testing.T) {
	db := testUserStateDB(t)
	captureAdminLog(t)
	saved := Config().Config.PatreonRenewal
	t.Cleanup(func() { Config().Config.PatreonRenewal = saved })
	Config().Config.PatreonRenewal = infrastructure.PatreonRenewal{MaxSessionDays: 30}
	user := sessionReader(t, db, "capped")

	siteLogin(t, "", user, "refresh-capped")
	rows := sessionRowsOf(t, db, userstate.HashEmail(user.Email))
	if len(rows) != 1 || rows[0].daysLeft < 29 || rows[0].daysLeft > 30 {
		t.Errorf("rows %+v, want one with 30 days left", rows)
	}
}

// Each login is a session of its own.
func TestFinishSiteLoginKeepsOneSessionPerLogin(t *testing.T) {
	db := testUserStateDB(t)
	captureAdminLog(t)
	user := sessionReader(t, db, "twice")

	first := sessionCookieWant(t, siteLogin(t, "", user, "refresh-one"))
	second := sessionCookieWant(t, siteLogin(t, "", user, "refresh-two"))
	if first.Value == second.Value {
		t.Error("two logins share a session id")
	}
	rows := sessionRowsOf(t, db, userstate.HashEmail(user.Email))
	if len(rows) != 2 {
		t.Errorf("%d rows after two logins, want 2", len(rows))
	}
}

// A browser that logs in again gets a new session and loses the one its
// cookie named, so logout always has one row per browser to reach.
func TestFinishSiteLoginReplacesTheBrowsersSession(t *testing.T) {
	db := testUserStateDB(t)
	captureAdminLog(t)
	user := sessionReader(t, db, "relogin")

	first := sessionCookieWant(t, siteLogin(t, "", user, "refresh-first"))
	second := sessionCookieWant(t, siteLogin(t, "", user, "refresh-second", first))
	if first.Value == second.Value {
		t.Error("the re-login kept the old session id")
	}
	rows := sessionRowsOf(t, db, userstate.HashEmail(user.Email))
	if len(rows) != 1 || rows[0].id != second.Value || rows[0].token != "refresh-second" {
		t.Errorf("rows %+v, want only the re-login's", rows)
	}
}

// Without a database the login still signs the reader in, with the
// signature alone.
func TestFinishSiteLoginWithoutADatabase(t *testing.T) {
	captureAdminLog(t)
	saved := UserStateDB
	t.Cleanup(func() { UserStateDB = saved })
	UserStateDB = nil

	rec := siteLogin(t, "", sessionReader(t, nil, "nodb"), "refresh-nodb")
	cookies := rec.Result().Cookies()
	if rec.Code != http.StatusFound || len(cookies) != 1 || cookies[0].Name != signatureCookie {
		t.Errorf("status %d with cookies %v, want a redirect setting only %s", rec.Code, rec.Header()["Set-Cookie"], signatureCookie)
	}
}

// A login that carries no refresh token has nothing to keep.
func TestFinishSiteLoginWithoutARefreshToken(t *testing.T) {
	db := testUserStateDB(t)
	captureAdminLog(t)
	user := sessionReader(t, db, "notoken")

	rec := siteLogin(t, "", user, "")
	cookies := rec.Result().Cookies()
	if rec.Code != http.StatusFound || len(cookies) != 1 || cookies[0].Name != signatureCookie {
		t.Errorf("status %d with cookies %v, want a redirect setting only %s", rec.Code, rec.Header()["Set-Cookie"], signatureCookie)
	}
	rows := sessionRowsOf(t, db, userstate.HashEmail(user.Email))
	if len(rows) != 0 {
		t.Errorf("rows %+v, want none", rows)
	}
}

// A database that cannot take the row costs the login its session and
// nothing else: it is logged, without the token.
func TestFinishSiteLoginWithTheDatabaseDown(t *testing.T) {
	down := testUserStateDB(t)
	spare := openUserStateClient(t)
	logged := captureAdminLog(t)
	user := sessionReader(t, spare, "down")
	down.Close()

	rec := siteLogin(t, "", user, "refresh-down-secret")
	cookies := rec.Result().Cookies()
	if rec.Code != http.StatusFound || len(cookies) != 1 || cookies[0].Name != signatureCookie {
		t.Errorf("status %d with cookies %v, want a redirect setting only %s", rec.Code, rec.Header()["Set-Cookie"], signatureCookie)
	}
	if !strings.Contains(logged.String(), "CreatePatreonSession") {
		t.Errorf("log %q does not name the failure", logged.String())
	}
	if strings.Contains(logged.String(), "refresh-down-secret") {
		t.Errorf("log %q holds the refresh token", logged.String())
	}
	rows := sessionRowsOf(t, spare, userstate.HashEmail(user.Email))
	if len(rows) != 0 {
		t.Errorf("rows %+v, want none", rows)
	}
}

// Logging out deletes the row the browser's cookie names, and only that one,
// and clears the cookies with the attributes they were set with.
func TestLogoutDeletesTheSession(t *testing.T) {
	db := testUserStateDB(t)
	captureAdminLog(t)
	user := sessionReader(t, db, "logout")
	hash := userstate.HashEmail(user.Email)

	login := siteLogin(t, "", user, "refresh-here")
	siteLogin(t, "", user, "refresh-elsewhere")
	set := setCookies(login)
	session := sessionCookieWant(t, login)

	rec := siteLogout(t, set[signatureCookie], session)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Errorf("status %d to %q, want a redirect home", rec.Code, rec.Header().Get("Location"))
	}
	rows := sessionRowsOf(t, db, hash)
	if len(rows) != 1 || rows[0].token != "refresh-elsewhere" {
		t.Errorf("rows %+v, want only the other login's", rows)
	}
	checkLogoutClears(t, rec, set)
}

// checkLogoutClears expects the logout to drop each cookie a login set, by
// the name, domain and path that set it.
func checkLogoutClears(t *testing.T, rec *httptest.ResponseRecorder, set map[string]*http.Cookie) {
	t.Helper()
	cleared := setCookies(rec)
	if len(rec.Result().Cookies()) != 2 {
		t.Errorf("cookies %v, want a clear each for %s and %s", rec.Header()["Set-Cookie"], signatureCookie, sessionCookie)
	}
	for _, name := range []string{signatureCookie, sessionCookie} {
		dropped := cleared[name]
		if dropped == nil {
			t.Errorf("no clear for %s in %v", name, rec.Header()["Set-Cookie"])
			continue
		}
		if dropped.MaxAge >= 0 || dropped.Value != "" {
			t.Errorf("%s clear %+v does not drop the cookie", name, dropped)
		}
		want := set[name]
		if dropped.Domain != want.Domain || dropped.Path != want.Path || dropped.Secure != want.Secure || dropped.HttpOnly != want.HttpOnly || dropped.SameSite != want.SameSite {
			t.Errorf("%s clear %+v does not match what set it, %+v", name, dropped, want)
		}
	}
}

// With the database down, logging out still clears the browser's cookies,
// and the row waits for the prune.
func TestLogoutWithTheDatabaseDown(t *testing.T) {
	down := testUserStateDB(t)
	spare := openUserStateClient(t)
	logged := captureAdminLog(t)
	user := sessionReader(t, spare, "logoutdown")
	login := siteLogin(t, "", user, "refresh-logoutdown")
	set := setCookies(login)
	session := sessionCookieWant(t, login)
	down.Close()

	rec := siteLogout(t, set[signatureCookie], session)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Errorf("status %d to %q, want a redirect home", rec.Code, rec.Header().Get("Location"))
	}
	checkLogoutClears(t, rec, set)
	if !strings.Contains(logged.String(), "DeletePatreonSession") {
		t.Errorf("log %q does not name the failure", logged.String())
	}
	rows := sessionRowsOf(t, spare, userstate.HashEmail(user.Email))
	if len(rows) != 1 {
		t.Errorf("rows %+v, want the one the prune will reclaim", rows)
	}
}

// A browser with no session, or a site with no database, is logged out all
// the same.
func TestLogoutWithoutASession(t *testing.T) {
	captureAdminLog(t)
	saved := UserStateDB
	t.Cleanup(func() { UserStateDB = saved })
	UserStateDB = nil

	set := setCookies(siteLogin(t, "", sessionReader(t, nil, "nosession"), ""))
	set[sessionCookie] = sessionCookieFor(siteRequest("/"), "an-id", 60)

	rec := siteLogout(t, set[signatureCookie], &http.Cookie{Name: sessionCookie, Value: "an-id-with-no-database"})
	checkLogoutClears(t, rec, set)
	rec = siteLogout(t, set[signatureCookie])
	checkLogoutClears(t, rec, set)
}

// The prune job deletes the sessions past their cap and keeps the rest.
func TestPrunePatreonSessionsKeepsLiveSessions(t *testing.T) {
	db := testUserStateDB(t)
	setTestJobs(t)
	expired := sessionReader(t, db, "expired")
	live := sessionReader(t, db, "live")
	_, err := db.DB().ExecContext(t.Context(), `
		INSERT INTO patreon_sessions (session_id, email_hash, patreon_user, client_id, refresh_token, expires_at)
		VALUES ('expired-session-id', $1, 'patreon-expired', 'client-id', 'refresh-expired', now() - interval '1 hour')`,
		userstate.HashEmail(expired.Email))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.CreatePatreonSession(t.Context(), loginOf(live, "refresh-live"), 0, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	prunePatreonSessions()

	expiredRows := sessionRowsOf(t, db, userstate.HashEmail(expired.Email))
	if len(expiredRows) != 0 {
		t.Errorf("expired session survived: %+v", expiredRows)
	}
	liveRows := sessionRowsOf(t, db, userstate.HashEmail(live.Email))
	if len(liveRows) != 1 {
		t.Errorf("live session pruned: %+v", liveRows)
	}
	row := jobRow(t, jobPatreonSessions)
	if !regexp.MustCompile(`^[1-9][0-9]* pruned$`).MatchString(row.Result) || row.Problem != "" {
		t.Errorf("job reported %q, problem %q, want a count of at least one", row.Result, row.Problem)
	}
}

// Without a database the prune job has nothing to do.
func TestPrunePatreonSessionsWithoutADatabase(t *testing.T) {
	setTestJobs(t)
	saved := UserStateDB
	t.Cleanup(func() { UserStateDB = saved })
	UserStateDB = nil

	prunePatreonSessions()
	for _, row := range backgroundJobs.Rows() {
		if row.Name == jobPatreonSessions {
			t.Errorf("job reported without a database: %+v", row)
		}
	}
}

// The prune is scheduled where the site has a database, beside the upload
// shares', and nowhere else.
func TestPatreonSessionsPruneIsScheduledWithADatabase(t *testing.T) {
	saved := UserStateDB
	t.Cleanup(func() { UserStateDB = saved })

	for _, tc := range []struct {
		name string
		db   *userstate.Client
		want bool
	}{
		{"with a database", &userstate.Client{}, true},
		{"without one", nil, false},
	} {
		setTestJobs(t)
		UserStateDB = tc.db
		testSite.scheduleCrons()

		scheduled := map[string]bool{}
		for _, row := range backgroundJobs.Rows() {
			scheduled[row.Name] = true
		}
		if scheduled[jobPatreonSessions] != tc.want || scheduled[jobUploadShares] != tc.want {
			t.Errorf("%s: patreon sessions %v, upload shares %v, want both %v", tc.name, scheduled[jobPatreonSessions], scheduled[jobUploadShares], tc.want)
		}
		if !scheduled[jobStaleness] {
			t.Errorf("%s: the schedule is missing the jobs every site runs", tc.name)
		}
	}
}

// signedAs mints a signature the way sign() does, over the fields given.
//
// Only SignedFields may appear: the verifier rebuilds what it hashes from
// that list alone, so anything else here is signed by this function and
// ignored by the check, which reads as a mismatch.
func signedAs(t *testing.T, fields url.Values, expires time.Time) string {
	t.Helper()
	data := fmt.Sprintf("GET%d%s%s", expires.Unix(), signatureLink(), fields.Encode())
	fields.Set("Expires", fmt.Sprint(expires.Unix()))
	fields.Set("Signature", signHMACSHA1Base64([]byte(os.Getenv("BAN_SECRET")), []byte(data)))
	return base64.StdEncoding.EncodeToString([]byte(fields.Encode()))
}

// signingEnabled turns the check on, since whether anything is verified at
// all is a global. dev keeps DevMode where the caller needs it: the link
// being signed for is read off it too, so minting and checking agree
// either way - but render() only reparses templates from disk while it is
// set, which is the only template cache a test binary has.
func signingEnabled(t *testing.T, dev bool) {
	t.Helper()
	withSigMode(t, dev, true)
	// The runtime puts this one back itself, including unsetting it again
	// where it was never set to begin with.
	t.Setenv("BAN_SECRET", "test-secret")
}

// A grant is only worth reading off a signature this host wrote. The point
// of the check is the tampered case: the whole of what a handler is allowed
// to believe travels in a cookie the reader holds, so a page asking "may
// this person upload" has to ask whether the answer was written here.
func TestSignatureIsValid(t *testing.T) {
	signingEnabled(t, false)

	granted := func() url.Values {
		return url.Values{"Upload": {"true"}, "UserTier": {"Pro"}}
	}

	t.Run("one this host wrote", func(t *testing.T) {
		v, ok := signatureIsValid(signedAs(t, granted(), time.Now().Add(time.Hour)))
		if !ok {
			t.Fatal("refused a signature it had just written")
		}
		if v.Get("Upload") != "true" {
			t.Errorf("Upload = %q, want true", v.Get("Upload"))
		}
	})

	t.Run("the same one, after it expires", func(t *testing.T) {
		if _, ok := signatureIsValid(signedAs(t, granted(), time.Now().Add(-time.Hour))); ok {
			t.Error("accepted an expired signature")
		}
	})

	t.Run("a grant added after the signing", func(t *testing.T) {
		// What somebody without the grant would do: take the signature
		// they were given and write the grant into it.
		raw, _ := base64.StdEncoding.DecodeString(
			signedAs(t, url.Values{"UserTier": {"Free"}}, time.Now().Add(time.Hour)),
		)
		v, _ := url.ParseQuery(string(raw))
		v.Set("Upload", "true")
		forged := base64.StdEncoding.EncodeToString([]byte(v.Encode()))

		values, ok := signatureIsValid(forged)
		if ok {
			t.Error("accepted a signature with a grant written into it")
		}
		// Readable, and not to be believed. A caller is handed these so it
		// can name who is being turned away, not so it can ask what they
		// are allowed to do.
		if values.Get("Upload") != "true" {
			t.Error("the values of a refused signature should still come back")
		}
	})

	t.Run("nothing at all", func(t *testing.T) {
		for _, sig := range []string{"", "not base64", "Zm9vPSUlJQ=="} {
			if _, ok := signatureIsValid(sig); ok {
				t.Errorf("accepted %q as a signature", sig)
			}
		}
	})
}

// emailFromCookie asks signedUserEmail about a request carrying sig, the
// way a browser would carry it.
func emailFromCookie(t *testing.T, sig string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/upload/handoff", nil)
	req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
	return signedUserEmail(req)
}

// signedUserEmail is the check's other caller. It answers only for a
// signature that passes.
func TestSignedUserEmailNeedsAValidSignature(t *testing.T) {
	signingEnabled(t, false)

	sig := signedAs(t, url.Values{"UserEmail": {"someone@example.test"}}, time.Now().Add(time.Hour))
	if got := emailFromCookie(t, sig); got != "someone@example.test" {
		t.Errorf("email = %q, want someone@example.test", got)
	}

	// A name written into somebody else's signature. It decodes and it has
	// not expired, so nothing but the HMAC tells the two apart.
	raw, _ := base64.StdEncoding.DecodeString(sig)
	v, _ := url.ParseQuery(string(raw))
	v.Set("UserEmail", "elsewhere@example.test")
	forged := base64.StdEncoding.EncodeToString([]byte(v.Encode()))

	if got := emailFromCookie(t, forged); got != "" {
		t.Errorf("email = %q for a rewritten signature, want empty", got)
	}
}

// A signature this host wrote that has run out is told it was logged out,
// with the way back in; one it never wrote is not.
func TestEnforceSigningTellsExpiredFromForged(t *testing.T) {
	signingEnabled(t, true)
	savedLimiter := UserRateLimiter
	t.Cleanup(func() { UserRateLimiter = savedLimiter })
	UserRateLimiter = ratelimit.NewLimiter(UserRequestsPerSec, UserRequestBurst)
	handler := enforceSigning(testSite, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	expired := signedAs(t, url.Values{"UserEmail": {"sub@example.com"}}, time.Now().Add(-time.Hour))
	v := parseSig(expired)
	v.Set("Signature", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	forged := base64.StdEncoding.EncodeToString([]byte(v.Encode()))

	for name, sig := range map[string]string{"expired": expired, "forged": forged} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/search?sig="+url.QueryEscape(sig), nil))
		// The page escapes the apostrophe in the message.
		loggedOut := strings.Contains(rec.Body.String(), html.EscapeString(ErrMsgExpired))
		if loggedOut != (name == "expired") {
			t.Errorf("%s: told it was logged out: %v", name, loggedOut)
		}
	}
}

// A ?sig= is kept as the cookie only once it checks out, by either wrapper:
// a forged one is refused or ignored, and has no business in the browser.
func TestOnlyACheckedSignatureIsKeptAsTheCookie(t *testing.T) {
	signingEnabled(t, true)
	savedLimiter := UserRateLimiter
	t.Cleanup(func() { UserRateLimiter = savedLimiter })
	UserRateLimiter = ratelimit.NewLimiter(UserRequestsPerSec, UserRequestBurst)

	valid := signedAs(t, url.Values{"UserEmail": {"sub@example.com"}, "UserTier": {"Test"}}, time.Now().Add(time.Hour))
	v := parseSig(valid)
	v.Set("Signature", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	forged := base64.StdEncoding.EncodeToString([]byte(v.Encode()))

	nothing := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	for name, wrapper := range map[string]http.Handler{
		"noSigning":      noSigning(nothing),
		"enforceSigning": enforceSigning(testSite, nothing),
	} {
		for sig, want := range map[string]bool{valid: true, forged: false} {
			rec := httptest.NewRecorder()
			wrapper.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/limited?sig="+url.QueryEscape(sig), nil))
			kept := false
			for _, c := range rec.Result().Cookies() {
				if c.Name != "BAN_SIG" {
					continue
				}
				kept = true
				if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
					t.Errorf("%s: kept the cookie with HttpOnly %v and SameSite %v, want HttpOnly and Lax", name, c.HttpOnly, c.SameSite)
				}
			}
			if kept != want {
				t.Errorf("%s: kept the cookie %v for a signature that checks out %v", name, kept, want)
			}
		}
	}
}

// cookieExpires is the date a cookie lasts to, which comes off the clock.
var cookieExpires = regexp.MustCompile(`Expires=[^;]+`)

// navigationAccept is what a browser asks for when it loads a page.
const navigationAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"

// Either wrapper serves a reader on the BAN_SIG cookie, writing nothing back,
// or on a link's signature, which it stores as BAN_SIG. A signature under any
// other cookie name is not read.
func TestSignatureCookieServesTheReader(t *testing.T) {
	signingEnabled(t, true)
	savedLimiter := UserRateLimiter
	t.Cleanup(func() { UserRateLimiter = savedLimiter })

	mint := func(email string, expires time.Time) string {
		return signedAs(t, url.Values{"UserEmail": {email}, "UserTier": {"Test"}}, expires)
	}
	valid := mint("a@example.com", time.Now().Add(time.Hour))
	other := mint("b@example.com", time.Now().Add(time.Hour))
	expired := mint("a@example.com", time.Now().Add(-time.Hour))
	v := parseSig(valid)
	v.Set("Signature", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	forged := base64.StdEncoding.EncodeToString([]byte(v.Encode()))

	stored := func(sig string) string {
		return "BAN_SIG=" + sig + "; Path=/; Domain=mtgban.com; Expires=DATE; HttpOnly; Secure; SameSite=Lax"
	}

	for _, tc := range []struct {
		name    string
		cookies []*http.Cookie
		query   string
		want    []string
		seen    string
	}{
		{"the cookie alone", []*http.Cookie{{Name: "BAN_SIG", Value: valid}},
			"", nil, valid},
		{"another cookie name", []*http.Cookie{{Name: "MTGBAN", Value: valid}},
			"", nil, ""},
		{"a cookie that has run out beside another name", []*http.Cookie{{Name: "BAN_SIG", Value: expired}, {Name: "MTGBAN", Value: valid}},
			"", nil, ""},
		{"a cookie that does not check out", []*http.Cookie{{Name: "BAN_SIG", Value: forged}},
			"", nil, ""},
		{"a link's signature beside a cookie", []*http.Cookie{{Name: "BAN_SIG", Value: other}},
			valid, []string{stored(valid)}, valid},
		{"a link's signature and nothing else", nil,
			valid, []string{stored(valid)}, valid},
	} {
		for wrapperName, wrap := range map[string]func(http.Handler) http.Handler{
			"noSigning":      noSigning,
			"enforceSigning": func(next http.Handler) http.Handler { return enforceSigning(testSite, next) },
		} {
			t.Run(wrapperName+"/"+tc.name, func(t *testing.T) {
				UserRateLimiter = ratelimit.NewLimiter(UserRequestsPerSec, UserRequestBurst)
				seen := ""
				handler := wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					seen = verifiedRequestSignature(r)
				}))

				target := "http://magic.mtgban.com/data/prices/"
				if tc.query != "" {
					target += "?sig=" + url.QueryEscape(tc.query)
				}
				req := cookieTestRequest(target, "https")
				req.Header.Set("Accept", navigationAccept)
				for _, c := range tc.cookies {
					req.AddCookie(c)
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				var got []string
				for _, line := range rec.Header().Values("Set-Cookie") {
					got = append(got, cookieExpires.ReplaceAllString(line, "Expires=DATE"))
				}
				if !slices.Equal(got, tc.want) {
					t.Errorf("Set-Cookie = %q, want %q", got, tc.want)
				}
				if seen != tc.seen {
					t.Errorf("the handler read %q, want %q", seen, tc.seen)
				}
				for _, c := range rec.Result().Cookies() {
					if c.Name != "BAN_SIG" {
						continue
					}
					left := time.Until(c.Expires)
					if left < 31*24*time.Hour-time.Minute || left > 31*24*time.Hour+time.Minute {
						t.Errorf("BAN_SIG lasts %v, want 31 days", left)
					}
				}
			})
		}
	}
}

// Logging out drops the signature and the renewal session: the last word on
// each is a clear, with the scope the cookie was set in.
func TestLogoutClearsTheLoginCookies(t *testing.T) {
	signingEnabled(t, true)
	valid := signedAs(t, url.Values{"UserEmail": {"a@example.com"}, "UserTier": {"Test"}}, time.Now().Add(time.Hour))
	const (
		clearSig     = "BAN_SIG=; Path=/; Domain=mtgban.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
		clearSession = "BAN_SESSION=; Path=/; Domain=mtgban.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
	)

	for name, cookies := range map[string][]*http.Cookie{
		"no cookie": nil,
		"signed in": {{Name: "BAN_SIG", Value: valid}},
	} {
		t.Run(name, func(t *testing.T) {
			req := cookieTestRequest("http://magic.mtgban.com/?errmsg=logout", "https")
			req.Header.Set("Accept", navigationAccept)
			for _, c := range cookies {
				req.AddCookie(c)
			}
			rec := httptest.NewRecorder()
			noSigning(http.HandlerFunc(testSite.Home)).ServeHTTP(rec, req)
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d, want a redirect", rec.Code)
			}

			last := map[string]string{}
			for _, line := range rec.Header().Values("Set-Cookie") {
				cookieName, _, _ := strings.Cut(line, "=")
				last[cookieName] = line
			}
			if last["BAN_SIG"] != clearSig || last["BAN_SESSION"] != clearSession {
				t.Errorf("last Set-Cookie per name = %q, want %q and %q", last, clearSig, clearSession)
			}
			if cookies == nil && !slices.Equal(rec.Header().Values("Set-Cookie"), []string{clearSession, clearSig}) {
				t.Errorf("Set-Cookie = %q, want the two clears and nothing else", rec.Header().Values("Set-Cookie"))
			}
		})
	}
}

// An unconfirmed email is flagged inside the signature: the pricing page and
// alerts read the flag, and deleting it breaks the HMAC like any other edit.
func TestTheUnconfirmedFlagIsSigned(t *testing.T) {
	signingEnabled(t, true)
	flagged := sign("Legacy", &pledge.User{Email: "victim@example.com", FullName: "Mallory"}, nil, DefaultSignatureDuration)
	v := parseSig(flagged)
	if v.Get("UserEmailUnverified") != "true" {
		t.Fatal("an unconfirmed email was not flagged")
	}
	v.Del("UserEmailUnverified")
	_, flaggedOK := signatureIsValid(flagged)
	_, strippedOK := signatureIsValid(base64.StdEncoding.EncodeToString([]byte(v.Encode())))
	if !flaggedOK || strippedOK {
		t.Errorf("flagged signature verifies: %v, with the flag deleted: %v", flaggedOK, strippedOK)
	}
}

// A /data/ route answers a refusal with a status and a JSON error a script
// can test; a page given the same refusal renders the error page.
func TestEnforceDataSigningRefusesWithAStatus(t *testing.T) {
	signingEnabled(t, true)
	savedLimiter := UserRateLimiter
	t.Cleanup(func() { UserRateLimiter = savedLimiter })
	reached := ""
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = r.URL.Path
	})
	serve := func(h http.Handler, target string) *httptest.ResponseRecorder {
		reached = ""
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		return rec
	}
	data, page := enforceDataSigning(testSite, next), enforceSigning(testSite, next)
	expired := url.QueryEscape(signedAs(t, url.Values{"UserEmail": {"sub@example.com"}}, time.Now().Add(-time.Hour)))

	UserRateLimiter = ratelimit.NewLimiter(1000, 1000)
	for _, tc := range []struct {
		target, body string
	}{
		{"/data/chart/ban:1", ErrMsg},
		{"/data/chart/ban:1?sig=" + expired, "logged out"},
		{"/data/prices/x?sig=not-base64!", ErrMsg},
	} {
		rec := serve(data, tc.target)
		if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") || !strings.Contains(rec.Body.String(), tc.body) || reached != "" {
			t.Errorf("%s: %d %q %q, reached %q; want 401 and a JSON error", tc.target, rec.Code, rec.Header().Get("Content-Type"), rec.Body.String(), reached)
		}
	}
	rec := serve(page, "/search?sig="+expired)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), html.EscapeString(ErrMsgExpired)) || reached != "" {
		t.Errorf("an expired page = %d, want the logged-out page", rec.Code)
	}

	UserRateLimiter = ratelimit.NewLimiter(0, 0)
	rec = serve(data, "/data/chart/ban:1")
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Errorf("a limited chart ask = %d %q, want 429 and a JSON error", rec.Code, rec.Body.String())
	}
	rec = serve(page, "/search")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Too Many Requests") {
		t.Errorf("a limited page = %d, want the error page", rec.Code)
	}
}

// A refused reader with no signature keeps the login button genPageNav gives
// them, whether the signature is missing or the rate limit ran out.
func TestAnUnsignedRefusalOffersTheLogin(t *testing.T) {
	signingEnabled(t, true)
	savedLimiter := UserRateLimiter
	t.Cleanup(func() { UserRateLimiter = savedLimiter })
	page := enforceSigning(testSite, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	for name, limiter := range map[string]*ratelimit.Limiter{
		"unsigned":     ratelimit.NewLimiter(1000, 1000),
		"rate limited": ratelimit.NewLimiter(0, 0),
	} {
		UserRateLimiter = limiter
		rec := httptest.NewRecorder()
		page.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://mtgban.com/search", nil))
		body := rec.Body.String()
		if !strings.Contains(body, "Log in") || strings.Contains(body, "Logout") {
			t.Errorf("%s: the refusal page offers no login", name)
		}
	}
}

// Every route under /data/ is behind the one wrapper, a path it does not
// serve included, so none of them answers a refusal with the error page.
func TestEveryDataRouteRefusesWithAStatus(t *testing.T) {
	signingEnabled(t, true)
	savedLimiter := UserRateLimiter
	t.Cleanup(func() { UserRateLimiter = savedLimiter })
	UserRateLimiter = ratelimit.NewLimiter(1000, 1000)
	h := enforceDataSigning(testSite, testSite.dataRoutes())
	expired := url.QueryEscape(signedAs(t, url.Values{"UserEmail": {"sub@example.com"}}, time.Now().Add(-time.Hour)))

	for _, p := range []string{"/data/chart/x", "/data/prices/x", "/data/sales/x", "/data/unknown"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://mtgban.com"+p+"?sig="+expired, nil))
		if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
			t.Errorf("%s: %d %q, want 401 and a JSON error", p, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
}

// An unsigned route bounds its body as a signed one does: a multipart post
// past MaxUploadBodySize does not parse, rather than spilling whole to disk,
// while one under it still does.
func TestNoSigningBoundsTheBody(t *testing.T) {
	for _, tc := range []struct {
		size  int
		parse bool
	}{
		{1 << 10, true},
		{MaxUploadBodySize + 1, false},
	} {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		part, err := mw.CreateFormFile("f", "big.bin")
		if err != nil {
			t.Fatal(err)
		}
		_, err = part.Write(bytes.Repeat([]byte("x"), tc.size))
		if err != nil {
			t.Fatal(err)
		}
		err = mw.Close()
		if err != nil {
			t.Fatal(err)
		}

		req := httptest.NewRequest(http.MethodPost, "/webhook/patreon", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		var fileErr error
		noSigning(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _, fileErr = r.FormFile("f")
		})).ServeHTTP(httptest.NewRecorder(), req)
		if (fileErr == nil) != tc.parse {
			t.Errorf("a %d-byte file: parsed %v, want %v (%v)", tc.size, fileErr == nil, tc.parse, fileErr)
		}
	}
}

// navWithHiddenSubPage installs a nav whose subpage hides itself, and
// returns a handler whose body carries the marker, so a test can tell
// whether the gated page was rendered.
func navWithHiddenSubPage(t *testing.T, parentLink, subLink, marker string) http.Handler {
	t.Helper()

	savedNavs, savedOrder := ExtraNavs, OrderNav
	savedLimiter := UserRateLimiter
	t.Cleanup(func() {
		ExtraNavs, OrderNav = savedNavs, savedOrder
		UserRateLimiter = savedLimiter
	})

	// These unsigned test requests use the shared empty-email key. Give each
	// helper invocation a fresh limiter so tests cannot affect one another.
	UserRateLimiter = ratelimit.NewLimiter(UserRequestsPerSec, UserRequestBurst)
	withSigMode(t, true, false)
	ExtraNavs = map[string]*NavElem{
		"Testing": {
			Name: "Testing",
			Link: parentLink,
			Page: "home.html",
			SubPages: []NavElem{
				{
					Name:       "Hidden",
					Link:       subLink,
					ShouldHide: func(*site) bool { return true },
				},
			},
		},
	}
	OrderNav = []string{"Testing"}

	return enforceSigning(testSite, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(marker))
	}))
}

// A hidden subpage answers with its notice alone, one document, and the
// gated handler does not run. A subpage picked by a query parameter hides
// only that query, not the page it hangs off, and a hidden subpage on a
// path of its own leaves its parent alone too.
func TestEnforceSigningHiddenSubPage(t *testing.T) {
	const marker = "PAGE-BODY-MARKER"
	for _, tc := range []struct {
		parent, sub, target string
		served              bool
	}{
		{"/newspaper", "/newspaper?page=syp", "/newspaper?page=syp", false},
		{"/newspaper", "/newspaper?page=syp", "/newspaper", true},
		{"/search", "/sealed", "/search", true},
	} {
		handler := navWithHiddenSubPage(t, tc.parent, tc.sub, marker)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest("GET", tc.target, nil))
		body := recorder.Body.String()
		if strings.Contains(body, marker) != tc.served {
			t.Errorf("%s with %s hidden: page served = %v, want %v", tc.target, tc.sub, !tc.served, tc.served)
		}
		if count := strings.Count(body, "</html>"); !tc.served && count != 1 {
			t.Errorf("%s: response holds %d documents, want exactly 1", tc.target, count)
		}
	}
}

// A valid signature in ?sig= gets a request past enforceSigning, which
// checks it first; the handler behind it reads that one, not a forged
// cookie the request carried beside it.
func TestEnforceSigningHandsOnTheSignatureItChecked(t *testing.T) {
	signingEnabled(t, true)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Arbitrage"] == nil {
		LogPages["Arbitrage"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Arbitrage") })
	}
	seedReverseScrapers(t, "card-a")

	sign := func(grants ...string) string {
		fields := url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}}
		for i := 0; i < len(grants); i += 2 {
			fields.Set(grants[i], grants[i+1])
		}
		return signedAs(t, fields, time.Now().Add(time.Hour))
	}
	forge := func(grants ...string) string {
		fields := url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}, "Expires": {"9999999999"}, "Signature": {"forged"}}
		for i := 0; i < len(grants); i += 2 {
			fields.Set(grants[i], grants[i+1])
		}
		return base64.StdEncoding.EncodeToString([]byte(fields.Encode()))
	}
	serve := func(h http.Handler, target, querySig, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target+"?sig="+url.QueryEscape(querySig), nil)
		req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: cookie})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Any handler behind it, whichever getter it reads, sees the ?sig= that
	// was checked: /data/prices/ reads its blocklists with no check of its own.
	query := sign()
	var seen string
	plain := enforceDataSigning(testSite, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = unverifiedSignature(r)
	}))
	serve(plain, "/data/prices/", query, forge("SearchDisabled", "NONE"))
	if seen != query {
		t.Error("the handler behind enforceSigning read the forged cookie, not the checked ?sig=")
	}

	// The raw card API checks the Admin grant itself too.
	raw := httptest.NewRequest(http.MethodGet, "/search/raw/card-a", nil)
	raw.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: forge("Admin", "true")})
	rawRec := httptest.NewRecorder()
	testSite.RawCardAPI(rawRec, raw)
	if rawRec.Code != http.StatusForbidden {
		t.Errorf("a forged Admin cookie on the raw card API: status %d, want 403", rawRec.Code)
	}

	reached := false
	debug := enforceSigning(testSite, adminOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	})))
	serve(debug, "/debug/pprof/", sign(), forge("Admin", "true"))
	if reached {
		t.Error("a forged Admin cookie beside a valid ?sig= reached /debug")
	}
	serve(debug, "/debug/pprof/", sign("Admin", "true"), "")
	if !reached {
		t.Error("an admin's ?sig= did not reach /debug")
	}

	arbit := enforceSigning(testSite, http.HandlerFunc(testSite.Arbit))
	const seller = `<span class="store-name">Reverse Shop</span>`
	rec := serve(arbit, "/arbit", sign("Arbit", "true", "ArbitEnabled", "ALL"), "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), seller) {
		t.Fatalf("a signed ArbitEnabled=ALL: status %d, seller listed %v", rec.Code, strings.Contains(rec.Body.String(), seller))
	}
	rec = serve(arbit, "/arbit", sign("Arbit", "true"), forge("Arbit", "true", "ArbitEnabled", "ALL"))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), seller) {
		t.Errorf("a forged ArbitEnabled=ALL beside a valid ?sig=: status %d, seller listed %v", rec.Code, strings.Contains(rec.Body.String(), seller))
	}
}

// The open pages draw the navbar off a checked signature too: a forged
// cookie claiming Arbit does not put Arbitrage in it.
func TestOpenPagesDrawTheNavFromACheckedSignature(t *testing.T) {
	signingEnabled(t, true)
	fields := url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}, "Arbit": {"true"}}
	signed := signedAs(t, fields, time.Now().Add(time.Hour))
	fields.Set("Signature", "forged")
	forged := base64.StdEncoding.EncodeToString([]byte(fields.Encode()))

	const link = `href="/arbit"`
	for path, handler := range map[string]http.HandlerFunc{
		"/":          testSite.Home,
		"/guide":     testSite.Guide,
		"/changelog": testSite.Changelog,
		"/privacy":   testSite.Privacy,
		"/api-terms": testSite.APITerms,
		"/offline":   testSite.OfflinePage,
	} {
		page := func(sig string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
			rec := httptest.NewRecorder()
			handler(rec, req)
			return rec
		}
		if rec := page(signed); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), link) {
			t.Fatalf("%s, a signed Arbit grant: status %d, Arbitrage in the nav %v", path, rec.Code, strings.Contains(rec.Body.String(), link))
		}
		if rec := page(forged); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), link) {
			t.Errorf("%s, a forged Arbit grant: status %d, Arbitrage in the nav %v", path, rec.Code, strings.Contains(rec.Body.String(), link))
		}
	}
}
