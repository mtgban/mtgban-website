package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/internal/addresscount"
	"github.com/mtgban/mtgban-website/observability"
	"github.com/mtgban/mtgban-website/ratelimit"
)

// withSignedAddresses gives the test counts with nothing in them.
func withSignedAddresses(t *testing.T) {
	t.Helper()
	savedAddresses, savedBrowsers := signedAddresses, signedBrowsers
	t.Cleanup(func() { signedAddresses, signedBrowsers = savedAddresses, savedBrowsers })
	signedAddresses, signedBrowsers = &addresscount.Counter{}, &addresscount.Counter{}
}

// A key counts the addresses it is used from, whatever account it names, an
// IPv6 /64 as one of them. A call with no key, one refused, one that names no
// account, as bantool's reloads do, and the gateway's, which signs for all its
// accounts, count nothing.
func TestKeyAddressesAreCounted(t *testing.T) {
	signingEnabled(t, false)
	hour := time.Now().Add(time.Hour)
	key := mintAPISig(t, "partner@example.com", "partner-secret", hour)
	other := mintAPISig(t, "partner@example.com", "partner-secret", hour.Add(time.Hour))
	expired := mintAPISig(t, "partner@example.com", "partner-secret", time.Now().Add(-time.Hour))
	gateway := mintAPISig(t, apiGatewayUser, "gateway-secret", hour)
	reload := mintAPISig(t, "", "site-secret", hour)

	for _, c := range []struct {
		name      string
		sigs      []string
		addresses []string
		want      map[string]int64
	}{
		{"one address", []string{key}, []string{"192.0.2.1", "192.0.2.1"}, map[string]int64{"1+": 1}},
		{"two addresses", []string{key}, []string{"192.0.2.1", "192.0.2.2"}, map[string]int64{"1+": 1, "2+": 1}},
		{"one /64", []string{key}, []string{"2001:db8::1", "2001:db8::2"}, map[string]int64{"1+": 1}},
		{"two keys of one account", []string{key, other}, []string{"192.0.2.1"}, map[string]int64{"1+": 2}},
		{"no key", []string{""}, []string{"192.0.2.1"}, nil},
		{"expired", []string{expired}, []string{"192.0.2.1"}, nil},
		{"gateway", []string{gateway}, []string{"192.0.2.1", "192.0.2.2"}, nil},
		{"no account", []string{reload}, []string{"192.0.2.1", "192.0.2.2"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			withSignedAddresses(t)
			rows := withFeatureCounter(t)
			for _, sig := range c.sigs {
				for _, address := range c.addresses {
					req := httptest.NewRequest(http.MethodGet, "/api/v2/all.json?sig="+url.QueryEscape(sig), nil)
					req.RemoteAddr = "[" + address + "]:1234"
					serveAPIRequest(t, "/api/v2/", req, noopHandler)
				}
			}
			got := rows.rows()
			wantStepRows(t, got, "signed.addresses", "api", c.want)
			if len(c.want) > 0 {
				wantAPIDims(t, got, "signed.addresses", "api-legacy", true)
			}
		})
	}
}

// A login counts its addresses over the open and the gated pages together,
// each under the device the address came with, and by its email, so another
// signature of the same reader adds to it. An invite, which has no email,
// counts by its signature, and a reader with no login not at all. The login's
// browsers count by the session each holds: one that moves between addresses
// is one browser, and one that holds no session, or no login, is none.
func TestReaderAddressesAreCounted(t *testing.T) {
	handler := anyTierNav(t, "BODY")
	t.Setenv("BAN_SECRET", "test-secret")
	savedFields := SignedFields
	SignedFields = append(slices.Clone(SignedFields), "Gated")
	t.Cleanup(func() { SignedFields = savedFields })
	UserRateLimiter, OpenUserRateLimiter = ratelimit.NewLimiter(1000, 1000), ratelimit.NewLimiter(1000, 1000)
	sigFor := func(email string, expires time.Duration) string {
		fields := url.Values{"UserTier": {"Legacy"}, "Gated": {"true"}}
		if email != "" {
			fields.Set("UserEmail", email)
		}
		return signedAs(t, fields, time.Now().Add(expires))
	}
	member, renewed := sigFor("reader@example.com", time.Hour), sigFor("reader@example.com", 2*time.Hour)
	invite := sigFor("", time.Hour)

	withSignedAddresses(t)
	rows := withFeatureCounter(t)
	for i, visit := range []struct {
		path, sig string
		phone     bool
		session   string
	}{
		{"/open", member, false, "laptop"}, // the member's first address
		{"/gated", member, true, "phone"},  // the second, and the second browser
		{"/open", renewed, false, "laptop"},
		{"/gated", renewed, false, ""},
		{"/open", member, true, "phone"},
		{"/gated", member, true, "phone"}, // the sixth
		{"/open", invite, false, ""},
		{"/gated", invite, true, "phone"},
		{"/open", "", false, "laptop"},
		{"/gated", "", false, ""},
	} {
		req := httptest.NewRequest(http.MethodGet, visit.path, nil)
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", i+1)
		withBrowserToken(req)
		if visit.sig != "" {
			req.AddCookie(&http.Cookie{Name: signatureCookie, Value: visit.sig})
		}
		if visit.session != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: visit.session})
		}
		if visit.phone {
			req.AddCookie(&http.Cookie{Name: "MobileView", Value: "true"})
		}
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}

	got := rows.rows()
	wantStepRows(t, got, "signed.addresses", "member_desktop", map[string]int64{"1+": 1})
	wantStepRows(t, got, "signed.addresses", "member_phone", map[string]int64{"2+": 1, "6+": 1})
	wantStepRows(t, got, "signed.addresses", "invite", map[string]int64{"1+": 1, "2+": 1})
	wantStepRows(t, got, "signed.addresses", "api", nil)
	wantStepRows(t, got, "signed.browsers", "member_desktop", map[string]int64{"1+": 1})
	wantStepRows(t, got, "signed.browsers", "member_phone", map[string]int64{"2+": 1})
	wantStepRows(t, got, "signed.browsers", "invite", nil)
}

// wantStepRows fails unless scope's counts of name are want.
func wantStepRows(t *testing.T, rows []observability.Row, name, scope string, want map[string]int64) {
	t.Helper()
	total := 0
	got := map[string]int64{}
	for _, row := range find(rows, name) {
		if row.Scope == scope {
			total++
			got[row.Value] += row.N
		}
	}
	for value, n := range want {
		if got[value] != n {
			t.Errorf("%s %s %s = %d, want %d", name, scope, value, got[value], n)
		}
	}
	if total != len(want) {
		t.Errorf("%s %s counts = %v, want %v", name, scope, got, want)
	}
}

// The registry takes every step the counts report.
func TestAddressStepsAreRegistered(t *testing.T) {
	for _, key := range []string{"signed.addresses", "signed.browsers"} {
		name, ok := observability.Lookup(key)
		if !ok {
			t.Fatalf("%s is not registered", key)
		}
		if len(name.Enum) != len(addresscount.Steps) {
			t.Errorf("%s: registered steps %v, want one for each of %v", key, name.Enum, addresscount.Steps)
		}
		for _, step := range addresscount.Steps {
			_, value, ok := name.Check("member_phone", addresscount.Label(step), observability.Validators{})
			if !ok || value != addresscount.Label(step) {
				t.Errorf("%s: %d is stored as %q (%v), want %q", key, step, value, ok, addresscount.Label(step))
			}
		}
	}
}
