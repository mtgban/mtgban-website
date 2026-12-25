package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/internal/honeypot"
	"github.com/mtgban/mtgban-website/internal/infrastructure"
	"github.com/mtgban/mtgban-website/userstate"
)

// Every base template and the browser check page carry the hidden link, so a
// crawler finds it on any page it lands on.
func TestEveryBaseHidesTheTrap(t *testing.T) {
	if strings.Count(browserCheckPage("token"), `<a href="`+trapPath+`" rel="nofollow" hidden>`) != 1 {
		t.Error("the browser check page does not carry the hidden link exactly once")
	}
	for _, c := range []struct {
		tmpl   string
		mobile bool
	}{{"search.html", false}, {"home.html", false}, {"search.html", true}} {
		page := renderPage(t, c.tmpl, c.mobile, PageVars{UserNav: &NavElem{Short: "b"}, IsMobile: c.mobile})
		if strings.Count(page, `<a href="`+trapPath+`" rel="nofollow" hidden>`) != 1 {
			t.Errorf("%s (mobile=%v): the hidden link is not there exactly once", c.tmpl, c.mobile)
		}
	}
}

// A client with no signature that follows the hidden link is refused open
// pages from its address, an IPv6 one by its /64; a signed reader neither
// flags an address nor is refused from a flagged one. Every request carries
// a browser token for its address, which does not lift the refusal. The rows
// run in order.
func TestTrap(t *testing.T) {
	const marker = "TRAP-BODY"
	handler := anyTierNav(t, marker)
	t.Cleanup(func() { testSite.trap = honeypot.Set{} })
	t.Setenv("BAN_SECRET", "test-secret")
	signed := signedAs(t, url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}}, time.Now().Add(time.Hour))
	trap := noSigning(http.HandlerFunc(testSite.Trap))

	for _, tc := range []struct {
		name, path, addr string
		signed           bool
		want             int
	}{
		{"signed reader follows the link", trapPath, "198.51.100.1:1234", true, http.StatusNotFound},
		{"its address is not flagged", "/open", "198.51.100.1:1234", false, http.StatusOK},
		{"crawler follows the link", trapPath, "198.51.100.2:1234", false, http.StatusNotFound},
		{"crawler is refused", "/open", "198.51.100.2:5678", false, http.StatusForbidden},
		{"signed reader at the flagged address", "/open", "198.51.100.2:1234", true, http.StatusOK},
		{"another address", "/open", "198.51.100.3:1234", false, http.StatusOK},
		{"IPv6 crawler follows the link", trapPath, "[2001:db8:77::1]:1234", false, http.StatusNotFound},
		{"same /64 is refused", "/open", "[2001:db8:77::2]:1234", false, http.StatusForbidden},
		{"another /64", "/open", "[2001:db8:78::1]:1234", false, http.StatusOK},
	} {
		req := httptest.NewRequest("GET", tc.path, nil)
		req.RemoteAddr = tc.addr
		withBrowserToken(req)
		if tc.signed {
			req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: signed})
		}
		rec := httptest.NewRecorder()
		if tc.path == trapPath {
			trap.ServeHTTP(rec, req)
		} else {
			handler.ServeHTTP(rec, req)
		}
		body := rec.Body.String()
		served := strings.Contains(body, marker)
		refused := strings.Contains(body, `<a href="/">Log in with Patreon</a>`)
		if rec.Code != tc.want || served != (tc.want == http.StatusOK) || refused != (tc.want == http.StatusForbidden) {
			t.Errorf("%s: status %d, page served %v, refusal page %v; want %d", tc.name, rec.Code, served, refused, tc.want)
		}
	}

	// A request another site's page made flags nobody; one from a page of ours
	// does.
	for _, tc := range []struct {
		fetchSite, addr string
		want            int
	}{
		{"cross-site", "198.51.100.6:1234", http.StatusOK},
		{"same-origin", "198.51.100.7:1234", http.StatusForbidden},
	} {
		follow := httptest.NewRequest("GET", trapPath, nil)
		follow.RemoteAddr = tc.addr
		follow.Header.Set("Sec-Fetch-Site", tc.fetchSite)
		trap.ServeHTTP(httptest.NewRecorder(), follow)
		req := httptest.NewRequest("GET", "/open", nil)
		req.RemoteAddr = tc.addr
		withBrowserToken(req)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s request for the link: its address then gets %d, want %d", tc.fetchSite, rec.Code, tc.want)
		}
	}

	// A member within grace_days who follows the link is not flagged; one
	// past it is.
	renewalConfig(t, infrastructure.PatreonRenewal{AfterDays: 8, GraceDays: 3}, "client-id")
	savedDB := UserStateDB
	t.Cleanup(func() { UserStateDB = savedDB })
	UserStateDB = &userstate.Client{}
	lapsed := signedAs(t, url.Values{"UserEmail": {"lapsed@example.com"}, "UserTier": {"Test"}}, time.Now().Add(-time.Hour))
	stale := signedAs(t, url.Values{"UserEmail": {"stale@example.com"}, "UserTier": {"Test"}}, time.Now().Add(-4*24*time.Hour))
	for _, tc := range []struct {
		name, addr, sig string
		want            int
	}{
		{"in grace", "198.51.100.4:1234", lapsed, http.StatusOK},
		{"past grace_days", "198.51.100.5:1234", stale, http.StatusForbidden},
	} {
		follow := httptest.NewRequest("GET", trapPath, nil)
		follow.RemoteAddr = tc.addr
		follow.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: tc.sig})
		follow.AddCookie(&http.Cookie{Name: "BAN_SESSION", Value: "session"})
		trap.ServeHTTP(httptest.NewRecorder(), follow)
		req := httptest.NewRequest("GET", "/open", nil)
		req.RemoteAddr = tc.addr
		withBrowserToken(req)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s follows the link: its address then gets %d, want %d", tc.name, rec.Code, tc.want)
		}
	}

	// Dev without signature checks lets a flagged address through.
	withSigMode(t, true, false)
	req := httptest.NewRequest("GET", "/open", nil)
	req.RemoteAddr = "198.51.100.2:1234"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), marker) {
		t.Errorf("dev without -sig: status %d, page not served", rec.Code)
	}
}
