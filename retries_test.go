package main

import (
	"cmp"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/internal/retries"
	"github.com/mtgban/mtgban-website/ratelimit"
)

// A search one address failed the browser check on with no Referer is refused
// to the next address that opens it with none, and to nobody else.
func TestRetriedSearch(t *testing.T) {
	const marker, failed = "ANY-BODY", "/open?q=s:MED&sort=chrono"
	handler := anyTierNav(t, marker)
	t.Setenv("BAN_SECRET", "test-secret")
	AnonRateLimiter = ratelimit.NewLimiter(AnonRequestsPerSec, 100)
	signed := signedAs(t, url.Values{"UserEmail": {"reader@example.com"}, "UserTier": {"Test"}}, time.Now().Add(time.Hour))

	get := func(addr, path, referer string, cookie *http.Cookie) (int, string) {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = addr
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/153.0.0.0 Safari/537.36")
		if referer != "" {
			req.Header.Set("Referer", referer)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	token := func(addr string) *http.Cookie {
		return &http.Cookie{Name: browserCookie, Value: tokenFrom(addr, time.Now().Add(time.Hour))}
	}
	const home = "https://mtgban.com/"
	const first, next = "198.51.100.1:1", "198.51.100.2:1"

	for _, tc := range []struct {
		name, addr, path, referer string
		cookie                    *http.Cookie
		failed                    string // what the first address failed on, if not failed
		failedFrom                string // the Referer it sent
		passed                    bool   // it got through after all
		want                      string
	}{
		{name: "another address", addr: next, path: failed, want: "retry"},
		{name: "another address, parameters written otherwise", addr: next, path: "/open?sort=chrono&q=s%3aMED", want: "retry"},
		{name: "another address, another order of the results", addr: next, path: "/open?q=s:MED&sort=retail&p=2&z=1", want: "retry"},
		{name: "a link that searches nothing", addr: next, path: "/open?chart=a", failed: "/open?chart=a", want: "check"},
		{name: "a failure that sent a Referer", addr: next, path: failed, failedFrom: home, want: "check"},
		{name: "the address that failed", addr: first, path: failed, want: "check"},
		{name: "a link on another site", addr: next, path: failed, referer: "https://example.org/", want: "check"},
		{name: "another search", addr: next, path: "/open?q=s:LEA", want: "check"},
		{name: "another page", addr: next, path: "/open-sub?q=s:MED&sort=chrono", want: "check"},
		{name: "the page's front", addr: next, path: "/open", want: "check"},
		{name: "a browser that passed before", addr: next, path: failed, cookie: token(next), want: "page"},
		{name: "signed", addr: next, path: failed, cookie: &http.Cookie{Name: "BAN_SIG", Value: signed}, want: "page"},
		{name: "the first address passed", addr: next, path: failed, passed: true, want: "check"},
	} {
		testSite.retries = retries.Set{}
		req := httptest.NewRequest(http.MethodGet, cmp.Or(tc.failed, failed), nil)
		req.RemoteAddr = first
		req.Header.Set("Referer", tc.failedFrom)
		testSite.retried(req, time.Now().Add(-time.Minute))
		if tc.passed {
			get(first, failed, "", token(first))
		}
		code, body := get(tc.addr, tc.path, tc.referer, tc.cookie)
		got := "other"
		switch {
		case code == http.StatusOK && strings.Contains(body, marker):
			got = "page"
		case code == http.StatusForbidden && strings.Contains(body, browserCookie+"="):
			got = "check"
		case code == http.StatusForbidden && strings.Contains(body, `<a href="/open">start a new search</a>`):
			got = "retry"
		}
		if got != tc.want {
			t.Errorf("%s: status %d, answered with the %s, want the %s", tc.name, code, got, tc.want)
		}
	}
}
