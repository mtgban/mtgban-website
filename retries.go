package main

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"time"
)

// retryPage answers a retried search. The link to the page's own front lets a
// person who opened the same search carry on: a search from there names a page
// of the site as its Referer.
const retryPage = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>MTGBAN</title></head>
<body><p>Automated traffic has been making this exact search, so it is closed for now. <a href="/">Log in with Patreon</a> to open it, or <a href="%s">start a new search</a>.</p>
<p>Not a member yet? <a href="https://www.patreon.com/MTGBAN">Join MTGBAN on Patreon</a>.</p></body></html>`

// searchOpened names the search r opens on an open page: the page and the text
// searched, whatever else the link carries; empty where it searches nothing.
func searchOpened(r *http.Request) string {
	q := r.URL.Query().Get("q")
	if r.Method != http.MethodGet || q == "" {
		return ""
	}
	return r.URL.Path + "?" + q
}

// retried says r, about to get the browser check, opens a search another
// address failed that check on, neither with a Referer to say where it came
// from: a scraper sends a refused search again from an address of another
// kind. Failures that carry a Referer are other scrapers', on searches people
// open too. A search it does not refuse stands as failed until passedCheck.
func (s *site) retried(r *http.Request, now time.Time) bool {
	search, addr := searchOpened(r), limitedAddress(r)
	if search == "" || addr == "" || r.Referer() != "" {
		return false
	}
	if s.retries.Retry(search, addr, now) {
		return true
	}
	s.retries.Fail(search, addr, now)
	return false
}

// passedCheck records that r's address got through the browser check.
func (s *site) passedCheck(r *http.Request) {
	search := searchOpened(r)
	if search != "" {
		s.retries.Pass(search, limitedAddress(r))
	}
}

// syncRetries saves the failed searches and picks up those the instance's
// other process saved, while a deploy runs two.
func (s *site) syncRetries() {
	ctx, cancel := context.WithTimeout(ServerContext, 30*time.Second)
	defer cancel()
	held, err := s.retries.Sync(ctx, ObservabilityDB, observabilityInstance, time.Now())
	if err != nil {
		backgroundJobs.Report(jobRetries, "", "sync: "+err.Error())
		return
	}
	backgroundJobs.Report(jobRetries, fmt.Sprintf("%d searches", held), "")
}

// writeRetried answers a retried search with retryPage.
func writeRetried(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, retryPage, html.EscapeString(r.URL.Path))
}
