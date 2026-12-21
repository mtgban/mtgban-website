package main

import (
	"fmt"
	"net/http"
	"time"
)

// trapPath is the link base-trap hides on every page: no reader sees it,
// robots.txt disallows it, and a crawler that follows it is flagged.
const trapPath = "/search/all"

// trapPage answers an open page for a flagged address: a reader who shares
// the address with a crawler can still log in.
const trapPage = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>MTGBAN</title></head>
<body><p>Automated traffic from your network has been blocked. <a href="/">Log in with Patreon</a> to keep searching.</p>
<p>Not a member yet? <a href="https://www.patreon.com/MTGBAN">Join MTGBAN on Patreon</a>.</p></body></html>`

// trapAddress is the address the honeypot flags: the client as the rate
// limits count it, an IPv6 address by its /64.
func trapAddress(r *http.Request) string {
	ip, err := apiLimitAddress(r)
	if err != nil {
		return ""
	}
	return ip.String()
}

// Trap flags the address of a client with no signature that followed the
// hidden link, and answers 404 either way.
func (s *site) Trap(w http.ResponseWriter, r *http.Request) {
	addr := trapAddress(r)
	if addr != "" && verifiedRequestSignature(r) == "" {
		s.trap.Flag(addr, time.Now())
		observe(r, "browser.trap", "")
	}
	http.NotFound(w, r)
}

// trapped says an open page refuses r: a request with no signature from a
// flagged address.
func (s *site) trapped(r *http.Request) bool {
	if DevMode && !SigCheck {
		return false
	}
	addr := trapAddress(r)
	if addr == "" || !s.trap.Flagged(addr, time.Now()) {
		return false
	}
	return verifiedRequestSignature(r) == ""
}

// writeTrapped answers a refused open page with trapPage.
func writeTrapped(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprint(w, trapPage)
}
