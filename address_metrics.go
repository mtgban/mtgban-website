package main

import (
	"net/http"
	"net/url"
	"time"

	"github.com/mtgban/mtgban-website/internal/addresscount"
)

// signedAddresses holds the addresses each login and API key was used from
// in the current window, hashed; it counts them and refuses nobody.
var signedAddresses = &addresscount.Counter{}

// signedBrowsers is signedAddresses for the browsers each login was used in.
var signedBrowsers = &addresscount.Counter{}

// observeAddress counts, under scope, r's address against identity when it
// brings the identity to one of addresscount.Steps.
func observeAddress(r *http.Request, scope, identity string) {
	address := limitedAddress(r)
	if address == "" {
		return
	}
	step := signedAddresses.Add(identity, address, time.Now())
	if step != "" {
		observeScoped(r, scope, "signed.addresses", step)
	}
}

// observeReader counts a page request's address and browser against the login
// v, a checked signature's values or nil, names: its email, the same on all the
// reader's devices, or the signature itself for an invite, which names
// nobody. The scope is the kind of device the request came with.
func observeReader(r *http.Request, v url.Values) {
	if FeatureCounter == nil || v == nil {
		return
	}
	email := v.Get("UserEmail")
	if email == "" {
		observeAddress(r, "invite", v.Get("Signature"))
		return
	}
	scope := "member_desktop"
	if metricDims(r).Device == "mobile" {
		scope = "member_phone"
	}
	observeAddress(r, scope, email)
	observeBrowser(r, scope, email)
}

// observeBrowser is observeAddress for r's browser, told by the renewal
// session its login left in it. A request with no session counts nothing.
func observeBrowser(r *http.Request, scope, email string) {
	session := readCookie(r, sessionCookie)
	if session == "" {
		return
	}
	step := signedBrowsers.Add(email, session, time.Now())
	if step != "" {
		observeScoped(r, scope, "signed.browsers", step)
	}
}

// observeKeyAddress counts an API call's address against its key, v being
// the key's checked values. The gateway's calls are left out: it signs for
// all its accounts alike, so nothing here tells one from another. So are the
// calls that name no account: those are bantool's, each signed anew.
func observeKeyAddress(r *http.Request, v url.Values) {
	email := v.Get("UserEmail")
	if FeatureCounter == nil || email == "" || email == apiGatewayUser {
		return
	}
	observeAddress(r, "api", v.Get("Signature"))
}
