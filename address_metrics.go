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

// observeReaderAddress counts a page request's address against the login v,
// a checked signature's values or nil, names: its email, the same on all the
// reader's devices, or the signature itself for an invite, which names
// nobody. The scope is the kind of device the address came with.
func observeReaderAddress(r *http.Request, v url.Values) {
	if FeatureCounter == nil || v == nil {
		return
	}
	email := v.Get("UserEmail")
	switch {
	case email == "":
		observeAddress(r, "invite", v.Get("Signature"))
	case metricDims(r).Device == "mobile":
		observeAddress(r, "member_phone", email)
	default:
		observeAddress(r, "member_desktop", email)
	}
}

// observeKeyAddress counts an API call's address against its key, v being
// the key's checked values. The gateway's calls are left out: it signs for
// all its accounts alike, so nothing here tells one from another.
func observeKeyAddress(r *http.Request, v url.Values) {
	if FeatureCounter == nil || v.Get("UserEmail") == apiGatewayUser {
		return
	}
	observeAddress(r, "api", v.Get("Signature"))
}
