package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strconv"

	"github.com/mtgban/mtgban-website/userstate"
)

// userStateIdentity returns the sync identity for a signed-in email. The
// game instances share one user_state database, so a non-default game gets
// its own namespace - each site keeps its own favorites and recents - while
// the default game keeps the bare email, so rows created before the scoping
// existed stay reachable. The separator cannot occur in an email address.
func userStateIdentity(email string) string {
	if Config().Game == "" || Config().Game == DefaultGame {
		return email
	}
	return email + "\x00" + string(Config().Game)
}

// syncedPreference is the signed-in reader's synced preference key, as the
// settings modal last saved it, or "" when there is none to read.
func syncedPreference(ctx context.Context, sig, key string) string {
	email := GetParamFromSig(sig, "UserEmail")
	if UserStateDB == nil || email == "" {
		return ""
	}
	value, err := UserStateDB.Preference(ctx, userstate.HashEmail(userStateIdentity(email)), key)
	if err != nil {
		log.Printf("userstate: reading %s failed: %v", key, err)
		return ""
	}
	return value
}

// defaultBackpackMax is how many cards a backpack holds where the tier sets
// no SearchBackpackMax, maxBackpackMax the most a tier can set, and
// maxBackpackTotal the most a reader's backpacks hold together: gzipped,
// that many cards and as many removed ones still fit the userstate sync
// body's 1 MB beside the other sections, and plain, the browser's copy of
// them (about 3.2 MB) fits localStorage's 5 MB, past which a save is
// dropped silently.
const (
	defaultBackpackMax = 100
	maxBackpackMax     = 1000
	maxBackpackTotal   = 7000
)

// backpackMaxFromValues reads SearchBackpackMax off signed ACL values, held
// to maxBackpackMax.
func backpackMaxFromValues(v url.Values) int {
	n, err := strconv.Atoi(v.Get("SearchBackpackMax"))
	if err != nil || n < 1 {
		return defaultBackpackMax
	}
	return min(n, maxBackpackMax)
}

// backpackTabsFromValues reads SearchBackpackTabs off signed ACL values: 1
// where unset, and never so many that the backpacks' cards together pass
// maxBackpackTotal.
func backpackTabsFromValues(v url.Values) int {
	n, err := strconv.Atoi(v.Get("SearchBackpackTabs"))
	if err != nil || n < 1 {
		return 1
	}
	return max(1, min(n, maxBackpackTotal/backpackMaxFromValues(v)))
}

// UserStateAPI authenticates the caller from their signed cookie/sig, then
// delegates request handling to the userstate package.
func UserStateAPI(w http.ResponseWriter, r *http.Request) {
	v := parseSig(verifiedRequestSignature(r))
	email := v.Get("UserEmail")
	if email == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": "not signed in"})
		return
	}
	userstate.ServeAPI(w, r, UserStateDB, userStateIdentity(email), string(Config().Game), backpackMaxFromValues(v), backpackTabsFromValues(v), userstate.Hooks{Observe: requestObserver})
}
