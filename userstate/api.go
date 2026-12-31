// Package userstate persists per-user preferences and entitlements in
// Postgres, keyed by a hash of the login email.
package userstate

import (
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/mtgban/mtgban-website/ratelimit"
)

// maxBody is the server-side cap on a sync payload as sent, gzipped or not.
const maxBody = 1 << 20

// maxDecoded caps a gzipped body once unpacked: a backpack's 7000 cards and
// as many removed ones come to about 3.2 MB.
const maxDecoded = 8 << 20

// decodeBody decodes a JSON body of at most maxBody bytes as sent, which a
// client may gzip (Content-Encoding: gzip) to fit a full backpack under it.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) error {
	var body io.Reader = http.MaxBytesReader(w, r.Body, maxBody)
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(body)
		if err != nil {
			return err
		}
		defer zr.Close()
		body = http.MaxBytesReader(w, zr, maxDecoded)
	}
	return json.NewDecoder(body).Decode(v)
}

// badBody refuses a body decodeBody could not read: 413 past its size caps,
// as nginx answers past client_max_body_size, and 400 otherwise.
func badBody(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "body too large"})
		return
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad body"})
}

// apiLimiter throttles /api/userstate/ separately from page rendering.
var apiLimiter = ratelimit.NewLimiter(10, 5) // 10 req/s, burst 5

// writeJSON is a small helper for JSON responses.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// backpackEntry is what the server reads of a backpack entry: what names it
// and whether it is live.
type backpackEntry struct {
	ID   any `json:"id"`
	Cond any `json:"cond"`
	Pack any `json:"pack"`
	Del  any `json:"del"`
}

func (e backpackEntry) live() bool {
	return e.Del == nil || e.Del == false || e.Del == 0.0 || e.Del == ""
}

// key names an entry by backpack, card and grade as js/list-storage.js's
// backpackKey does; "" for an entry without a card id, which the browser
// drops on read.
func (e backpackEntry) key() string {
	id, ok := e.ID.(string)
	if !ok || id == "" {
		return ""
	}
	cond, ok := e.Cond.(string)
	if !ok || !slices.Contains([]string{"SP", "MP", "HP", "PO"}, cond) {
		cond = "NM"
	}
	return strconv.Itoa(backpackPack(e.Pack)) + "/" + id + "|" + cond
}

// liveByPack counts list's live entries in each backpack and in all.
func liveByPack(list []backpackEntry) (map[int]int, int) {
	live := map[int]int{}
	total := 0
	for _, e := range list {
		if e.live() {
			live[backpackPack(e.Pack)]++
			total++
		}
	}
	return live, total
}

// backpackError is the error a backpack is refused with, "" when it is a
// list holding at most limit live cards in each of its backpacks and limit
// times tabs in all: the entries without a del stamp, by pack, as
// js/list-storage.js counts them. A backpack the stored list already holds
// over a limit, after a tier change, may shrink but not grow.
func backpackError(raw, stored json.RawMessage, limit, tabs int) string {
	var list, had []backpackEntry
	err := json.Unmarshal(raw, &list)
	if err != nil {
		return "bad body"
	}
	// A stored list that does not read is no room to grow into
	_ = json.Unmarshal(stored, &had)
	live, total := liveByPack(list)
	wasLive, wasTotal := liveByPack(had)
	if total > limit*tabs && total > wasTotal {
		return "backpack is full"
	}
	for p, n := range live {
		if n > limit && n > wasLive[p] {
			return "backpack is full"
		}
	}
	return ""
}

// backpackDrops says whether raw leaves out a card stored holds live:
// one it neither keeps nor marks removed. The browser removes a card by
// stamping it, so a card that is simply gone was cut, and the write is
// refused rather than lose it.
func backpackDrops(raw, stored json.RawMessage) bool {
	var list, had []backpackEntry
	if json.Unmarshal(raw, &list) != nil || json.Unmarshal(stored, &had) != nil {
		return false
	}
	sent := map[string]bool{}
	for _, e := range list {
		sent[e.key()] = true
	}
	for _, e := range had {
		k := e.key()
		if k != "" && e.live() && !sent[k] {
			return true
		}
	}
	return false
}

// backpackPack is the backpack an entry's pack names, 1 for anything that
// is not a number above 1, as js/list-storage.js reads it.
func backpackPack(v any) int {
	n := 0
	switch p := v.(type) {
	case float64:
		n = int(p)
	case string:
		n, _ = strconv.Atoi(p)
	}
	return max(n, 1)
}

// Hooks is what the caller hands ServeAPI; the zero value observes nothing
// and leaves card ids as they are.
type Hooks struct {
	Observe func(r *http.Request, scope, name, value string)
	// CurrentID is a card id as the datastore spells it now.
	CurrentID func(id string) string
}

// rename puts the cards of st's lists under their current ids. Recents hold
// searches, which resolve an older id themselves.
func (h Hooks) rename(st *State) {
	if h.CurrentID == nil {
		return
	}
	st.Favorites = renameCards(st.Favorites, h.CurrentID)
	st.Backpack = renameCards(st.Backpack, h.CurrentID)
}

// renameCards is a favorites or backpack list with each entry's id as current
// gives it. Of two entries that come to name one card the newer stays, as
// js/user-state.js's mergeList picks it. A list with nothing to rename, or
// one that does not read, comes back as it was.
func renameCards(raw json.RawMessage, current func(id string) string) json.RawMessage {
	var list []map[string]json.RawMessage
	err := json.Unmarshal(raw, &list)
	if err != nil {
		return raw
	}
	renamed := false
	for _, e := range list {
		var id string
		if json.Unmarshal(e["id"], &id) != nil || current(id) == id {
			continue
		}
		e["id"], _ = json.Marshal(current(id))
		renamed = true
	}
	if !renamed {
		return raw
	}

	at := map[string]int{}
	var kept []map[string]json.RawMessage
	for _, e := range list {
		k := entryKey(e)
		i, seen := at[k]
		if k == "" || !seen {
			at[k] = len(kept)
			kept = append(kept, e)
		} else if entryStamp(e) > entryStamp(kept[i]) {
			kept[i] = e
		}
	}
	out, err := json.Marshal(kept)
	if err != nil {
		return raw
	}
	return out
}

// entryKey is backpackEntry.key of an undecoded entry; a favorite, with no
// backpack or grade, is told apart by its card alone.
func entryKey(e map[string]json.RawMessage) string {
	var b backpackEntry
	_ = json.Unmarshal(e["id"], &b.ID)
	_ = json.Unmarshal(e["cond"], &b.Cond)
	_ = json.Unmarshal(e["pack"], &b.Pack)
	return b.key()
}

// entryStamp is when an entry was last changed: m, or t without one.
func entryStamp(e map[string]json.RawMessage) float64 {
	var m, t float64
	_ = json.Unmarshal(e["m"], &m)
	_ = json.Unmarshal(e["t"], &t)
	return cmp.Or(m, t)
}

// ServeAPI handles GET/PUT on /api/userstate/, PATCH on /{section} and
// GET/POST/DELETE on /share for an already-authenticated email, who may
// keep backpackTabs backpacks of backpackMax cards each; a nil db is 503.
// game is the site's, which a new share is made for; h counts what it served.
func ServeAPI(w http.ResponseWriter, r *http.Request, db *Client, email, game string, backpackMax, backpackTabs int, h Hooks) {
	if h.Observe == nil {
		h.Observe = func(*http.Request, string, string, string) {}
	}
	if !apiLimiter.Allow(email) {
		h.Observe(r, "", "ratelimit.reject", "userstate")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many requests"})
		return
	}
	if db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sync unavailable"})
		return
	}

	hash := HashEmail(email)
	ctx := r.Context()

	// Determine section suffix after the base path, if any.
	section := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/userstate/"), "/")
	if section == "share" {
		serveShare(w, r, db, hash, game, h)
		return
	}

	switch r.Method {
	case http.MethodGet:
		if section != "" {
			http.Error(w, "404 not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		// Conditional GET: matching version returns 304 without reading the row.
		if inm := strings.Trim(r.Header.Get("If-None-Match"), `"`); inm != "" {
			if v, verr := db.GetVersion(ctx, hash); verr == nil && strconv.FormatInt(v, 10) == inm {
				w.Header().Set("ETag", `"`+inm+`"`)
				w.WriteHeader(http.StatusNotModified)
				h.Observe(r, "", "userstate.get", "")
				return
			}
		}
		st, err := db.Get(ctx, hash)
		if err != nil {
			log.Printf("userstate: GET failed for %.10s: %v", hash, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "read failed"})
			return
		}
		h.rename(&st)
		w.Header().Set("ETag", `"`+strconv.FormatInt(st.Version, 10)+`"`)
		writeJSON(w, http.StatusOK, st)
		h.Observe(r, "", "userstate.get", "")

	case http.MethodPut:
		if section != "" {
			http.Error(w, "404 not found", http.StatusNotFound)
			return
		}
		var body State
		err := decodeBody(w, r, &body)
		if err != nil {
			badBody(w, err)
			return
		}
		h.rename(&body)
		if body.Backpack != nil && !checkBackpack(w, r, db, hash, body.Backpack, body.Version, backpackMax, backpackTabs, h) {
			return
		}
		result, conflict, err := db.Put(ctx, hash, body, body.Version)
		if err != nil {
			log.Printf("userstate: PUT failed for %.10s: %v", hash, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "write failed"})
			return
		}
		if conflict {
			h.rename(&result)
			writeJSON(w, http.StatusConflict, result)
			h.Observe(r, "", "userstate.conflict", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]int64{"version": result.Version})
		h.Observe(r, "", "userstate.put", "")

	case http.MethodPatch:
		if section == "" {
			http.Error(w, "404 not found", http.StatusNotFound)
			return
		}
		if !validSections[section] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown section"})
			return
		}
		var body struct {
			Data    json.RawMessage `json:"data"`
			Version int64           `json:"version"`
		}
		err := decodeBody(w, r, &body)
		if err != nil {
			badBody(w, err)
			return
		}
		if h.CurrentID != nil && (section == "favorites" || section == "backpack") {
			body.Data = renameCards(body.Data, h.CurrentID)
		}
		if section == "backpack" && !checkBackpack(w, r, db, hash, body.Data, body.Version, backpackMax, backpackTabs, h) {
			return
		}
		result, conflict, err := db.Patch(ctx, hash, section, body.Data, body.Version)
		if err != nil {
			log.Printf("userstate: PATCH %s failed for %.10s: %v", section, hash, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "write failed"})
			return
		}
		if conflict {
			h.rename(&result)
			writeJSON(w, http.StatusConflict, result)
			h.Observe(r, "", "userstate.conflict", "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]int64{"version": result.Version})
		h.Observe(r, "", "userstate.patch", section)

	default:
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

// checkBackpack holds a backpack write to the reader's limits and to the
// stored list, answering for it and returning false when it is refused: 400
// when it is over a limit, 409 with the stored state when a write made on
// that state's version would drop a stored card, so the browser merges the
// card back in. A write on an older version is left to the store's 409.
func checkBackpack(w http.ResponseWriter, r *http.Request, db *Client, hash string, raw json.RawMessage, version int64, limit, tabs int, h Hooks) bool {
	st, err := db.Get(r.Context(), hash)
	if err != nil {
		log.Printf("userstate: backpack read failed for %.10s: %v", hash, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "write failed"})
		return false
	}
	h.rename(&st)
	msg := backpackError(raw, st.Backpack, limit, tabs)
	if msg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
		return false
	}
	if st.Version == version && backpackDrops(raw, st.Backpack) {
		writeJSON(w, http.StatusConflict, st)
		h.Observe(r, "", "userstate.dropped", "")
		return false
	}
	return true
}

// shareStore is what serveShare asks of the store; *Client is one, tests
// fake it.
type shareStore interface {
	ShareFor(ctx context.Context, emailHash, game string) (string, error)
	CreateShare(ctx context.Context, emailHash, game string) (string, error)
	RevokeShare(ctx context.Context, emailHash, game string) error
}

// serveShare is /api/userstate/share: the owner's live favorites share
// link id. GET shows it, POST makes or replaces it, DELETE ends it.
func serveShare(w http.ResponseWriter, r *http.Request, db shareStore, hash, game string, h Hooks) {
	if h.Observe == nil {
		h.Observe = func(*http.Request, string, string, string) {}
	}
	ctx := r.Context()
	w.Header().Set("Cache-Control", "private, no-store")
	// The cookie rides cross-site requests; a custom header needs a CORS
	// preflight that another site's page cannot pass.
	if (r.Method == http.MethodPost || r.Method == http.MethodDelete) && r.Header.Get("X-Requested-With") != "fetch" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "same-origin only"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		id, err := db.ShareFor(ctx, hash, game)
		if err != nil {
			log.Printf("userstate: share GET failed for %.10s: %v", hash, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "read failed"})
			return
		}
		if id == "" {
			writeJSON(w, http.StatusOK, map[string]string{})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"id": id})
	case http.MethodPost:
		id, err := db.CreateShare(ctx, hash, game)
		// A lost race whose winner was revoked meanwhile leaves no id.
		if err == nil && id == "" {
			err = errors.New("no live share after create")
		}
		if err != nil {
			log.Printf("userstate: share POST failed for %.10s: %v", hash, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "write failed"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"id": id})
		h.Observe(r, "", "favshare.create", "")
	case http.MethodDelete:
		if err := db.RevokeShare(ctx, hash, game); err != nil {
			log.Printf("userstate: share DELETE failed for %.10s: %v", hash, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "write failed"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
		h.Observe(r, "", "favshare.stop", "")
	default:
		http.Error(w, "405 Method Not Allowed", http.StatusMethodNotAllowed)
	}
}
