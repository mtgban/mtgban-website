package main

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/mtgban/mtgban-website/internal/dailycap"
	"github.com/mtgban/mtgban-website/internal/metricsreport"
	"github.com/mtgban/mtgban-website/observability"
	"github.com/mtgban/mtgban-website/ratelimit"
)

const (
	metricsMaxBody    = 8 << 10 // bytes
	metricsMaxEntries = 100
	metricsMaxCount   = 10 // js/metrics.js sends a key once it holds this many, so no reader's count is cut
	metricsMaxString  = 40

	metricsMaxErrorEntries = 5 // error entries a post may add, js/metrics.js sends no more
)

// beaconEntry is one count on the wire.
type beaconEntry struct {
	N string `json:"n"`
	S string `json:"s"`
	V string `json:"v"`
	C int    `json:"c"`
	L *int   `json:"l"` // error names only: the line; nil when absent
	B string `json:"b"` // error names only: the page's build
	P int64  `json:"p"` // the price behind each of a store link's clicks, in US cents
}

// errorNames are the names whose entries also add a feature_errors row.
var errorNames = []string{"ui.js.error", "ui.js.rejection"}

// clientStateNames are the state names a browser sends: the settings snapshot.
var clientStateNames = []string{"state.set", "state.reader"}

// clientMaySend reports whether a browser may send this name: the ui family and the snapshot's two.
func clientMaySend(n observability.Name) bool {
	return n.Family == observability.FamilyUI || (n.Family == observability.FamilyState && slices.Contains(clientStateNames, n.Name))
}

// clientString reports whether s is short printable ASCII, as every registry string is.
func clientString(s string) bool {
	if len(s) > metricsMaxString {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// decodeBeacon reads a body into its entries and says how it read:
// ok, bad_body or too_many.
func decodeBeacon(body []byte) (entries []beaconEntry, outcome string) {
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, "bad_body"
	}
	if len(entries) > metricsMaxEntries {
		return nil, "too_many"
	}
	return entries, "ok"
}

// checkEntry returns what to store for one entry, or why it is refused.
// An empty reason means it is stored.
func checkEntry(e beaconEntry, v observability.Validators) (scope, value string, n int64, reason string) {
	if !clientString(e.N) {
		return "", "", 0, "unknown"
	}
	name, ok := observability.Lookup(e.N)
	if !ok {
		return "", "", 0, "unknown"
	}
	if !clientMaySend(name) {
		return "", "", 0, "family"
	}
	if !clientString(e.S) || !clientString(e.V) {
		return "", "", 0, "value"
	}
	scope, value, ok = name.Check(e.S, e.V, v)
	if !ok {
		return "", "", 0, "value"
	}
	if e.C < 1 {
		return "", "", 0, "count"
	}
	return scope, value, int64(min(e.C, metricsMaxCount)), ""
}

// metricsLimiter throttles beacons per client; the burst covers a restored window of tabs.
var metricsLimiter = ratelimit.NewLimiter(1, 20)

// metricsDailyCap is the most one client address may add to one name in a UTC day.
// A reader's own day is far below it; it stops one address from moving a name's totals.
// Posts at once can pass it by up to metricsMaxCount each: about 200 with the limiter's burst of 20.
const metricsDailyCap = 1000

// errorRowsDailyCap is the most new error rows one client address may start in a UTC day,
// one post's worth; a row it already started still adds. With feature_errors keeping 200 rows
// a day, filling the day takes 40 addresses, and no address can use up a script's rows.
const errorRowsDailyCap = metricsMaxErrorEntries

// metricsAddressCaps holds each client address to the two caps above.
var metricsAddressCaps = dailycap.New(metricsDailyCap, errorRowsDailyCap)

// metricsNow is the clock the daily cap reads.
var metricsNow = time.Now

// MetricsAPI stores a page script's counts; past the door checks it always answers 204.
func (s *site) MetricsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if crossSitePost(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ip, err := apiLimitAddress(r)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !metricsLimiter.Allow(ip.String()) {
		observe(r, "ratelimit.reject", "metrics")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	defer w.WriteHeader(http.StatusNoContent)
	if FeatureCounter == nil {
		return
	}
	var entries []beaconEntry
	outcome := "bad_body"
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, metricsMaxBody))
	if err == nil {
		entries, outcome = decodeBeacon(body)
	}
	p := s.prices()
	d := metricDims(r)
	added := make(map[beaconKey]int64, len(entries))
	today := metricsAddressCaps.For(metricsNow())
	for _, e := range entries {
		countEntry(r, d, p, added, today, ip.String(), e)
	}
	observe(r, "metrics.beacon", outcome)
}

// MetricsSettings serves the settings registry the snapshot reads; the page asks with ?hash=<build>.
func MetricsSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Query().Get("hash") == "" {
		w.Header().Set("Cache-Control", "no-cache") // an unstamped build's registry can change without a new hash
	} else {
		w.Header().Set("Cache-Control", "public, max-age=86400")
	}
	w.Write(observability.SettingsJSON())
}

// beaconKey is one stored key; a post adds at most metricsMaxCount to each.
// An error entry's line and build are part of it, since each makes its own row,
// and so is a store click's price, since the page sends each price apart.
type beaconKey struct {
	scope, name, value string
	line               int
	build              string
	cents              int64
}

// errorEntriesKey sums a post's error entries; no registered name is empty.
var errorEntriesKey = beaconKey{}

// errorRow says what an accepted error entry adds to feature_errors, or why it adds none: value or build.
func errorRow(scope string, line *int, build string) (l int, b, reason string) {
	b, ok := observability.NormalizeBuild(build)
	if !ok {
		return 0, "", "value"
	}
	if line != nil {
		l = *line
	}
	if l < 0 || l > observability.MaxErrorLine {
		return 0, "", "value"
	}
	// a row is kept only for this binary's own build
	if own, ok := observability.NormalizeBuild(BuildCommit); !ok || b != own {
		return 0, "", "build"
	}
	if scope == "inline" || scope == "other" {
		l = 0 // a line there is the page's or another origin's, not the build's
	}
	return l, b, ""
}

// countEntry stores one entry or counts why it was refused; added is this post's sums by key,
// and today is what each address has added to each name today.
func countEntry(r *http.Request, d observability.Dims, p *prices, added map[beaconKey]int64, today *dailycap.Day, address string, e beaconEntry) {
	isError := slices.Contains(errorNames, e.N)
	if !isError && (e.L != nil || e.B != "") {
		rejectChecked()
		observe(r, "metrics.client", "value")
		return
	}
	scope, value, n, reason := checkEntry(e, metricValidators(p))
	var line int
	var build string
	rowOK := false
	if reason == "" && isError {
		var why string
		line, build, why = errorRow(scope, e.L, e.B)
		rowOK = why == ""
		if added[errorEntriesKey] >= metricsMaxErrorEntries {
			reason = "count"
		}
	}
	k := beaconKey{scope: scope, name: e.N, value: value, line: line, build: build}
	click, ok := metricsreport.StoreClick(e.N, scope, value)
	if ok && click.TakesPrice() && e.P > 0 && e.P <= maxClickCents {
		k.cents = e.P
	}
	if reason == "" && added[k] >= metricsMaxCount {
		reason = "count"
	}
	if reason != "" {
		rejectChecked()
		observe(r, "metrics.client", reason)
		return
	}
	n = min(n, metricsMaxCount-added[k])
	if n = today.Take(address, e.N, n); n == 0 {
		rejectChecked()
		observe(r, "metrics.client", "daily")
		return
	}
	added[k] += n
	addChecked(d, scope, e.N, value, n)
	observe(r, "metrics.client", "accepted")
	countClickPrice(d, p, address, scope, e.N, value, k.cents, n)
	if !isError {
		return
	}
	added[errorEntriesKey]++
	switch {
	case !rowOK:
		rejectChecked()
	case d.Bot, FeatureErrors == nil: // the table has no bot column; the count above keeps it
	case !today.MayAddErrorRow(address, d.Device, build, scope, value, line): // past the address's new rows for the day
		rejectChecked()
	case !FeatureErrors.Add(d.Device, build, scope, value, line, n):
		rejectChecked()
	}
}
