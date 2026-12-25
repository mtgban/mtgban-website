package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/access"
	"github.com/mtgban/mtgban-website/internal/dsreload"
	"github.com/mtgban/mtgban-website/internal/sessionstore"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
	"github.com/mtgban/mtgban-website/observability"
	"github.com/mtgban/simplecloud"
)

func TestGenerateAPIKeyMatchesApisig(t *testing.T) {
	withAPIUserSecret(t, "golden@example.com", goldenSecret)

	// Duration 0 means no Expires, so the output is deterministic.
	got, err := generateAPIKey(context.Background(), "golden@example.com", "ALL_ACCESS", "all", 0)
	if err != nil {
		t.Fatal(err)
	}
	want := "QVBJPUFMTF9BQ0NFU1MmQVBJbW9kZT1hbGwmU2lnbmF0dXJlPU1tY0ZWZjBOMlBySzNvOHprOU81WWREcXo0ZyUzRCZVc2VyRW1haWw9Z29sZGVuJTQwZXhhbXBsZS5jb20="
	if got != want {
		t.Errorf("generateAPIKey:\n got %q\nwant %q", got, want)
	}
}

func TestGenerateAPIKeyRejectsUnexpiredDemoKey(t *testing.T) {
	if _, err := generateAPIKey(context.Background(), DefaultAPIDemoUser, "ALL_ACCESS", "all", 0); err == nil {
		t.Fatal("generateAPIKey accepted a no-expiration demo key")
	}
}

func stubGAFetch(t *testing.T, fetch func(string) ([]string, error)) {
	t.Helper()
	prevFetch, prevAPI := gaFetch, Config().API
	t.Cleanup(func() { gaFetch, Config().API = prevFetch, prevAPI })
	gaFetch = fetch
	Config().API = map[string]string{"github_action_token": "test-token"}
}

// The poll answers with both states, and asks for them at the same time, so
// the page waits on one round trip, not two.
func TestRunningWorkflowsQueriesStatesConcurrently(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	stubGAFetch(t, func(state string) ([]string, error) {
		started <- struct{}{}
		<-release // no call may finish before both have begun
		return []string{state}, nil
	})

	done := make(chan []string, 1)
	go func() { done <- runningWorkflows() }()

	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("the two states are still queried one after the other")
		}
	}
	close(release)

	got := <-done
	if len(got) != 2 {
		t.Errorf("running = %v, want one entry per state", got)
	}
}

// A failing state is logged and skipped: the dashboard keeps the rows it has.
func TestRunningWorkflowsToleratesFailure(t *testing.T) {
	stubGAFetch(t, func(state string) ([]string, error) {
		if state == "queued" {
			return nil, errors.New("github unreachable")
		}
		return []string{state}, nil
	})

	got := runningWorkflows()
	if len(got) != 1 || got[0] != "in_progress" {
		t.Errorf("running = %v, want just the state that answered", got)
	}
}

func TestRunningWorkflowsSkipsWithoutToken(t *testing.T) {
	var calls int32
	stubGAFetch(t, func(state string) ([]string, error) {
		atomic.AddInt32(&calls, 1)
		return []string{state}, nil
	})
	Config().API = map[string]string{}

	if got := runningWorkflows(); got != nil {
		t.Errorf("running = %v, want nil", got)
	}
	if n := atomic.LoadInt32(&calls); n != 0 {
		t.Errorf("made %d calls without a token, want none", n)
	}
}

// The endpoint the page polls: json, uncached, and shaped as the script reads it.
func TestServeRunningWorkflows(t *testing.T) {
	stubGAFetch(t, func(state string) ([]string, error) {
		return []string{state + "-scraper"}, nil
	})

	w := httptest.NewRecorder()
	serveRunningWorkflows(w)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content-type = %q", ct)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("cache-control = %q, want no-store", cc)
	}
	var payload struct {
		Running []string `json:"running"`
	}
	if err := json.NewDecoder(w.Body).Decode(&payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(payload.Running) != 2 {
		t.Errorf("running = %v, want both states", payload.Running)
	}
}

// A state whose fetch panics is reported and skipped, as a failing one is:
// the poll still answers with the other state's names.
func TestRunningWorkflowsSurvivesAPanickingFetch(t *testing.T) {
	posts := serverWebhook(t)
	stubGAFetch(t, func(state string) ([]string, error) {
		if state == "queued" {
			panic("the status fetch broke")
		}
		return []string{state}, nil
	})

	got := runningWorkflows()
	if len(got) != 1 || got[0] != "in_progress" {
		t.Errorf("running = %v, want just the state that answered", got)
	}

	message, _, source := panicReport(t, posts)
	if message != "the status fetch broke" {
		t.Errorf("message = %q, want the fetch's panic", message)
	}
	if source != "source job: admin workflow fetch queued" {
		t.Errorf("source = %q, want the fetch", source)
	}
}

// saveConfigText submits text through the admin page's config editor.
func saveConfigText(text string) {
	form := url.Values{"textArea": {text}}
	req := httptest.NewRequest(http.MethodPost, "/admin", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	testSite.Admin(httptest.NewRecorder(), req)
}

// A config saved in the admin editor gets the defaults and a registry built
// from its datasets, as a reload does, but no overrides: its port and paths
// are the text's. A text without "game" gets the default game, since an
// empty one panics the next newspaper refresh.
func TestAdminConfigSaveGetsDefaultsAndRegistry(t *testing.T) {
	path := withConfigFile(t)
	writeTestConfig(t, path, `{}`)
	err := loadVars("8081", "", "flag-acl.json", "flag-grants.json")
	if err != nil {
		t.Fatal(err)
	}
	// Render the page from disk, as the other admin tests do.
	withSigMode(t, true, false)

	// Nothing is at these, so the access files the save reloads fail to load
	// and the published ones stay.
	aclPath := filepath.Join(filepath.Dir(path), "acl.json")
	grantsPath := filepath.Join(filepath.Dir(path), "grants.json")
	datasetsPath := filepath.Join(filepath.Dir(path), "datasets.json")
	err = os.WriteFile(datasetsPath, []byte(`[{"public_name": "TCGplayer Low", "provider": 1}]`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	savedDatasets := datasetsPtr.Load()
	t.Cleanup(func() { datasetsPtr.Store(savedDatasets) })
	saveConfigText(fmt.Sprintf(`{
		"port": "9000",
		"datastore_path": "saved.json.xz",
		"acl_path": %q,
		"patreon_grants_path": %q,
		"datasets_path": %q
	}`, aclPath, grantsPath, datasetsPath))

	if Config().DatasetsPath != datasetsPath {
		t.Fatalf("datasets path %q: the save did not take", Config().DatasetsPath)
	}
	for _, c := range []struct{ name, got, want string }{
		{"game, which the text left out", string(Config().Game), string(DefaultGame)},
		{"default gateway", Config().APIGateway.URL, DefaultAPIGatewayURL},
		{"source path", Config().sourcePath, path},
		{"the text's port", Config().Port, "9000"},
		{"the text's datastore path", Config().DatastorePath, "saved.json.xz"},
		{"the text's acl path", Config().ACLPath, aclPath},
		{"the text's grants path", Config().PatreonGrantsPath, grantsPath},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
	if len(chartProviders()) != 1 {
		t.Errorf("registry %+v, want the saved dataset", chartProviders())
	}

	// A text with an empty game and no port gets the defaults, not "" and
	// not the port that was live.
	saveConfigText(`{"game": ""}`)
	if Config().Game != DefaultGame || Config().Port != DefaultServerPort {
		t.Errorf("game %q, port %q, want %q and %q", Config().Game, Config().Port, DefaultGame, DefaultServerPort)
	}
}

// failCloseBucket takes whatever is written and fails at Close, as a B2
// upload that does not finalise does.
type failCloseBucket struct{ simplecloud.ReadWriter }

type failCloseWriter struct{}

func (failCloseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (failCloseWriter) Close() error                { return errors.New("upload failed at close") }

func (failCloseBucket) NewWriter(context.Context, string) (io.WriteCloser, error) {
	return failCloseWriter{}, nil
}

// A save whose upload fails at Close has not happened: it must report the
// failure and leave the live config alone, not publish what the file never
// got while the editor says "Config updated".
func TestAdminConfigSaveFailingAtCloseChangesNothing(t *testing.T) {
	path := withConfigFile(t)
	writeTestConfig(t, path, `{"game": "lorcana"}`)
	err := loadVars("", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	ConfigBucket = failCloseBucket{ConfigBucket}

	var config ConfigType
	err = json.Unmarshal([]byte(`{"game": "onepiece"}`), &config)
	if err != nil {
		t.Fatal(err)
	}
	err = saveConfig(context.Background(), config)
	if err == nil || Config().Game != "lorcana" {
		t.Errorf("error %v, game %q: a save that failed at Close went live", err, Config().Game)
	}
}

// The click that starts a reload is redirected to a page that says it is
// running. The load blocks on a server that answers only once released.
func TestAdminPageShowsTheReloadItStarted(t *testing.T) {
	withSigMode(t, true, false)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		http.NotFound(w, r)
	}))
	defer srv.Close()
	defer func(path string) { Config().DatastorePath = path }(Config().DatastorePath)
	Config().DatastorePath = srv.URL + "/allprintings5.json.xz"

	// A private site, not testSite: its reload tracker starts fresh rather
	// than carrying state another test left running.
	s := newSite()
	rec := httptest.NewRecorder()
	s.Admin(rec, adminRequest(http.MethodPost, url.Values{"tool": {"datastore"}}))
	if rec.Code != http.StatusFound {
		t.Fatalf("starting the reload answered %d, want a redirect", rec.Code)
	}
	location := rec.Header().Get("Location")
	rec = httptest.NewRecorder()
	s.Admin(rec, httptest.NewRequest(http.MethodGet, location, nil))
	close(release)
	waitForReload(t, &s.reloads)

	page := rec.Body.String()
	for _, want := range []string{"Datastore update in progress", "Already running"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page that started the reload does not say %q", want)
		}
	}
	if strings.Contains(page, `name="tool" value="datastore"`) {
		t.Error("the page that started the reload still offers to start one")
	}
}

var errTest = errTestType("bucket said no")

type errTestType string

func (e errTestType) Error() string { return string(e) }

func renderAdmin(t *testing.T, reloads *dsreload.Tracker) string {
	t.Helper()
	baseName, files := renderTemplateFiles("admin.html", false)
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatalf("parsing admin.html: %v", err)
	}
	var buf bytes.Buffer
	vars := PageVars{Title: "Admin", UserNav: &NavElem{}, LastUpdate: time.Now(), AdminVars: AdminVars{DatastoreReload: reloads.Status()}}
	if err := tmpl.ExecuteTemplate(&buf, baseName, vars); err != nil {
		t.Fatalf("rendering admin.html: %v", err)
	}
	return buf.String()
}

func waitForReload(t *testing.T, reloads *dsreload.Tracker) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !reloads.Status().Running {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the reload never finished")
}

// A People row saves in place: a POST naming the row by updateEmail rewrites
// that grant with the row's fields where it stands in the list, refuses an
// email another row holds, says so when nothing changed, and leaves the
// quick-add path as it was.
func TestAdminGrantSaveEditsTheRow(t *testing.T) {
	freshPokes(t)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	savedLog := LogPages["Admin"]
	t.Cleanup(func() { LogPages["Admin"] = savedLog })
	LogPages["Admin"] = log.New(io.Discard, "", 0)
	loadAccessFiles(t, `{"Legacy":{"Search":{}},"Vintage":{"Search":{}}}`,
		`[`+grantFor("a@example.com", "Legacy")+`,`+grantFor("b@example.com", "Legacy")+`,`+grantFor("d@example.com", "Pauper")+`]`)

	row := url.Values{
		"updateEmail":    {"a@example.com"},
		"grantEmail":     {"A@Example.com"},
		"grantName":      {"Alice"},
		"grantCategory":  {"tester"},
		"grantTier":      {"Vintage"},
		"grantOverrides": {`{"Search":{"SearchOfflineMode":"true"}}`},
	}
	var pv PageVars
	adminGrantSave(postForm("/admin", row), &pv)
	grants := PatreonGrants()
	if pv.WarningMessage != "" || !strings.HasPrefix(pv.InfoMessage, "Updated the grant for a@example.com") {
		t.Fatalf("warning %q, info %q; want the update reported", pv.WarningMessage, pv.InfoMessage)
	}
	if len(grants) != 3 || grants[0].Email != "a@example.com" || grants[0].Name != "Alice" ||
		grants[0].Category != "tester" || grants[0].Tier != "Vintage" ||
		grants[0].Overrides["Search"]["SearchOfflineMode"] != "true" || grants[1].Email != "b@example.com" {
		t.Fatalf("grants %+v; want a's row rewritten in place and b's kept", grants)
	}

	pv = PageVars{}
	adminGrantSave(postForm("/admin", row), &pv)
	if pv.WarningMessage != "" || !strings.HasPrefix(pv.InfoMessage, "No changes") {
		t.Errorf("saving the row again: warning %q, info %q; want no changes reported", pv.WarningMessage, pv.InfoMessage)
	}

	taken := url.Values{"updateEmail": {"a@example.com"}, "grantEmail": {"b@example.com"}, "grantTier": {"Vintage"}}
	pv = PageVars{}
	adminGrantSave(postForm("/admin", taken), &pv)
	if !strings.Contains(pv.WarningMessage, "already has a grant") || PatreonGrants()[0].Email != "a@example.com" {
		t.Errorf("moving a onto b's email: warning %q, grants %+v; want it refused", pv.WarningMessage, PatreonGrants())
	}

	gone := url.Values{"updateEmail": {"c@example.com"}, "grantEmail": {"c@example.com"}, "grantTier": {"Vintage"}}
	pv = PageVars{}
	adminGrantSave(postForm("/admin", gone), &pv)
	if !strings.Contains(pv.WarningMessage, "no grant found") || len(PatreonGrants()) != 3 {
		t.Errorf("editing a row that is gone: warning %q, %d grants; want it refused", pv.WarningMessage, len(PatreonGrants()))
	}

	// d's tier is not in the ACL. The row posts it as its own, so an
	// untouched save is refused and d keeps the tier rather than moving to
	// the first one the select lists.
	orphan := url.Values{"updateEmail": {"d@example.com"}, "grantEmail": {"d@example.com"}, "grantName": {"Name"}, "grantCategory": {"friend"}, "grantTier": {"Pauper"}}
	pv = PageVars{}
	adminGrantSave(postForm("/admin", orphan), &pv)
	if !strings.Contains(pv.WarningMessage, "unknown tier: Pauper") || PatreonGrants()[2].Tier != "Pauper" {
		t.Errorf("saving a row whose tier is gone: warning %q, tier %q; want it refused and kept", pv.WarningMessage, PatreonGrants()[2].Tier)
	}

	added := url.Values{"grantEmail": {"c@example.com"}, "grantTier": {"Legacy"}}
	pv = PageVars{}
	adminGrantSave(postForm("/admin", added), &pv)
	grants = PatreonGrants()
	if pv.WarningMessage != "" || len(grants) != 4 || grants[3].Email != "c@example.com" {
		t.Errorf("quick-add: warning %q, grants %+v; want c appended", pv.WarningMessage, grants)
	}
}

// A People form posts the stamp of the list its table was drawn from: a
// stamp of a list that has since changed is refused and saves nothing, the
// current one saves, and a form with no stamp still saves.
func TestAdminGrantRevokeRefusesAMovedTable(t *testing.T) {
	freshPokes(t)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	savedLog := LogPages["Admin"]
	t.Cleanup(func() { LogPages["Admin"] = savedLog })
	LogPages["Admin"] = log.New(io.Discard, "", 0)
	loadAccessFiles(t, `{"Legacy":{"Search":{}}}`,
		`[`+grantFor("a@example.com", "Legacy")+`,`+grantFor("b@example.com", "Legacy")+`]`)

	old := grantsStamp(PatreonGrants())
	var pv PageVars
	adminGrantSave(postForm("/admin", url.Values{"grantEmail": {"c@example.com"}, "grantTier": {"Legacy"}, "grantsStamp": {old}}), &pv)
	if pv.WarningMessage != "" || len(PatreonGrants()) != 3 {
		t.Fatalf("quick-add with the current stamp: warning %q, %d grants; want c added", pv.WarningMessage, len(PatreonGrants()))
	}

	pv = PageVars{}
	adminGrantRevoke(postForm("/admin", url.Values{"revokeEmail": {"a@example.com"}, "grantsStamp": {old}}), &pv)
	if !strings.Contains(pv.WarningMessage, access.ErrGrantsChanged.Error()) || len(PatreonGrants()) != 3 {
		t.Errorf("revoke from a moved table: warning %q, %d grants; want it refused", pv.WarningMessage, len(PatreonGrants()))
	}

	pv = PageVars{}
	adminGrantRevoke(postForm("/admin", url.Values{"revokeEmail": {"a@example.com"}, "grantsStamp": {grantsStamp(PatreonGrants())}}), &pv)
	if pv.WarningMessage != "" || len(PatreonGrants()) != 2 {
		t.Errorf("revoke with the current stamp: warning %q, %d grants; want a removed", pv.WarningMessage, len(PatreonGrants()))
	}

	pv = PageVars{}
	adminGrantRevoke(postForm("/admin", url.Values{"revokeEmail": {"b@example.com"}}), &pv)
	if pv.WarningMessage != "" || len(PatreonGrants()) != 1 {
		t.Errorf("revoke with no stamp: warning %q, %d grants; want b removed", pv.WarningMessage, len(PatreonGrants()))
	}
}

func TestAdminToolsLinkTheGatewayAdmin(t *testing.T) {
	savedDev, savedSig, savedCfg := DevMode, SigCheck, Config().APIGateway
	t.Cleanup(func() { DevMode, SigCheck, Config().APIGateway = savedDev, savedSig, savedCfg })
	DevMode, SigCheck = true, false
	Config().APIGateway = APIGatewayConfig{URL: "https://api.example", Games: []matcher.Game{"magic"}}
	req := httptest.NewRequest(http.MethodGet, "/admin?page=tools", nil)
	req.Host = "mtgban.com"
	rec := httptest.NewRecorder()
	testSite.Admin(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `href="https://api.example/admin"`) {
		t.Error("tools page does not link the gateway admin")
	}
	if !strings.Contains(body, `value="demokey"`) {
		t.Error("tools page does not offer the demo key")
	}
}

func TestAdminDemoKeyExpiresForTheDemoUser(t *testing.T) {
	withSigMode(t, true, false)

	withAPIUserSecret(t, DefaultAPIDemoUser, goldenSecret)

	// A blank user is the demo user, from the button and the form alike.
	for _, form := range []url.Values{{"tool": {"demokey"}}, {"tool": {"newKey"}, "user": {""}, "duration": {"30"}}} {
		tool := form.Get("tool")
		rec := httptest.NewRecorder()
		testSite.Admin(rec, adminRequest(http.MethodPost, form))
		key := mintedKey(t, rec)
		blob, err := base64.StdEncoding.DecodeString(key)
		if err != nil {
			t.Fatalf("%s did not mint a key: %q", tool, key)
		}
		claims, err := url.ParseQuery(string(blob))
		if err != nil {
			t.Fatal(err)
		}
		if claims.Get("Expires") == "" {
			t.Errorf("the demo key is permanent: %v", claims)
		}
		if !strings.Contains(string(blob), url.QueryEscape(DefaultAPIDemoUser)) {
			t.Errorf("the demo key is not the demo user's: %v", claims)
		}
	}
}

// Each package's demo key signs the scope and modes the gateway would: an
// explicit package's picked family joins TCGplayer's.
func TestAdminDemoKeyPerPackage(t *testing.T) {
	withSigMode(t, true, false)
	withAPIUserSecret(t, DefaultAPIDemoUser, goldenSecret)
	stubScrapers(t, magicStub)

	cases := []struct {
		pkg, store, scope, modes string
	}{
		{"all_data", "", "ALL_ACCESS", "retail,buylist,sealed,graded,newspaper"},
		{"all_stores", "", "BASE_ACCESS", "retail,buylist,graded"},
		{"starter", "ck", "CK,CKBLLast,CKGraded,SYP,TCGLow,TCGMarket,TCGPlayer", "retail,buylist,graded"},
	}
	for _, c := range cases {
		form := url.Values{"tool": {"demokey"}, "package": {c.pkg}, "store": {c.store}}
		rec := httptest.NewRecorder()
		testSite.Admin(rec, adminRequest(http.MethodPost, form))
		blob, err := base64.StdEncoding.DecodeString(mintedKey(t, rec))
		if err != nil {
			t.Fatalf("%s: %v", c.pkg, err)
		}
		claims, err := url.ParseQuery(string(blob))
		if err != nil {
			t.Fatal(err)
		}
		if claims.Get("API") != c.scope || claims.Get("APImode") != c.modes || claims.Get("UserEmail") != DefaultAPIDemoUser || claims.Get("Expires") == "" {
			t.Errorf("%s: claims %v, want %s %s", c.pkg, claims, c.scope, c.modes)
		}
	}

	// A store the package cannot pick, the bundled family among them, mints nothing.
	for _, form := range []url.Values{
		{"tool": {"demokey"}, "package": {"starter"}, "store": {"tcg"}},
		{"tool": {"demokey"}, "package": {"starter"}},
		{"tool": {"demokey"}, "package": {"patreon"}},
	} {
		rec := httptest.NewRecorder()
		testSite.Admin(rec, adminRequest(http.MethodPost, form))
		if strings.Contains(rec.Body.String(), "New key: <input") || !strings.Contains(rec.Body.String(), "error: unknown") {
			t.Errorf("%v: minted a key or said nothing", form)
		}
	}
}

// With TCGplayer not served, an explicit package's key would sign the picked
// store alone, so none is minted.
func TestAdminDemoKeyNeedsTheBundledFamily(t *testing.T) {
	withSigMode(t, true, false)
	withAPIUserSecret(t, DefaultAPIDemoUser, goldenSecret)
	stub := magicStub
	stub.retailBlock = []string{"TCGLow", "TCGDirectLow", "TCGMarket", "TCGPlayer"}
	stub.buylistBlock = []string{"SYP"}
	stubScrapers(t, stub)

	rec := httptest.NewRecorder()
	testSite.Admin(rec, adminRequest(http.MethodPost, url.Values{"tool": {"demokey"}, "package": {"starter"}, "store": {"ck"}}))
	if strings.Contains(rec.Body.String(), "New key: <input") || !strings.Contains(rec.Body.String(), "not served") {
		t.Error("minted a key without TCGplayer, or said nothing")
	}
}

// The tools tab offers a button per preset package and the explicit one's store picker.
func TestAdminDemoKeyButtonsFollowThePriceList(t *testing.T) {
	withSigMode(t, true, false)
	stubScrapers(t, magicStub)

	rec := httptest.NewRecorder()
	testSite.Admin(rec, adminRequest(http.MethodGet, url.Values{"page": {"tools"}}))
	body := rec.Body.String()
	for _, want := range []string{
		`name="package" value="all_data"`,
		`name="package" value="all_stores"`,
		`<input type="hidden" name="package" value="starter"/>`,
		`<option value="ck">Card Kingdom</option>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("tools tab lacks %s", want)
		}
	}
	if strings.Contains(body, `<button type="submit" name="package" value="starter"`) {
		t.Error("the explicit package is offered as a plain button")
	}
	if strings.Contains(body, `<option value="tcg">`) {
		t.Error("the bundled family is offered as a pick")
	}
}

// An admin ends every login of the email they name, needing no session of
// it, and the answer is on the page rather than in a URL.
func TestAdminLogsAMemberOutEverywhere(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	freshPokes(t)
	rig.session("")
	young := rig.sig("Legacy", 1*day)

	for _, tc := range []struct {
		email, want string
		served      bool
	}{
		{"", "error: missing email", true},
		{" " + rig.user.Email + " ", "Logged out " + rig.user.Email + " on every site, saved logins removed: 1", false},
	} {
		rec := httptest.NewRecorder()
		rig.site.Admin(rec, adminRequest(http.MethodPost, url.Values{"tool": {"endlogins"}, "email": {tc.email}}))
		if rec.Code != http.StatusOK || !strings.Contains(html.UnescapeString(rec.Body.String()), tc.want) {
			t.Errorf("%q: status %d, want the page to say %q", tc.email, rec.Code, tc.want)
		}
		if got := rig.page(browser(young, "")...).reached; got != tc.served {
			t.Errorf("%q: the member's copy served %v, want %v", tc.email, got, tc.served)
		}
	}
}

func TestAdminNewKeyDefaultsABlankDuration(t *testing.T) {
	withSigMode(t, true, false)

	const user = "ops@example.com"
	withAPIUserSecret(t, user, goldenSecret)

	rec := httptest.NewRecorder()
	testSite.Admin(rec, adminRequest(http.MethodPost, url.Values{"tool": {"newKey"}, "user": {user}, "duration": {""}}))
	key := mintedKey(t, rec)
	blob, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatalf("minted key is not base64: %v", err)
	}
	claims, err := url.ParseQuery(string(blob))
	if err != nil {
		t.Fatal(err)
	}
	if claims.Get("Expires") == "" {
		t.Errorf("a blank duration minted a permanent key: %v", claims)
	}
}

// mintedKey is the API key a newKey or demokey POST answered with. It is
// on the page itself, never in a redirect's URL, and the page is not cached.
func mintedKey(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
		t.Fatalf("answered %d to %q, want the page", rec.Code, rec.Header().Get("Location"))
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control %q, want no-store", cc)
	}
	m := regexp.MustCompile(`New key: <input value="([^"]*)"`).FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatal("no key on the page")
	}
	return html.UnescapeString(m[1])
}

// adminRequest is method to the admin page from this site, with form in a
// POST's body or a GET's query string.
func adminRequest(method string, form url.Values) *http.Request {
	var req *http.Request
	if method == http.MethodGet {
		req = httptest.NewRequest(method, "/admin?"+form.Encode(), nil)
	} else {
		req = httptest.NewRequest(method, "/admin", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Host = "mtgban.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	return req
}

// withInertAdminTools gives the admin tools a site and a config on which
// running each one leaves a message and changes nothing: every file they
// read is missing, a stash is already running, and a restart is counted
// rather than made. The count is returned.
func withInertAdminTools(t *testing.T) (*site, *atomic.Int32) {
	t.Helper()
	withSigMode(t, true, false)
	withAPIUserSecret(t, DefaultAPIDemoUser, goldenSecret)
	withAPIUserSecret(t, "ops@example.com", goldenSecret)

	dir := t.TempDir()
	Config().Game = "lorcana"
	Config().sourcePath = filepath.Join(dir, "config.json")
	Config().DatastorePath = filepath.Join(dir, "datastore.json.xz")

	savedConfigBucket, savedDataBucket := ConfigBucket, DataBucket
	savedStashing, savedRestart := stashingInProgress.Load(), restartServer
	restarts := &atomic.Int32{}
	ConfigBucket, DataBucket = &simplecloud.FileBucket{}, &simplecloud.FileBucket{}
	stashingInProgress.Store(true)
	restartServer = func() { restarts.Add(1) }

	s := newSite()
	t.Cleanup(func() {
		for deadline := time.Now().Add(10 * time.Second); s.reloads.Status().Running && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
		ConfigBucket, DataBucket = savedConfigBucket, savedDataBucket
		stashingInProgress.Store(savedStashing)
		restartServer = savedRestart
	})
	return s, restarts
}

// Every admin action that changes state - a restart, a reload, a dispatch,
// a stash, a new key - runs only from a same-site POST's body, so
// a link an admin is sent to cannot start one.
func TestAdminActionsRunOnlyFromASameSitePost(t *testing.T) {
	s, restarts := withInertAdminTools(t)
	withMetricsInstance(t, "lorcana")
	resetMetricsCache(t)
	metrics := newFakeMetrics()
	withMetricsStore(t, metrics)

	// key "#" is a 303 back to the Remove view at the row the want ends with
	actions := []struct {
		form      url.Values
		key, want string
	}{
		{url.Values{"tool": {"datastore"}}, "msg", "Reloading the datastore"},
		{url.Values{"tool": {"config"}}, "msg", "Failed to reload config"},
		{url.Values{"tool": {"checkpoints"}}, "msg", "checkpoints"},
		{url.Values{"tool": {"snapshot"}}, "msg", "Stashing is already in progress"},
		{url.Values{"tool": {"metricsfold"}}, "msg", "Metrics jobs are not enabled"},
		{url.Values{"tool": {"server"}}, "msg", "Restarting the server"},
		{url.Values{"tool": {"newKey"}, "user": {"ops@example.com"}, "duration": {"30"}}, "", "New key: "},
		{url.Values{"tool": {"demokey"}}, "", "New key: "},
		{url.Values{"tool": {"endlogins"}}, "", "error: missing email"},
		{url.Values{"refresh": {"zz-unknown"}}, "msg", "zz-unknown not found"},
		{url.Values{"reload": {"zz-unknown"}, "table": {"retail"}, "tag": {"ZZ"}}, "msg", "reload of zz-unknown error"},
		{url.Values{"page": {"metrics"}, "view": {"remove"}, "reviewName": {"sets.sort"}, "reviewValue": {"name"}, "reviewVerdict": {"keep"}, "reviewNote": {"a note"}}, "#", "?page=metrics&view=remove&area=search&saved=1#rm-sets.sort----name"},
		{url.Values{"page": {"metrics"}, "view": {"remove"}, "reviewName": {"sets.sort"}, "reviewValue": {"name"}, "reviewVerdict": {"clear"}}, "#", "?page=metrics&view=remove&area=search&cleared=1#rm-sets.sort----name"},
	}

	for _, action := range actions {
		name := action.form.Encode()

		rec := httptest.NewRecorder()
		s.Admin(rec, adminRequest(http.MethodGet, action.form))
		if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
			t.Errorf("%s: a GET answered %d to %q, want the page", name, rec.Code, rec.Header().Get("Location"))
		}

		req := httptest.NewRequest(http.MethodPost, "/admin?"+action.form.Encode(), strings.NewReader(""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Host = "mtgban.com"
		rec = httptest.NewRecorder()
		s.Admin(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
			t.Errorf("%s: a POST's query string answered %d to %q, want the page", name, rec.Code, rec.Header().Get("Location"))
		}

		req = adminRequest(http.MethodPost, action.form)
		req.Header.Set("Origin", "https://evil.example")
		rec = httptest.NewRecorder()
		s.Admin(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: a cross-site POST answered %d, want 403", name, rec.Code)
		}
	}
	if restarts.Load() != 0 || !s.reloads.Status().StartedAt.IsZero() {
		t.Fatalf("a link restarted the server %d times or reloaded the datastore: %+v", restarts.Load(), s.reloads.Status())
	}
	if len(metrics.saved)+len(metrics.deleted) != 0 {
		t.Fatalf("a link or another site's form wrote %d review marks and cleared %d", len(metrics.saved), len(metrics.deleted))
	}

	for _, action := range actions {
		req := adminRequest(http.MethodPost, action.form)
		req.Header.Set("Origin", "https://mtgban.com")
		rec := httptest.NewRecorder()
		s.Admin(rec, req)
		if action.key == "#" {
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin"+action.want {
				t.Errorf("%s: a same-site POST answered %d to %q, want a 303 to the row", action.form.Encode(), rec.Code, rec.Header().Get("Location"))
			}
			continue
		}
		// No key: the result is on the page the POST answers
		if action.key == "" {
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), action.want) {
				t.Errorf("%s: a same-site POST answered %d without %q on the page", action.form.Encode(), rec.Code, action.want)
			}
			continue
		}
		loc, err := url.Parse(rec.Header().Get("Location"))
		if rec.Code != http.StatusFound || err != nil {
			t.Errorf("%s: a same-site POST answered %d to %q, want a redirect", action.form.Encode(), rec.Code, rec.Header().Get("Location"))
			continue
		}
		if !strings.Contains(loc.Query().Get(action.key), action.want) {
			t.Errorf("%s: redirected to %q, want %s to say %q", action.form.Encode(), loc, action.key, action.want)
		}
	}
	if len(metrics.saved) != 1 || metrics.saved[0].Note != "a note" || len(metrics.deleted) != 1 {
		t.Errorf("same-site POSTs saved %+v and cleared %q, want one each", metrics.saved, metrics.deleted)
	}
	for deadline := time.Now().Add(5 * time.Second); restarts.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if restarts.Load() != 1 || s.reloads.Status().StartedAt.IsZero() {
		t.Errorf("the POSTs restarted the server %d times, want 1, or did not reload the datastore", restarts.Load())
	}

	// A POST with no Origin at all, as curl sends, is this site's own, and
	// so is one from any host whose Origin names it, a dev box included.
	rec := httptest.NewRecorder()
	s.Admin(rec, adminRequest(http.MethodPost, url.Values{"tool": {"snapshot"}}))
	if rec.Code != http.StatusFound {
		t.Errorf("a POST without an Origin answered %d, want a redirect", rec.Code)
	}
	dev := adminRequest(http.MethodPost, url.Values{"tool": {"snapshot"}})
	dev.Host = "127.0.0.1:8080"
	dev.Header.Set("Origin", "http://127.0.0.1:8080")
	rec = httptest.NewRecorder()
	s.Admin(rec, dev)
	if rec.Code != http.StatusFound {
		t.Errorf("a same-host POST on a dev box answered %d, want a redirect", rec.Code)
	}
	// The browser's own word on where the form came from settles it.
	fetched := adminRequest(http.MethodPost, url.Values{"tool": {"snapshot"}})
	fetched.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	s.Admin(rec, fetched)
	if rec.Code != http.StatusForbidden {
		t.Errorf("a POST the browser calls cross-site answered %d, want 403", rec.Code)
	}
	// Without it, Origin is read against the public host behind the proxy,
	// scheme included.
	proxied := adminRequest(http.MethodPost, url.Values{"tool": {"snapshot"}})
	proxied.Host = "backend:8080"
	proxied.Header.Set("X-Forwarded-Host", "mtgban.com")
	proxied.Header.Set("X-Forwarded-Proto", "https")
	proxied.Header.Set("Origin", "https://mtgban.com")
	rec = httptest.NewRecorder()
	s.Admin(rec, proxied)
	if rec.Code != http.StatusFound {
		t.Errorf("a same-site POST behind the proxy answered %d, want a redirect", rec.Code)
	}
	plain := adminRequest(http.MethodPost, url.Values{"tool": {"snapshot"}})
	plain.Header.Set("X-Forwarded-Proto", "https")
	plain.Header.Set("Origin", "http://mtgban.com")
	rec = httptest.NewRecorder()
	s.Admin(rec, plain)
	if rec.Code != http.StatusForbidden {
		t.Errorf("a POST from the plain-http page answered %d, want 403", rec.Code)
	}
}

// The views and the invite link change nothing, so a GET still reaches them.
func TestAdminViewsAnswerAGet(t *testing.T) {
	s, _ := withInertAdminTools(t)

	for _, c := range []struct {
		query, want string
	}{
		{"page=tools", `name="tool" value="server"`},
		{"msg=hello+admin", "hello admin"},
		{"logs=zz-unknown", "zz-unknown not found"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/admin?"+c.query, nil)
		req.Host = "mtgban.com"
		rec := httptest.NewRecorder()
		s.Admin(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%s: status %d, want the page with %s", c.query, rec.Code, c.want)
		}
	}

	// Invites are minted on the Invites tab; a tool query mints none.
	req := httptest.NewRequest(http.MethodGet, "/admin?tool=invite&tier=Free&duration=7", nil)
	req.Host = "mtgban.com"
	rec := httptest.NewRecorder()
	s.Admin(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" || strings.Contains(rec.Body.String(), "/?sig=") {
		t.Errorf("an invite GET answered %d to %q, want the page and no link", rec.Code, rec.Header().Get("Location"))
	}
}

// A page's log is served whole: the rotated file, then the current one.
func TestAdminServesTheRotatedLogThenTheCurrent(t *testing.T) {
	s, _ := withInertAdminTools(t)
	oldDir, oldPages := LogDir, LogPages
	t.Cleanup(func() { LogDir, LogPages = oldDir, oldPages })
	quiet := log.New(io.Discard, "", 0)
	LogDir, LogPages = t.TempDir(), map[string]*log.Logger{"Admin": quiet, "Search": quiet}
	// A real server, since a recorder does not hold a body to its Content-Length.
	server := httptest.NewServer(http.HandlerFunc(s.Admin))
	defer server.Close()
	for _, c := range []struct{ file, text, want string }{
		{"Search.log", "newer\n", "newer\n"},
		{"Search.log.1", "older\n", "older\nnewer\n"},
	} {
		err := os.WriteFile(filepath.Join(LogDir, c.file), []byte(c.text), 0600)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.Get(server.URL + "/admin?logs=Search")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || string(body) != c.want {
			t.Errorf("with %s: status %d, body %q, error %v, want %q", c.file, resp.StatusCode, body, err, c.want)
		}
	}
}

// The tcgcsv ingest runs from its workflow: the site offers no button for
// it, and a posted tool=tcgcsv is an unknown tool, answered with the page.
func TestAdminHasNoTCGCSVTool(t *testing.T) {
	s, _ := withInertAdminTools(t)
	req := adminRequest(http.MethodPost, url.Values{"tool": {"tcgcsv"}})
	req.Header.Set("Origin", "https://mtgban.com")
	rec := httptest.NewRecorder()
	s.Admin(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
		t.Errorf("tool=tcgcsv answered %d to %q, want the page", rec.Code, rec.Header().Get("Location"))
	}
	if strings.Contains(rec.Body.String(), "Ingesting latest TCGCSV prices") {
		t.Error("tool=tcgcsv still starts an ingest")
	}
	for _, mobile := range []bool{false, true} {
		out := renderPage(t, "admin.html", mobile, PageVars{UserNav: &NavElem{Short: "b"}})
		if strings.Contains(out, `name="tool" value="tcgcsv"`) {
			t.Errorf("mobile %v: the admin page still has a tcgcsv button", mobile)
		}
	}
}

// These are go-mtgban's workflow names; its workflows_test.go pins the other side.
func TestNewBantoolWorkflow(t *testing.T) {
	tests := []struct {
		game  matcher.Game
		store string
		want  bantoolWorkflow
	}{
		{"magic", "cardkingdom", bantoolWorkflow{
			EventType: "magic-cardkingdom",
			File:      "bantool-magic-cardkingdom.yml",
			RunName:   "magic / cardkingdom",
		}},
		{"lorcana", "tcg_index", bantoolWorkflow{
			EventType: "lorcana-tcg_index",
			File:      "bantool-lorcana-tcg_index.yml",
			RunName:   "lorcana / tcg_index",
		}},
	}
	for _, tt := range tests {
		got := newBantoolWorkflow(tt.game, tt.store)
		if got != tt.want {
			t.Errorf("newBantoolWorkflow(%q, %q) = %+v, want %+v", tt.game, tt.store, got, tt.want)
		}
	}
}

// Pins the stale badge, the section header's count and the banner's own
// "Stale (N):" text - not the row's logs link, which renders regardless.
func TestAdminDashboardShowsStaleBadgeAndBanner(t *testing.T) {
	withSigMode(t, true, false)

	threeDaysAgo := time.Now().Add(-72 * time.Hour)
	sellers := []mtgban.Seller{inventoryOf("CK", 5, threeDaysAgo)}
	var noVendors []mtgban.Vendor
	withPrices(t, sellers, noVendors)
	withScraperIndex(t, buildScraperIndex(map[string]map[string][]string{
		"cardkingdom": {"retail": {"CK"}},
	}))

	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req.Host = "mtgban.com"
	rec := httptest.NewRecorder()
	testSite.Admin(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()

	if !strings.Contains(body, "stale 3d") {
		t.Error("dashboard row is missing the stale 3d badge")
	}
	if !strings.Contains(body, `<span class="admin-stale-count">1 stale</span>`) {
		t.Error("the Retail Scrapers section header does not count the stale row")
	}
	if !strings.Contains(body, "Stale (1):") {
		t.Error("the page-top banner is missing or miscounts the stale store")
	}
}

// A dump that names no time leaves its store's timestamp nil: the row says
// so, and the rest of the page renders.
func TestAdminDashboardShowsAStoreWithNoTimestamp(t *testing.T) {
	withSigMode(t, true, false)

	seller := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"uuid-0": {{Price: 1}}}, mtgban.ScraperInfo{Name: "CK", Shorthand: "CK"})
	sellers := []mtgban.Seller{seller}
	var noVendors []mtgban.Vendor
	withPrices(t, sellers, noVendors)
	withScraperIndex(t, buildScraperIndex(map[string]map[string][]string{
		"cardkingdom": {"retail": {"CK"}},
	}))

	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	req.Host = "mtgban.com"
	rec := httptest.NewRecorder()
	testSite.Admin(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Stale (1):") {
		t.Errorf("status %d, or the banner does not count the store with no timestamp", rec.Code)
	}
}

// adminSavingFields are the form fields an admin editor or form saves from,
// each with a value its editor refuses, so that reading it leaves a warning
// and saves nothing.
var adminSavingFields = map[string]string{
	"textArea":               "not json",
	"checkpointsTextArea":    "not json",
	"aclTextArea":            "not json",
	"affiliatesTextArea":     "not json",
	"datasetsTextArea":       "not json",
	"infrastructureTextArea": "not json",
	"keyOverridesTextArea":   "not json",
	"grantEmail":             "not-an-email",
	"revokeEmail":            "nobody@example.invalid",
	"updateEmail":            "nobody@example.invalid",
}

// runAdminEditors runs every editor and form the admin page saves from on r.
func runAdminEditors(r *http.Request) PageVars {
	var pv PageVars
	adminConfigEditor(r, &pv)
	adminCheckpointsEditor(r, &pv)
	adminACLEditor(r, &pv)
	adminAffiliatesEditor(r, &pv)
	adminDatasetsEditor(r, &pv)
	adminInfrastructureEditor(r, &pv)
	testSite.adminKeyOverrides(r, nil, &pv)
	adminGrantSave(r, &pv)
	adminGrantRevoke(r, &pv)
	return pv
}

func postForm(target string, form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

// An editor reads what it saves from a POST's body: the same field in a
// link's query string, which a page on another site can send an admin to,
// reaches no editor.
func TestAdminEditorsSaveOnlyFromAPostBody(t *testing.T) {
	withConfigCopy(t)
	for field, value := range adminSavingFields {
		form := url.Values{field: {value}}

		pv := runAdminEditors(postForm("/admin", form))
		if pv.WarningMessage == "" {
			t.Errorf("%s: a POST did not reach its editor", field)
		}

		pv = runAdminEditors(httptest.NewRequest(http.MethodGet, "/admin?"+form.Encode(), nil))
		if pv.WarningMessage != "" {
			t.Errorf("%s: a GET reached its editor: %s", field, pv.WarningMessage)
		}

		pv = runAdminEditors(postForm("/admin?"+form.Encode(), nil))
		if pv.WarningMessage != "" {
			t.Errorf("%s: a POST's query string reached its editor: %s", field, pv.WarningMessage)
		}
	}
}

// Removing a session store and minting an API key both write, so a link
// naming them renders the page and does neither.
func TestAdminLinksDoNotRemoveStoresOrMintKeys(t *testing.T) {
	keepScrapers(t)
	withSigMode(t, true, false)

	_, err := Sessions.Publish(backend(), sessionstore.Retail, sessionInfo("ZZS"), []UploadEntry{{CardID: "uuid-a", OriginalPrice: 1}})
	if err != nil {
		t.Fatalf("publishing: %s", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/admin?removestore=ZZS&kind=retail", nil)
	rec := httptest.NewRecorder()
	testSite.Admin(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("a removestore link answered %d, want the page", rec.Code)
	}
	_, err = currentPrices().sellerInventory("ZZS")
	if err != nil {
		t.Error("a removestore link removed ZZS")
	}

	// Both users already hold a secret, so even a minted key writes nothing.
	const user = "ops@example.com"
	withAPIUserSecret(t, user, goldenSecret)
	withAPIUserSecret(t, DefaultAPIDemoUser, goldenSecret)
	for _, tool := range []string{"newKey&user=" + user + "&duration=30", "demokey"} {
		req = httptest.NewRequest(http.MethodGet, "/admin?page=tools&tool="+tool, nil)
		req.Host = "mtgban.com"
		rec = httptest.NewRecorder()
		testSite.Admin(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
			t.Errorf("a %s link answered %d to %q, want the page", tool, rec.Code, rec.Header().Get("Location"))
		}
	}
}

// A POST the browser marks as from another site, or whose Origin is not this
// site's own, scheme and public host behind the proxy included, is refused
// before any editor reads it; this site's own, a dev box's, or none passes.
func TestAdminRefusesCrossSitePosts(t *testing.T) {
	withSigMode(t, true, false)
	withConfigCopy(t)

	for _, c := range []struct {
		host, forwardedHost, origin, fetchSite string
		want                                   int
	}{
		{"mtgban.com", "", "https://evil.example", "", http.StatusForbidden},
		{"mtgban.com", "", "https://mtgban.com.evil.example", "", http.StatusForbidden},
		{"mtgban.com", "", "http://mtgban.com", "", http.StatusForbidden},
		{"mtgban.com", "", "null", "", http.StatusForbidden},
		{"mtgban.com", "", "", "cross-site", http.StatusForbidden},
		{"mtgban.com", "", "https://mtgban.com", "same-site", http.StatusForbidden},
		{"mtgban.com", "", "https://mtgban.com", "", http.StatusOK},
		{"mtgban.com", "", "https://mtgban.com", "same-origin", http.StatusOK},
		{"mtg.ban.cards", "", "https://mtg.ban.cards", "", http.StatusOK},
		{"mtg.ban.cards", "", "https://www.mtgban.com", "", http.StatusForbidden},
		{"mtg.ban.cards", "", "https://ban.cards.evil.example", "", http.StatusForbidden},
		// Behind a proxy that names its upstream as Host
		{"backend:8080", "mtgban.com", "https://mtgban.com", "", http.StatusOK},
		{"127.0.0.1:8080", "", "http://127.0.0.1:8080", "", http.StatusOK},
		{"127.0.0.1:8080", "", "http://evil.example", "", http.StatusForbidden},
		{"127.0.0.1:8080", "", "null", "", http.StatusForbidden},
		{"mtgban.com", "", "", "", http.StatusOK},
	} {
		req := postForm("/admin?page=acl", url.Values{"aclTextArea": {"not json"}})
		req.Host = c.host
		req.Header.Set("X-Forwarded-Proto", "https")
		if c.forwardedHost != "" {
			req.Header.Set("X-Forwarded-Host", c.forwardedHost)
		}
		if c.origin != "" {
			req.Header.Set("Origin", c.origin)
		}
		if c.fetchSite != "" {
			req.Header.Set("Sec-Fetch-Site", c.fetchSite)
		}
		rec := httptest.NewRecorder()
		testSite.Admin(rec, req)
		if rec.Code != c.want {
			t.Errorf("host %q origin %q fetch %q: status %d, want %d", c.host, c.origin, c.fetchSite, rec.Code, c.want)
		}
		if c.want == http.StatusOK && !strings.Contains(rec.Body.String(), "Access table not saved") {
			t.Errorf("host %q origin %q: the editor did not read the POST", c.host, c.origin)
		}
	}
}

// subViewsOf keeps the rows under newspaper/ and sleepers/, the trailing
// slash included so a bare "newspaper" is not one, in the order TopPages
// gave them, so the sub-view table needs no second sort. Nothing matching
// is nil.
func TestSubViewsOf(t *testing.T) {
	for _, tc := range []struct {
		name string
		all  []observability.PathAgg
		want []observability.PathAgg
	}{
		{
			"the sub-views",
			[]observability.PathAgg{
				{Path: "search", Hits: 1130017, Uniques: 173},
				{Path: "sleepers/mismatch", Hits: 1207, Uniques: 26},
				{Path: "sets", Hits: 893, Uniques: 49},
				{Path: "newspaper/index", Hits: 700, Uniques: 54},
				{Path: "newspaper", Hits: 400, Uniques: 12},
				{Path: "sleepers", Hits: 300, Uniques: 9},
				{Path: "admin", Hits: 215, Uniques: 4},
				{Path: "newspaper/syp", Hits: 21, Uniques: 11},
			},
			[]observability.PathAgg{
				{Path: "sleepers/mismatch", Hits: 1207, Uniques: 26},
				{Path: "newspaper/index", Hits: 700, Uniques: 54},
				{Path: "newspaper/syp", Hits: 21, Uniques: 11},
			},
		},
		{
			"input order",
			[]observability.PathAgg{{Path: "newspaper/a", Hits: 10}, {Path: "search", Hits: 25}, {Path: "sleepers/b", Hits: 30}, {Path: "newspaper/c", Hits: 20}},
			[]observability.PathAgg{{Path: "newspaper/a", Hits: 10}, {Path: "sleepers/b", Hits: 30}, {Path: "newspaper/c", Hits: 20}},
		},
		{"nothing", nil, nil},
		{"nothing matching", []observability.PathAgg{{Path: "search"}}, nil},
	} {
		got := subViewsOf(tc.all)
		if !slices.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A bare /admin opens the tab last open, a bare Metrics tab its last view; an address that names more is kept.
func TestAdminResume(t *testing.T) {
	const view = "view=stores&days=30&instance=all"
	for _, c := range []struct{ name, method, query, tab, view, want string }{
		{"first visit", http.MethodGet, "", "", "", ""},
		{"last tab", http.MethodGet, "", "usage", view, "/admin?page=usage"},
		{"last tab was Metrics", http.MethodGet, "", "metrics", view, "/admin?days=30&instance=all&page=metrics&view=stores"},
		{"Metrics never opened on a view", http.MethodGet, "", "metrics", "", "/admin?page=metrics"},
		{"the Metrics tab", http.MethodGet, "page=metrics", "usage", view, "/admin?days=30&instance=all&page=metrics&view=stores"},
		{"a view that says nothing", http.MethodGet, "page=metrics", "metrics", "&", ""},
		{"a named view", http.MethodGet, "page=metrics&view=overview", "metrics", view, ""},
		{"a named tab", http.MethodGet, "page=dashboard", "metrics", view, ""},
		{"a message", http.MethodGet, "msg=done", "metrics", view, ""},
		{"a form", http.MethodPost, "", "metrics", view, ""},
	} {
		r := httptest.NewRequest(c.method, "/admin?"+c.query, nil)
		if c.tab != "" {
			r.AddCookie(&http.Cookie{Name: "AdminTab", Value: c.tab})
		}
		if c.view != "" {
			r.AddCookie(&http.Cookie{Name: "AdminMetricsView", Value: c.view})
		}
		rec := httptest.NewRecorder()
		done := adminResume(rec, r)
		if got := rec.Header().Get("Location"); got != c.want || done != (c.want != "") {
			t.Errorf("%s: sent to %q (done %v), want %q", c.name, got, done, c.want)
		}
	}
}
