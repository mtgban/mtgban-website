package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mtgban/mtgban-website/internal/access"
	"github.com/mtgban/mtgban-website/internal/infrastructure"
	"github.com/mtgban/mtgban-website/timeseries"
)

// The editor must not accept a table that locks the site out of fixing it.
func TestValidateACLTable(t *testing.T) {
	if err := validateACLTable(access.Table{}); err == nil {
		t.Error("empty table accepted")
	}
	noAdmin := access.Table{"Root": {"Search": {}}}
	if err := validateACLTable(noAdmin); err == nil {
		t.Error("table without any Admin tier accepted")
	}
	empty := access.Table{"Root": {"Admin": {}}, "Mods": {"Alerts": {"AlertChannels": ""}}}
	if err := validateACLTable(empty); err == nil {
		t.Error("table with an empty option accepted")
	}
	ok := access.Table{"Root": {"Search": {}, "Admin": {}}, "Mods": {"Search": {}}}
	if err := validateACLTable(ok); err != nil {
		t.Errorf("valid table refused: %v", err)
	}
}

// withAffiliateConfig points the config's affiliates path at the given
// value for one test, restoring the config and the published value after.
func withAffiliateConfig(t *testing.T, path string) {
	t.Helper()
	withConfigCopy(t)
	savedValue := affiliatesPtr.Load()
	t.Cleanup(func() { affiliatesPtr.Store(savedValue) })
	Config().AffiliatesPath = path
}

// With no path configured, both Load and Save refuse rather than reaching
// for a path that names no file.
func TestNoAffiliatesPathIsRefused(t *testing.T) {
	withAffiliateConfig(t, "")
	if err := loadAffiliates(context.Background()); err == nil {
		t.Error("load with no affiliates path did not error")
	}
	if err := saveAffiliates(context.Background(), AffiliatesConfig{}); err == nil {
		t.Error("save with no affiliates path did not error")
	}
}

// A Load reads the affiliate data from its shared file.
func TestLoadAffiliatesReadsThePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "affiliates.json")
	data := []byte(`{"affiliate": {"TCG": "67890"}, "affiliates_list": ["CK", "SCG"]}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	withAffiliateConfig(t, path)
	if err := loadAffiliates(context.Background()); err != nil {
		t.Fatal(err)
	}
	if Affiliates().Codes["TCG"] != "67890" {
		t.Errorf("codes did not come from the path: %v", Affiliates().Codes)
	}
	if len(Affiliates().List) != 2 {
		t.Errorf("got %d list entries from the path, want 2", len(Affiliates().List))
	}
	if Affiliates().BuylistList != nil {
		t.Errorf("buylist list not in the file but not empty: %v", Affiliates().BuylistList)
	}
}

// A save writes the shared file and publishes the value. (The peer
// notification is a no-op here: tests run without a price DB.)
func TestSaveAffiliatesWritesThePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "affiliates.json")
	withAffiliateConfig(t, path)

	next := AffiliatesConfig{Codes: map[string]string{"TCG": "67890"}, List: []string{"CK"}}
	if err := saveAffiliates(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	if Affiliates().Codes["TCG"] != "67890" {
		t.Errorf("published codes are not the saved ones: %v", Affiliates().Codes)
	}

	var onDisk AffiliatesConfig
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &onDisk); err != nil {
		t.Fatal(err)
	}
	if onDisk.Codes["TCG"] != "67890" || len(onDisk.List) != 1 {
		t.Errorf("file holds %+v, want the saved value", onDisk)
	}
}

// A configured path that cannot be read is an error, not a silent fallback,
// and the previously published value survives the failed reload.
func TestLoadAffiliatesKeepsTheValueOnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "affiliates.json")
	data := []byte(`{"affiliate": {"TCG": "12345"}}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	withAffiliateConfig(t, path)
	if err := loadAffiliates(context.Background()); err != nil {
		t.Fatal(err)
	}

	Config().AffiliatesPath = filepath.Join(t.TempDir(), "nope.json")
	if err := loadAffiliates(context.Background()); err == nil {
		t.Fatal("missing affiliates path did not error")
	}
	if Affiliates().Codes["TCG"] != "12345" {
		t.Errorf("failed reload dropped the codes: %v", Affiliates().Codes)
	}
}

// withDatasetsConfig points the config's datasets path at the given value
// for one test, restoring the config, the published datasets and the chart
// providers after.
func withDatasetsConfig(t *testing.T, path string) {
	t.Helper()
	withConfigCopy(t)
	savedValue := datasetsPtr.Load()
	savedRegistry := providerRegistry.Load()
	t.Cleanup(func() {
		datasetsPtr.Store(savedValue)
		providerRegistry.Store(savedRegistry)
	})
	Config().DatasetsPath = path
}

// With no path configured there are no datasets, even ones read from a path
// the config named before.
func TestDatasetsWithoutAPathAreNone(t *testing.T) {
	withDatasetsConfig(t, "")
	datasetsPtr.Store(&[]DatasetConfig{{PublicName: "Stale", Provider: 3}})

	err := loadDatasets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := Datasets()
	if got != nil {
		t.Errorf("datasets %+v with no path, want none", got)
	}
}

// The datasets come from the configured path, and the chart providers are
// rebuilt from the file.
func TestLoadDatasetsReadsThePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "datasets.json")
	data := []byte(`[{"retail": ["TCGMarket"], "public_name": "TCGplayer Market", "index": 3, "provider": 4, "color": "rgb(255, 159, 64)"}]`)
	err := os.WriteFile(path, data, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	withDatasetsConfig(t, path)
	err = loadDatasets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := Datasets()
	if len(got) != 1 || got[0].PublicName != "TCGplayer Market" || got[0].Retail[0] != "TCGMarket" {
		t.Errorf("datasets did not come from the path: %+v", got)
	}
	providers := chartProviders()
	if len(providers) != 1 || providers[0].Provider != 4 {
		t.Errorf("providers were not rebuilt from the path: %+v", providers)
	}
}

// A configured path that cannot be read is an error, not a silent fallback,
// and the previously published datasets survive the failed reload.
func TestLoadDatasetsKeepsTheValueOnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "datasets.json")
	err := os.WriteFile(path, []byte(`[{"public_name": "Kept", "provider": 4}]`), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	withDatasetsConfig(t, path)
	err = loadDatasets(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	Config().DatasetsPath = filepath.Join(t.TempDir(), "nope.json")
	err = loadDatasets(context.Background())
	if err == nil {
		t.Fatal("missing datasets path did not error")
	}
	got := Datasets()
	if len(got) != 1 || got[0].PublicName != "Kept" {
		t.Errorf("failed reload dropped the datasets: %+v", got)
	}
}

// With no path configured a save refuses rather than reaching for a path that
// names no file.
func TestNoDatasetsPathRefusesSave(t *testing.T) {
	withDatasetsConfig(t, "")
	err := saveDatasets(context.Background(), []DatasetConfig{{PublicName: "Saved", Provider: 4}})
	if err == nil {
		t.Error("save with no datasets path did not error")
	}
}

// A save writes the file, publishes the datasets and rebuilds the chart
// providers from them. (The peer notification is a no-op here: tests run
// without a price DB.)
func TestSaveDatasetsWritesThePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "datasets.json")
	withDatasetsConfig(t, path)

	err := saveDatasets(context.Background(), []DatasetConfig{{PublicName: "Saved", Provider: 4}})
	if err != nil {
		t.Fatal(err)
	}
	got := Datasets()
	if len(got) != 1 || got[0].PublicName != "Saved" {
		t.Errorf("published datasets are not the saved ones: %+v", got)
	}
	providers := chartProviders()
	if len(providers) != 1 || providers[0].Name != "Saved" {
		t.Errorf("providers were not rebuilt from the save: %+v", providers)
	}

	datasetsPtr.Store(nil)
	err = loadDatasets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got = Datasets()
	if len(got) != 1 || got[0].PublicName != "Saved" || got[0].Provider != 4 {
		t.Errorf("file holds %+v, want the saved datasets", got)
	}
}

// The Datasets file offers Update, and an editable editor, only when there is
// a file to save to.
func TestAdminDatasetsUpdateNeedsAPath(t *testing.T) {
	pv := PageVars{UserNav: &NavElem{Short: "b"}, AdminVars: AdminVars{ACLText: "{}"}}
	const update = `data-update-for="datasets"`
	readOnly := regexp.MustCompile(`datasetsReadOnly:\s*true\b`)
	editable := regexp.MustCompile(`datasetsReadOnly:\s*false\b`)

	withDatasetsConfig(t, "")
	out := renderPage(t, "admin.html", false, pv)
	if strings.Contains(out, update) {
		t.Error("Update offered with no datasets path")
	}
	panel := out[strings.Index(out, `id="file-datasets"`):]
	panel = panel[:strings.Index(panel, `class="admin-file`)]
	if !strings.Contains(panel, "not configured") {
		t.Error("file does not say no datasets file is configured")
	}
	if !readOnly.MatchString(out) {
		t.Error("editor is editable with no datasets path")
	}

	Config().DatasetsPath = "datasets.json"
	out = renderPage(t, "admin.html", false, pv)
	if !strings.Contains(out, update) {
		t.Error("Update not offered with a datasets path")
	}
	if !editable.MatchString(out) {
		t.Error("editor is read-only with a datasets path")
	}
}

// withInfrastructureConfig points the config's infrastructure path at the
// given value for one test, restoring the config and the published file
// after.
func withInfrastructureConfig(t *testing.T, path string) {
	t.Helper()
	withConfigCopy(t)
	savedValue, savedInEffect, savedNote := infrastructurePtr.Load(), infrastructureInEffect.Load(), auctionSalesLive.dropped.Load()
	t.Cleanup(func() {
		infrastructurePtr.Store(savedValue)
		infrastructureInEffect.Store(savedInEffect)
		auctionSalesLive.dropped.Store(savedNote)
	})
	infrastructurePtr.Store(nil)
	infrastructureInEffect.Store(nil)
	Config().InfrastructurePath = path
	Config().Config = infrastructure.Config{}
}

func writeInfrastructureFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "infrastructure.json")
	err := os.WriteFile(path, []byte(body), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// Infrastructure reads the infrastructure_path file, with the keys the
// config sets in place of the file's.
func TestInfrastructureReadsThePath(t *testing.T) {
	path := writeInfrastructureFile(t, `{
		"google_credentials": "file.json",
		"observability_config": {"dbname": "file_obs"}
	}`)
	withInfrastructureConfig(t, path)
	Config().ObservabilityConfig = &timeseries.SQLConfig{DBName: "own_obs"}

	err := loadInfrastructure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	infra := Infrastructure()
	if infra.GoogleCredentials != "file.json" {
		t.Errorf("google credentials %q, want the file's", infra.GoogleCredentials)
	}
	if infra.ObservabilityConfig.DBName != "own_obs" {
		t.Errorf("observability db %q, want the config's own", infra.ObservabilityConfig.DBName)
	}
}

// With no path configured the infrastructure is the config's own.
func TestInfrastructureWithoutAPathIsTheConfigs(t *testing.T) {
	withInfrastructureConfig(t, "")
	Config().GoogleCredentials = "own.json"

	err := loadInfrastructure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if Infrastructure().GoogleCredentials != "own.json" {
		t.Errorf("google credentials %q, want the config's own", Infrastructure().GoogleCredentials)
	}
}

// A configured path that cannot be read is an error, and the previously
// published file survives the failed reload.
func TestLoadInfrastructureKeepsTheValueOnError(t *testing.T) {
	path := writeInfrastructureFile(t, `{"google_credentials": "kept.json"}`)
	withInfrastructureConfig(t, path)
	err := loadInfrastructure(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	Config().InfrastructurePath = filepath.Join(t.TempDir(), "nope.json")
	err = loadInfrastructure(context.Background())
	if err == nil {
		t.Fatal("missing infrastructure path did not error")
	}
	if Infrastructure().GoogleCredentials != "kept.json" {
		t.Errorf("failed reload dropped the file: %+v", Infrastructure())
	}
}

// With no path configured a save refuses rather than reaching for a path that
// names no file.
func TestNoInfrastructurePathRefusesSave(t *testing.T) {
	withInfrastructureConfig(t, "")
	err := saveInfrastructure(context.Background(), infrastructure.Config{GoogleCredentials: "saved.json"})
	if err == nil {
		t.Error("save with no infrastructure path did not error")
	}
}

// A save writes the file and publishes it. (The peer notification is a no-op
// here: tests run without a price DB.)
func TestSaveInfrastructureWritesThePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "infrastructure.json")
	withInfrastructureConfig(t, path)

	err := saveInfrastructure(context.Background(), infrastructure.Config{GoogleCredentials: "saved.json"})
	if err != nil {
		t.Fatal(err)
	}
	if Infrastructure().GoogleCredentials != "saved.json" {
		t.Errorf("published file is not the saved one: %+v", Infrastructure())
	}

	infrastructurePtr.Store(nil)
	err = loadInfrastructure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if Infrastructure().GoogleCredentials != "saved.json" {
		t.Errorf("file holds %+v, want the saved value", infrastructureFile())
	}
}

// The Infrastructure file offers Update, and an editable editor, only when
// there is a file to save to, and shows the file alone, not the keys this
// deployment's config overrides.
func TestAdminInfrastructureEditor(t *testing.T) {
	pv := PageVars{UserNav: &NavElem{Short: "b"}, AdminVars: AdminVars{ACLText: "{}"}}
	const update = `data-update-for="infrastructure"`
	readOnly := regexp.MustCompile(`infrastructureReadOnly:\s*true\b`)
	editable := regexp.MustCompile(`infrastructureReadOnly:\s*false\b`)

	withInfrastructureConfig(t, "")
	out := renderPage(t, "admin.html", false, pv)
	if strings.Contains(out, update) {
		t.Error("Update offered with no infrastructure path")
	}
	if !readOnly.MatchString(out) {
		t.Error("editor is editable with no infrastructure path")
	}

	path := writeInfrastructureFile(t, `{"google_credentials": "file.json"}`)
	Config().InfrastructurePath = path
	Config().GoogleCredentials = "own.json"
	err := loadInfrastructure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out = renderPage(t, "admin.html", false, pv)
	if !strings.Contains(out, update) {
		t.Error("Update not offered with an infrastructure path")
	}
	if !editable.MatchString(out) {
		t.Error("editor is read-only with an infrastructure path")
	}
	if !strings.Contains(out, "file.json") || strings.Contains(out, "own.json") {
		t.Error("the editor does not show the file alone")
	}
}

// postInfrastructureEditor posts body to the Infrastructure file's editor and
// returns the page it fills.
func postInfrastructureEditor(body string) PageVars {
	form := url.Values{"infrastructureTextArea": {body}}
	r := httptest.NewRequest(http.MethodPost, "/admin?page=infrastructure", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var pv PageVars
	adminInfrastructureEditor(r, &pv)
	return pv
}

// The editor refuses an unknown key without writing anything, and saves and
// publishes a valid file.
func TestAdminInfrastructureEditorSaves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "infrastructure.json")
	withInfrastructureConfig(t, path)

	pv := postInfrastructureEditor(`{"bucket_key": {}}`)
	if pv.WarningMessage == "" {
		t.Error("an unknown key was not refused")
	}
	_, err := os.Stat(path)
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused save touched the file: %v", err)
	}

	pv = postInfrastructureEditor(`{"google_credentials": "saved.json"}`)
	if pv.InfoMessage == "" || pv.WarningMessage != "" {
		t.Errorf("a valid save reported %q / %q", pv.InfoMessage, pv.WarningMessage)
	}
	if infrastructureFile().GoogleCredentials != "saved.json" {
		t.Errorf("published file %+v, want the saved one", infrastructureFile())
	}
}

// The editor refuses a handoff origin the upload handoff would ignore, so a
// typo is heard about rather than leaving a sender silently refused.
func TestAdminInfrastructureEditorRefusesABadHandoffOrigin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "infrastructure.json")
	withInfrastructureConfig(t, path)

	for _, origins := range []string{
		`{"https://www.cardmarket.com/": {"name": "Cardmarket"}}`,
		`{"https://www.cardmarket.com": {"name": "Cardmarket", "seller": "en/Users"}}`,
	} {
		pv := postInfrastructureEditor(`{"handoff_origins": ` + origins + `}`)
		if pv.WarningMessage == "" || pv.InfoMessage != "" {
			t.Errorf("%s: reported %q / %q, want it refused", origins, pv.InfoMessage, pv.WarningMessage)
		}
	}

	pv := postInfrastructureEditor(`{"handoff_origins": {"https://www.cardmarket.com": {"name": "Cardmarket", "seller": "Users"}, "https://sender.example": {}}}`)
	if pv.WarningMessage != "" {
		t.Errorf("a valid origin list was refused: %q", pv.WarningMessage)
	}
	if Infrastructure().HandoffOrigins["https://www.cardmarket.com"].Name != "Cardmarket" {
		t.Errorf("published %+v, want the saved origins", infrastructureFile())
	}
}

// The editor refuses null, a file that takes from every peer a bucket key, a
// Patreon client or secret, or a database setting the running file holds,
// and a renewal block that cannot work, leaving the file as it was. A save
// that keeps them goes through, and says when a change it made waits for a
// restart.
func TestAdminInfrastructureEditorRefusesWhatBreaksPeers(t *testing.T) {
	const running = `{
		"bucket_keys": {
			"mtgban-dumps": {"access_key": "dk", "access_secret": "ds"},
			"mtgban-datastore": {"access_key": "sk", "access_secret": "ss"}
		},
		"patreon": {"source": "ban", "client": {"ban": "c"}, "secret": {"ban": "s"}},
		"sql_config": {"host": "db", "dbname": "prices"},
		"user_state_config": {"host": "db", "dbname": "state"}
	}`
	path := writeInfrastructureFile(t, running)
	withInfrastructureConfig(t, path)
	err := loadInfrastructure(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// Each one drops a single thing the running file holds, or sets a
	// renewal knob out of range
	drops := []string{`null`, `{}`}
	for _, edit := range [][2]string{
		{`,
			"mtgban-datastore": {"access_key": "sk", "access_secret": "ss"}`, ``},
		{`"access_secret": "ds"`, `"access_secret": ""`},
		{`"client": {"ban": "c"}`, `"client": {}`},
		{`"client": {"ban": "c"}`, `"client": {"ban": ""}`},
		{`, "secret": {"ban": "s"}`, ``},
		{`"secret": {"ban": "s"}`, `"secret": {"ban": ""}`},
		{`"sql_config": {"host": "db", "dbname": "prices"}`, `"sql_config": {}`},
		{`"user_state_config": {"host": "db", "dbname": "state"}`, `"user_state_config": {}`},
		{`"sql_config"`, `"patreon_renewal": {"after_days": 11}, "sql_config"`},
		{`"sql_config"`, `"patreon_renewal": {"after_days": 8, "renew_timeout_seconds": 31}, "sql_config"`},
	} {
		dropped := strings.Replace(running, edit[0], edit[1], 1)
		if dropped == running {
			t.Fatalf("%q is not in the running file", edit[0])
		}
		drops = append(drops, dropped)
	}
	for _, body := range drops {
		pv := postInfrastructureEditor(body)
		if pv.WarningMessage == "" || pv.InfoMessage != "" {
			t.Errorf("%s: reported %q / %q, want it refused", body, pv.InfoMessage, pv.WarningMessage)
		}
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(saved) != running {
			t.Fatalf("%s: a refused save rewrote the file", body)
		}
	}

	kept := `{
		"bucket_keys": {
			"mtgban-dumps": {"access_key": "dk", "access_secret": "ds"},
			"mtgban-datastore": {"access_key": "sk", "access_secret": "ss"},
			"mtgban-images": {"access_key": "ik", "access_secret": "is"}
		},
		"patreon": {"source": "ban", "client": {"ban": "c"}, "secret": {"ban": "s"}},
		"patreon_renewal": {"after_days": 10, "renew_timeout_seconds": 30},
		"uploader": {"moxfield": "https://proxy"},
		"sql_config": {"host": "db", "dbname": "prices"},
		"user_state_config": {"host": "db", "dbname": "state"}
	}`
	pv := postInfrastructureEditor(kept)
	if pv.WarningMessage != "" || pv.InfoMessage != "Infrastructure updated" {
		t.Errorf("a save keeping every key reported %q / %q", pv.InfoMessage, pv.WarningMessage)
	}
	if Infrastructure().Uploader["moxfield"] != "https://proxy" {
		t.Errorf("published %+v, want the saved file", infrastructureFile())
	}

	moved := strings.Replace(kept, `"dbname": "prices"`, `"dbname": "moved"`, 1)
	pv = postInfrastructureEditor(moved)
	if pv.WarningMessage != "" || !strings.Contains(pv.InfoMessage, "sql_config takes effect on restart") {
		t.Errorf("a moved sql_config reported %q / %q, want the restart said", pv.InfoMessage, pv.WarningMessage)
	}
}

// auction_sales_live is checked wherever a config is saved, and wherever a
// deployment's own config is loaded: a house the site does not know, or a
// game it has no such name for, is refused naming it, and the live value
// stays. The shared infrastructure file is loaded through a filter instead
// (TestAuctionSalesLiveFilteredFromInfrastructure).
func TestAuctionSalesLiveRefusedAtLoad(t *testing.T) {
	bad := `{"auction_sales_live": {"Pokemon": ["sothebys"]}}`
	badGame := `{"auction_sales_live": {"pokemon": ["fanatics"]}}`

	// The infrastructure file, saved.
	for _, body := range []string{bad, badGame} {
		var parsed infrastructure.Config
		err := json.Unmarshal([]byte(body), &parsed)
		if err != nil {
			t.Fatal(err)
		}
		err = validateInfrastructure(parsed, infrastructure.Config{})
		if err == nil || !strings.Contains(err.Error(), "auction_sales_live") {
			t.Errorf("%s: a save would pass, err %v", body, err)
		}
	}

	// The config file, read and saved.
	configPath := withConfigFile(t)
	writeTestConfig(t, configPath, `{"game": "pokemon"}`)
	err := loadVars("", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	writeTestConfig(t, configPath, `{"game": "pokemon", "auction_sales_live": {"Pokemon": ["sothebys"]}}`)
	err = loadVars("", "", "", "")
	if err == nil || !strings.Contains(err.Error(), `"sothebys"`) {
		t.Errorf("config load err %v, want one naming sothebys", err)
	}
	var config ConfigType
	err = json.Unmarshal([]byte(`{"game": "pokemon", "auction_sales_live": {"pokemon": ["fanatics"]}}`), &config)
	if err != nil {
		t.Fatal(err)
	}
	err = saveConfig(context.Background(), config)
	if err == nil || !strings.Contains(err.Error(), `"pokemon"`) {
		t.Errorf("config save err %v, want one naming the game key", err)
	}
	if Config().AuctionSalesLive != nil {
		t.Errorf("live config %v, want the first file's", Config().AuctionSalesLive)
	}
}

// The shared infrastructure file is every deployment's, so a house or game a
// newer build knows must not stop an older one from starting: its load keeps
// the auction_sales_live entries this build knows, drops the rest, says what
// it dropped, and loses nothing else in the file.
func TestAuctionSalesLiveFilteredFromInfrastructure(t *testing.T) {
	path := writeInfrastructureFile(t, `{
		"bucket_keys": {"mtgban-dumps": {"access_key": "dk", "access_secret": "ds"}},
		"google_credentials": "file.json",
		"patreon": {"source": "ban", "client": {"ban": "c"}, "secret": {"ban": "s"}},
		"sql_config": {"host": "db", "dbname": "prices"},
		"new_newspaper_sql_config": {"host": "news", "dbname": "newspaper"},
		"auction_sales_live": {"Pokemon": ["fanatics", "sothebys"], "Some Future Game": ["goldin"]}
	}`)
	withInfrastructureConfig(t, path)
	t.Cleanup(func() { auctionSalesLive.dropped.Store(nil) })

	err := loadInfrastructure(context.Background())
	if err != nil {
		t.Fatalf("refused the shared file: %v", err)
	}
	infra := Infrastructure()
	if got := infra.AuctionSalesLive; len(got) != 1 || len(got["Pokemon"]) != 1 || got["Pokemon"][0] != "fanatics" {
		t.Errorf("auction_sales_live %v, want Pokemon's fanatics alone", got)
	}
	if infra.BucketKeys["mtgban-dumps"].AccessSecret != "ds" || infra.GoogleCredentials != "file.json" ||
		infra.Patreon.Secret["ban"] != "s" || infra.SQLConfig == nil || infra.SQLConfig.DBName != "prices" ||
		infra.NewNewspaperSQLConfig == nil || infra.NewNewspaperSQLConfig.DBName != "newspaper" {
		t.Errorf("lost the rest of the file: %+v", infra)
	}
	note := auctionSalesLive.withDropped("")
	for _, want := range []string{`"sothebys"`, `"Some Future Game"`, path} {
		if !strings.Contains(note, want) {
			t.Errorf("note %q does not name %s", note, want)
		}
	}
	if problem := auctionSalesLive.withDropped(""); problem != note {
		t.Errorf("graded problem %q, want the note", problem)
	}
	if problem := auctionSalesLive.withDropped("boom"); problem != "boom; "+note {
		t.Errorf("graded problem %q, want boom then the note", problem)
	}

	// A clean file clears the note.
	Config().InfrastructurePath = writeInfrastructureFile(t, `{"auction_sales_live": {"Pokemon": ["fanatics"]}}`)
	err = loadInfrastructure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if note := auctionSalesLive.withDropped(""); note != "" {
		t.Errorf("note %q after a clean file, want none", note)
	}
}

// An older build must not erase from the shared file the auction_sales_live
// entries a newer build added: the editor shows the file as written, an
// unrelated edit saved through it keeps them, and the effective setting
// still leaves them out. What a save adds is still checked strictly, and the
// dropped-entries note follows what the save stored.
func TestInfrastructureSaveKeepsUnknownAuctionSales(t *testing.T) {
	path := writeInfrastructureFile(t, `{"google_credentials": "file.json", "auction_sales_live": {"Pokemon": ["fanatics", "sothebys"]}}`)
	withInfrastructureConfig(t, path)
	t.Cleanup(func() { auctionSalesLive.dropped.Store(nil) })
	err := loadInfrastructure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	shown := funcMap["infrastructure_text"].(func() string)()
	if !strings.Contains(shown, "sothebys") {
		t.Fatalf("the editor shows %s, want the file as written", shown)
	}

	pv := postInfrastructureEditor(strings.Replace(shown, "file.json", "edited.json", 1))
	if pv.WarningMessage != "" {
		t.Fatalf("an unrelated edit was refused: %q", pv.WarningMessage)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(written), "sothebys") || !strings.Contains(string(written), "edited.json") {
		t.Errorf("wrote %s, want the edit and the unknown house kept", written)
	}
	if got := Infrastructure().AuctionSalesLive["Pokemon"]; len(got) != 1 || got[0] != "fanatics" {
		t.Errorf("effective auction_sales_live %v, want fanatics alone", Infrastructure().AuctionSalesLive)
	}
	if note := auctionSalesLive.withDropped(""); !strings.Contains(note, `"sothebys"`) {
		t.Errorf("note %q after the save, want it to name sothebys", note)
	}

	for _, added := range []string{
		`{"auction_sales_live": {"Pokemon": ["fanatics", "sothebys", "christies"]}}`,
		`{"auction_sales_live": {"Pokemon": ["fanatics", "sothebys", "sothebys"]}}`,
		`{"auction_sales_live": {"Pokemon": ["fanatics", "sothebys"], "Some Future Game": ["goldin"]}}`,
		`{"auction_sales_live": {"Pokemon": ["fanatics", "fanatics", "sothebys"]}}`,
	} {
		pv = postInfrastructureEditor(added)
		if pv.WarningMessage == "" || !strings.Contains(pv.WarningMessage, "auction_sales_live") {
			t.Errorf("%s: saved, warning %q; want what it adds refused", added, pv.WarningMessage)
		}
	}

	// Under a game this build does not know, a save may reorder or drop the
	// houses the file holds, never add one.
	pv = postInfrastructureEditor(`{"google_credentials": "edited.json", "auction_sales_live": {"Pokemon": ["fanatics", "sothebys"], "Star Wars": ["goldin", "alt"]}}`)
	if pv.WarningMessage == "" {
		t.Error("adding an unknown game was saved")
	}
	publishInfrastructure(path, infrastructure.Config{GoogleCredentials: "edited.json",
		AuctionSalesLive: map[string][]string{"Pokemon": {"fanatics", "sothebys"}, "Star Wars": {"goldin", "alt"}}})
	for _, refused := range []string{`["goldin", "alt", "christies"]`, `["ebay"]`, `["goldin", "goldin"]`} {
		pv = postInfrastructureEditor(`{"google_credentials": "edited.json", "auction_sales_live": {"Pokemon": ["fanatics", "sothebys"], "Star Wars": ` + refused + `}}`)
		if pv.WarningMessage == "" || !strings.Contains(pv.WarningMessage, "Star Wars") {
			t.Errorf("Star Wars %s: saved, warning %q; want it refused", refused, pv.WarningMessage)
		}
	}
	pv = postInfrastructureEditor(`{"google_credentials": "edited.json", "auction_sales_live": {"Pokemon": ["fanatics", "sothebys"], "Star Wars": ["alt", "goldin"]}}`)
	if pv.WarningMessage != "" {
		t.Errorf("reordering an unknown game's houses was refused: %q", pv.WarningMessage)
	}

	// Removing the unknown house clears the note at once.
	pv = postInfrastructureEditor(`{"google_credentials": "edited.json", "auction_sales_live": {"Pokemon": ["fanatics"]}}`)
	if pv.WarningMessage != "" {
		t.Fatalf("removing the unknown house was refused: %q", pv.WarningMessage)
	}
	if note := auctionSalesLive.withDropped(""); note != "" {
		t.Errorf("note %q after saving a file this build knows all of, want none", note)
	}
	// And saving one back in (from a clean file) is an addition: refused.
	pv = postInfrastructureEditor(`{"google_credentials": "edited.json", "auction_sales_live": {"Pokemon": ["fanatics", "sothebys"]}}`)
	if pv.WarningMessage == "" {
		t.Error("re-adding an unknown house was saved")
	}
}

// In dev mode a bad auction_sales_live is dropped, not the whole config: the
// rest of the file still loads and the site reads every house from
// pokemonpricetracker, as with the key unset.
func TestAuctionSalesLiveDroppedInDevMode(t *testing.T) {
	path := withConfigFile(t)
	withSigMode(t, true, false)
	writeTestConfig(t, path, `{"game": "pokemon", "port": "8099", "auction_sales_live": {"pokemon": ["fanatics"]}}`)
	err := loadVars("", "", "", "")
	if err != nil {
		t.Fatalf("dev mode load failed: %v", err)
	}
	if Config().Port != "8099" || Config().AuctionSalesLive != nil {
		t.Errorf("port %q, auction_sales_live %v; want the file's port and no key", Config().Port, Config().AuctionSalesLive)
	}
}

// The matching job's login is a database setting like the others: a save may
// not empty it where the file it replaces holds one, and one that changes it
// says it takes effect on restart.
func TestAuctionMatchConfigIsGuardedLikeTheOtherDatabases(t *testing.T) {
	running := infrastructure.Config{NewAuctionMatchSQLConfig: &timeseries.SQLConfig{DBName: "newspaper", User: "writer"}}

	err := validateInfrastructure(infrastructure.Config{}, running)
	if err == nil || !strings.Contains(err.Error(), "empties new_auction_match_sql_config") {
		t.Errorf("a save that drops the matching login passed: %v", err)
	}
	err = validateInfrastructure(running, running)
	if err != nil && strings.Contains(err.Error(), "new_auction_match_sql_config") {
		t.Errorf("a save that keeps the login was refused: %v", err)
	}

	moved := infrastructure.Config{NewAuctionMatchSQLConfig: &timeseries.SQLConfig{DBName: "newspaper", User: "other"}}
	keys := infrastructureRestartKeys(running, moved)
	if !slices.Contains(keys, "new_auction_match_sql_config") {
		t.Errorf("restart keys %v, want the matching login named", keys)
	}
	if !slices.Contains(infrastructureRestartKeys(infrastructure.Config{}, moved), "new_auction_match_sql_config") {
		t.Error("adding the login does not say it takes effect on restart")
	}
}

// auction_lots_live is checked wherever a config is saved, as auction_sales_live
// is: a house the site builds no lots for, or a game it has no newspaper name
// for, is refused naming it. These read no file: a file read is covered for
// auction_sales_live (TestAuctionSalesLiveRefusedAtLoad), whose check the lots
// one is called beside in loadVars.
func TestAuctionLotsLiveRefusedAtSave(t *testing.T) {
	bad := `{"auction_lots_live": {"Pokemon": ["sothebys"]}}`
	badGame := `{"auction_lots_live": {"pokemon": ["fanatics"]}}`
	notBuilt := `{"auction_lots_live": {"Pokemon": ["ebay"]}}`

	// The infrastructure file, saved.
	for _, body := range []string{bad, badGame, notBuilt} {
		var parsed infrastructure.Config
		err := json.Unmarshal([]byte(body), &parsed)
		if err != nil {
			t.Fatal(err)
		}
		err = validateInfrastructure(parsed, infrastructure.Config{})
		if err == nil || !strings.Contains(err.Error(), "auction_lots_live") {
			t.Errorf("%s: a save would pass, err %v", body, err)
		}
	}
	var good infrastructure.Config
	err := json.Unmarshal([]byte(`{"auction_lots_live": {"Pokemon": ["fanatics"]}}`), &good)
	if err != nil {
		t.Fatal(err)
	}
	err = validateInfrastructure(good, infrastructure.Config{})
	if err != nil {
		t.Errorf("a good setting was refused: %v", err)
	}

	// The config file, saved: refused before anything is written.
	withConfigCopy(t)
	var config ConfigType
	err = json.Unmarshal([]byte(`{"game": "pokemon", "auction_lots_live": {"pokemon": ["fanatics"]}}`), &config)
	if err != nil {
		t.Fatal(err)
	}
	err = saveConfig(context.Background(), config)
	if err == nil || !strings.Contains(err.Error(), `"pokemon"`) {
		t.Errorf("config save err %v, want one naming the game key", err)
	}
	if Config().AuctionLotsLive != nil {
		t.Errorf("live config %v, want none", Config().AuctionLotsLive)
	}
	err = auctionLotsLive.check(map[string][]string{"Pokemon": {"sothebys"}})
	if err == nil || !strings.Contains(err.Error(), `"sothebys"`) {
		t.Errorf("config check err %v, want one naming sothebys", err)
	}
	err = auctionLotsLive.check(map[string][]string{"Pokemon": {"fanatics"}})
	if err != nil {
		t.Errorf("config check refused a good setting: %v", err)
	}
}

// The shared infrastructure file is every deployment's, so a house or game a
// newer build knows must not stop an older one from starting: what is in effect
// leaves them out, the note says what, the file as written keeps them, and the
// sales setting is unaffected.
func TestAuctionLotsLiveFilteredFromInfrastructure(t *testing.T) {
	withInfrastructureConfig(t, "infrastructure.json")
	t.Cleanup(func() { auctionLotsLive.dropped.Store(nil) })

	publishInfrastructure("infrastructure.json", infrastructure.Config{
		GoogleCredentials: "file.json",
		AuctionLotsLive:   map[string][]string{"Pokemon": {"fanatics", "sothebys"}, "Some Future Game": {"goldin"}},
		AuctionSalesLive:  map[string][]string{"Pokemon": {"fanatics"}},
	})
	infra := Infrastructure()
	if got := infra.AuctionLotsLive; len(got) != 1 || len(got["Pokemon"]) != 1 || got["Pokemon"][0] != "fanatics" {
		t.Errorf("auction_lots_live %v, want Pokemon's fanatics alone", got)
	}
	if infra.GoogleCredentials != "file.json" || len(infra.AuctionSalesLive["Pokemon"]) != 1 {
		t.Errorf("lost the rest of the file: %+v", infra)
	}
	if written := infrastructureFile().AuctionLotsLive; len(written["Pokemon"]) != 2 || written["Some Future Game"] == nil {
		t.Errorf("the file as written lost entries: %v", written)
	}
	note := auctionLotsLive.withDropped("")
	for _, want := range []string{`"sothebys"`, `"Some Future Game"`, "infrastructure.json"} {
		if !strings.Contains(note, want) {
			t.Errorf("note %q does not name %s", note, want)
		}
	}
	if auctionSalesLive.withDropped("") != "" {
		t.Errorf("the sales note %q took the lots lines", auctionSalesLive.withDropped(""))
	}
	if problem := auctionLotsLive.withDropped(""); problem != note {
		t.Errorf("problem %q, want the note", problem)
	}
	if problem := auctionLotsLive.withDropped("boom"); problem != "boom; "+note {
		t.Errorf("problem %q, want boom then the note", problem)
	}

	// A clean file clears the note.
	publishInfrastructure("infrastructure.json", infrastructure.Config{AuctionLotsLive: map[string][]string{"Pokemon": {"fanatics"}}})
	if note := auctionLotsLive.withDropped(""); note != "" {
		t.Errorf("note %q after a clean file, want none", note)
	}
}

// An older build must not erase from the shared file the auction_lots_live
// entries a newer build added: a save keeps what the file already holds, and
// refuses what it adds.
func TestAuctionLotsLiveSaveKeepsUnknownEntries(t *testing.T) {
	running := infrastructure.Config{AuctionLotsLive: map[string][]string{"Pokemon": {"fanatics", "sothebys"}}}
	same := infrastructure.Config{GoogleCredentials: "edited.json", AuctionLotsLive: map[string][]string{"Pokemon": {"fanatics", "sothebys"}}}
	err := validateInfrastructure(same, running)
	if err != nil {
		t.Errorf("an unrelated edit was refused: %v", err)
	}
	for _, added := range []map[string][]string{
		{"Pokemon": {"fanatics", "sothebys", "christies"}},
		{"Pokemon": {"fanatics", "sothebys", "sothebys"}},
		{"Pokemon": {"fanatics", "sothebys"}, "Some Future Game": {"goldin"}},
	} {
		err = validateInfrastructure(infrastructure.Config{AuctionLotsLive: added}, running)
		if err == nil || !strings.Contains(err.Error(), "auction_lots_live") {
			t.Errorf("%v: saved, err %v; want what it adds refused", added, err)
		}
	}
}

// ebay_listings_live and ebay_listing_max_age_hours are checked wherever a
// config is saved, as auction_lots_live is: a game this build shows no eBay
// listings for is refused naming it unless the file it replaces already held
// it, and an age below zero or above a week is refused.
func TestEbayListingsSettingsRefusedAtSave(t *testing.T) {
	// The infrastructure file, saved.
	for _, value := range []infrastructure.Config{
		{EbayListingsLive: []string{"Pokemon", "Some Future Game"}},
		{EbayListingsLive: []string{"pokemon"}},
	} {
		err := validateInfrastructure(value, infrastructure.Config{})
		if err == nil || !strings.Contains(err.Error(), "ebay_listings_live") {
			t.Errorf("%v: a save would pass, err %v", value.EbayListingsLive, err)
		}
	}
	for _, hours := range []int{-1, 169} {
		err := validateInfrastructure(infrastructure.Config{EbayListingMaxAgeHours: hours}, infrastructure.Config{})
		if err == nil || !strings.Contains(err.Error(), "ebay_listing_max_age_hours") {
			t.Errorf("an age of %d hours: a save would pass, err %v", hours, err)
		}
	}
	for _, good := range []infrastructure.Config{
		{EbayListingsLive: []string{"Pokemon"}, EbayListingMaxAgeHours: 168},
		{EbayListingMaxAgeHours: 0},
	} {
		if err := validateInfrastructure(good, infrastructure.Config{}); err != nil {
			t.Errorf("%+v: a good setting was refused: %v", good, err)
		}
	}

	// A game a newer build added is kept, as often as the file held it, and
	// not added to
	running := infrastructure.Config{EbayListingsLive: []string{"Pokemon", "Some Future Game"}}
	if err := validateInfrastructure(running, running); err != nil {
		t.Errorf("a save keeping the file's entries was refused: %v", err)
	}
	for _, added := range [][]string{
		{"Pokemon", "Some Future Game", "Another Game"},
		{"Pokemon", "Some Future Game", "Some Future Game"},
	} {
		err := validateInfrastructure(infrastructure.Config{EbayListingsLive: added}, running)
		if err == nil || !strings.Contains(err.Error(), "ebay_listings_live") {
			t.Errorf("%v: saved, err %v; want what it adds refused", added, err)
		}
	}

	// The config file, saved: refused before anything is written.
	withConfigCopy(t)
	for _, body := range []string{
		`{"game": "pokemon", "ebay_listings_live": ["Some Future Game"]}`,
		`{"game": "pokemon", "ebay_listing_max_age_hours": 169}`,
		`{"game": "pokemon", "ebay_listing_max_age_hours": -1}`,
	} {
		var config ConfigType
		if err := json.Unmarshal([]byte(body), &config); err != nil {
			t.Fatal(err)
		}
		err := saveConfig(context.Background(), config)
		if err == nil || !strings.Contains(err.Error(), "ebay_listing") {
			t.Errorf("%s: config save err %v, want one naming the key", body, err)
		}
		if Config().EbayListingsLive != nil || Config().EbayListingMaxAgeHours != 0 {
			t.Errorf("%s: live config took the setting", body)
		}
	}
}
