package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-cleanhttp"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/apiproductlist"
	"github.com/mtgban/mtgban-website/apisig"
	"github.com/mtgban/mtgban-website/internal/access"
	"github.com/mtgban/mtgban-website/internal/diskusage"
	"github.com/mtgban/mtgban-website/internal/dsreload"
	"github.com/mtgban/mtgban-website/internal/infrastructure"
	"github.com/mtgban/mtgban-website/internal/jobs"
	"github.com/mtgban/mtgban-website/internal/sessionstore"
	"github.com/mtgban/mtgban-website/internal/siteorigin"
	"github.com/mtgban/mtgban-website/observability"
	"github.com/mtgban/mtgban-website/userstate"
	"github.com/mtgban/simplecloud"

	"github.com/mackerelio/go-osstat/memory"
)

const (
	dispatchURL = "https://api.github.com/repos/mtgban/go-mtgban/dispatches"
	workflowURL = "https://api.github.com/repos/mtgban/go-mtgban/actions/workflows/"
	gaStatusURL = "https://api.github.com/repos/mtgban/go-mtgban/actions/runs?status="
	gaLogURL    = "https://github.com/mtgban/go-mtgban/actions/workflows/%s"
)

// bantoolWorkflow names a store's bantool workflow: EventType is the
// repository_dispatch event_type and the part of File between "bantool-"
// and ".yml"; RunName is the run's GitHub display name.
type bantoolWorkflow struct {
	EventType string
	File      string
	RunName   string
}

func newBantoolWorkflow(game matcher.Game, store string) bantoolWorkflow {
	slug := string(game)
	return bantoolWorkflow{
		EventType: slug + "-" + store,
		File:      "bantool-" + slug + "-" + store + ".yml",
		RunName:   slug + " / " + store,
	}
}

// Time when server started
var StartTime = time.Now()

var BuildCommit = func() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" {
				return setting.Value
			}
		}
	}
	return ""
}()

// AdminVars are the PageVars fields only the admin page fills and reads.
type AdminVars struct {
	UsageStats  *UsageDashboard
	SearchStats *SearchesDashboard
	AlertStats  *AlertsAdminDashboard
	Invites     *InvitesAdminView
	Metrics     *MetricsView
	// MetricsOff says why the Metrics section has no store, when it has none.
	MetricsOff string

	CheckpointsText  string
	ACLText          string
	ACLSource        string
	AffiliatesText   string
	AffiliatesSource string
	KeyOverridesText string

	Tables          [][][]string
	GrantsStamp     string
	Jobs            []jobs.Row
	DatastoreReload dsreload.State
	LastNews        time.Time
	LastStash       time.Time
	Uptime          string
	DiskStatus      string
	MemoryStatus    string
	LatestHash      string

	SelectableField bool
	SelectableLabel string

	// DemoKeyPackages are the price list's preset packages the demo key tool
	// mints for, DemoKeyExplicit those whose store is picked from
	// DemoKeyStores.
	DemoKeyPackages []apiproductlist.Package
	DemoKeyExplicit []apiproductlist.Package
	DemoKeyStores   []StoreFamily
	DemoKeyBundled  string
}

// adminResume sends a bare /admin back to the tab last open, and a bare
// Metrics tab to its last view; done means it answered.
func adminResume(w http.ResponseWriter, r *http.Request) (done bool) {
	if r.Method != http.MethodGet {
		return false
	}
	to := ""
	tab := readCookie(r, "AdminTab")
	if r.URL.RawQuery == "" && tab != "" {
		to = "page=" + tab
	}
	last := readCookie(r, "AdminMetricsView")
	if (to == "page=metrics" || r.URL.RawQuery == "page=metrics") && last != "" {
		to = "page=metrics&" + last
	}
	values, err := url.ParseQuery(to)
	// a saved view that says nothing would come straight back here
	if to == "" || err != nil || values.Encode() == r.URL.RawQuery {
		return false
	}
	http.Redirect(w, r, "/admin?"+values.Encode(), http.StatusSeeOther)
	return true
}

func (s *site) Admin(w http.ResponseWriter, r *http.Request) {
	p := s.prices()
	// The dashboard asks for the workflow status once it has rendered, so a
	// round trip to GitHub never delays the page. Answered from here rather
	// than a route of its own, to stay behind the same signing middleware.
	if r.FormValue("workflows") != "" {
		serveRunningWorkflows(w)
		return
	}

	// Everything that saves or changes state reads a POST's body, so a link
	// cannot start it; a POST another site's page sent is turned away before
	// it is read.
	if crossSitePost(r) {
		http.Error(w, "cross-site form refused", http.StatusForbidden)
		return
	}

	if adminResume(w, r) {
		return
	}

	ds := s.datastore()
	b := ds.backend
	sig := verifiedSignature(r)

	page := r.FormValue("page")
	if r.Method == http.MethodGet && page != "" {
		setForeverCookie(w, r, "AdminTab", url.QueryEscape(page))
	}
	pageVars := genPageNav(s, r, "Admin", sig)

	pageVars.LastUpdate = ds.loadedAt
	pageVars.LastNews = GetLastNewspaperUpdate()
	pageVars.LastStash = GetLastStashUpdate()

	msg := r.FormValue("msg")
	if msg != "" {
		pageVars.InfoMessage = msg
	}
	if s.adminActions(w, r, p, &pageVars) {
		return
	}

	if s.adminTools(w, r, p, &pageVars) {
		return
	}

	if s.adminInviteActions(w, r, inviteAdminStoreOf()) {
		return
	}

	adminConfigEditor(r, &pageVars)

	adminCheckpointsEditor(r, &pageVars)

	adminACLEditor(r, &pageVars)

	adminAffiliatesEditor(r, &pageVars)

	adminDatasetsEditor(r, &pageVars)

	adminInfrastructureEditor(r, &pageVars)

	s.adminKeyOverrides(r, b, &pageVars)

	// now anchors every staleness check below, so one row is never compared
	// against a slightly later "now" than its neighbor.
	now := time.Now()

	adminScraperTable(p, sessionstore.Retail, now, &pageVars)

	adminScraperTable(p, sessionstore.Buylist, now, &pageVars)

	adminPageTable(&pageVars)

	adminGrantSave(r, &pageVars)

	adminGrantRevoke(r, &pageVars)

	adminPeopleTables(&pageVars)

	// Pass current page to template for active tab
	pageVars.Page = page

	var tiers []string
	for tierName := range ACL() {
		tiers = append(tiers, tierName)
	}
	sort.Slice(tiers, func(i, j int) bool {
		return tiers[i] < tiers[j]
	})

	pageVars.Tiers = tiers
	for _, pkg := range apiProducts.Packages {
		if pkg.StoreScope == apiproductlist.StoreScopeExplicit {
			pageVars.DemoKeyExplicit = append(pageVars.DemoKeyExplicit, pkg)
		} else {
			pageVars.DemoKeyPackages = append(pageVars.DemoKeyPackages, pkg)
		}
	}
	bundled, stores, _ := storeFamilies(p)
	pageVars.DemoKeyStores = stores
	names := make([]string, 0, len(bundled))
	for _, f := range bundled {
		names = append(names, f.Name)
	}
	pageVars.DemoKeyBundled = strings.Join(names, ", ")
	pageVars.Uptime = uptime()
	pageVars.DiskStatus = disk()
	pageVars.MemoryStatus = mem()
	pageVars.LatestHash = BuildCommit

	pageVars.DisableChart = IsStashingInProgress()
	pageVars.Jobs = backgroundJobs.Rows()
	pageVars.DatastoreReload = s.reloads.Status()

	// Only the Usage tab reads these aggregates and each one scans a 30-day
	// window, so leave them alone unless that is the tab being rendered.
	if ObservabilityDB != nil && page == "usage" {
		pageVars.UsageStats = loadUsageDashboard(r.Context(), r.FormValue("bots") == "1")
	}
	// The Searches tab reads the vote ranking the same way.
	if s.popularRanks != nil && page == "searches" {
		pageVars.SearchStats = loadSearchesDashboard(r.Context(), ds, s.popularRanks, searchesWindow(r.FormValue("window")))
	}
	// The Alerts tab reads this game's alerts table the same way.
	if page == "alerts" {
		if store := s.alerts.Store(); store != nil {
			pageVars.AlertStats = loadAlertsDashboard(r.Context(), store, string(Config().Game))
		}
	}
	// The Invites tab reads the invites table the same way.
	if page == "invites" {
		pageVars.Invites = loadInvitesView(r, inviteAdminStoreOf())
	}
	// The Metrics section reads the feature tables the same way.
	if page == "metrics" {
		if store := metricsStoreFn(); store == nil {
			pageVars.MetricsOff = metricsOffText(Config().InstanceName)
		} else {
			ctx, cancel := metricsContext(r)
			defer cancel()
			cache := metricsCache(store)
			params := readMetricsParams(r.FormValue, metricsInstances(ctx, store, cache, now))
			if r.Method == http.MethodGet && r.FormValue("view") != "" {
				setForeverCookie(w, r, "AdminMetricsView", params.resume())
			}
			lists := metricsListsFor(s, p, params.Instance)
			warned := pageVars.WarningMessage
			if adminMetricsReview(ctx, w, r, store, lists, params, &pageVars) {
				return
			}
			pageVars.Metrics = loadMetricsView(ctx, store, cache, lists, params, now)
			if pageVars.WarningMessage != warned {
				pageVars.Metrics.Message = pageVars.WarningMessage
			}
		}
	}

	render(w, "admin.html", pageVars)
}

// crossSitePost reports whether r changes state from another site's page.
// GET, HEAD and OPTIONS never do. The browser's Sec-Fetch-Site says where a
// form came from; without it, Origin has to be this site's own, scheme and
// public host as siteorigin.Of reads them behind the proxy, or on a host it
// does not know, a dev box, the request's own. A request with neither, as
// curl sends, passes.
func crossSitePost(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	if site != "" {
		return site != "same-origin" && site != "none"
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	own := siteorigin.Of(r)
	if own != "" {
		return !strings.EqualFold(origin, own)
	}
	u, err := url.Parse(origin)
	return err != nil || !strings.EqualFold(u.Host, r.Host)
}

// adminActions runs the refresh, reload, removestore or logs action the
// request names, if any, and reports whether it answered the request. A
// logs name it does not know leaves a message for the page instead.
// removestore, refresh and reload change live stores, so only a POST's body
// names them.
func (s *site) adminActions(w http.ResponseWriter, r *http.Request, p *prices, pageVars *PageVars) bool {
	refresh := r.PostFormValue("refresh")
	if refresh != "" {
		v := url.Values{}
		_, found := p.scrapers.byStore[refresh]
		if !found {
			v.Set("msg", refresh+" not found")
		} else {
			// Two status queries and the dispatch, each a GitHub round
			// trip, inside the admin's POST.
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			err := sendGithubAction(ctx, Config().Game, refresh)
			cancel()
			if err != nil {
				v.Set("msg", "refresh of "+refresh+" error: "+err.Error())
			} else {
				v.Set("msg", "Scheduling a refresh for "+refresh+" in the background...")
			}
		}
		localRedirect(w, r, r.URL.Path, v)
		return true
	}
	reload := r.PostFormValue("reload")
	if reload != "" {
		v := url.Values{}
		v.Set("msg", reload+" reloaded")
		table := r.PostFormValue("table")
		err := s.loadScraper(DataBucket, Config().Game, reload, table, r.PostFormValue("tag"))
		if err != nil {
			v.Set("msg", "reload of "+reload+" error: "+err.Error())
		} else {
			s.pokeAlerts(table)
		}
		localRedirect(w, r, r.URL.Path, v)
		return true
	}

	removeStore := r.PostFormValue("removestore")
	if removeStore != "" {
		v := url.Values{}
		v.Set("msg", removeStore+" removed")
		err := Sessions.Remove(r.PostFormValue("kind"), removeStore)
		if err != nil {
			v.Set("msg", "remove of "+removeStore+" error: "+err.Error())
		}
		localRedirect(w, r, r.URL.Path, v)
		return true
	}

	if r.FormValue("download") == "variantmap" {
		serveVariantMap(w, s.backend())
		return true
	}

	logs := r.FormValue("logs")
	if logs != "" {
		// Check among the Page loggers
		_, found := LogPages[logs]
		if found {
			logfilePath := path.Join(LogDir, logs+".log")
			LogPages["Admin"].Println("Serving", logfilePath)
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Disposition", "inline; filename="+logs+".log")

			if !fileExists(logfilePath + ".1") {
				http.ServeFile(w, r, logfilePath)
				return true
			}
			// Written in turn: ServeFile would end the response at one file's length
			for _, name := range []string{logfilePath + ".1", logfilePath} {
				file, err := os.Open(name)
				if err != nil {
					LogPages["Admin"].Println("Serving", name, err)
					continue
				}
				io.Copy(w, file)
				file.Close()
			}
			return true
		}

		// If it's not a Page, look if the last listing named it as a store
		_, found = p.scrapers.byStore[logs]
		if found {
			link := fmt.Sprintf(gaLogURL, newBantoolWorkflow(Config().Game, logs).File)
			http.Redirect(w, r, link, http.StatusFound)
			return true
		}

		// Otherwise, 404
		pageVars.InfoMessage = logs + " not found"
	}
	return false
}

// restartServer ends the process, a few seconds on so the redirect reaches
// the admin first, for the system to start it again.
var restartServer = func() {
	time.Sleep(5 * time.Second)
	log.Println("Admin requested server restart")
	os.Exit(0)
}

// adminTools runs the server action or admin tool the request names, if
// any, and reports whether it answered with a redirect. Every tool changes
// something, so it is named in a POST's body. A new API key is put on the
// page the POST answers rather than in a redirect, so no URL, history or
// log holds it.
func (s *site) adminTools(w http.ResponseWriter, r *http.Request, p *prices, pageVars *PageVars) bool {
	tool := r.PostFormValue("tool")
	redirect := false
	var v url.Values
	switch tool {
	case "datastore":
		v = url.Values{}
		redirect = true

		if s.startDatastoreReload(Config().DatastorePath, "admin") {
			v.Set("msg", "Reloading the datastore, this page will say when it is done...")
		} else {
			v.Set("msg", "A datastore reload is already running, this one will start when it ends")
		}

	case "config":
		v = url.Values{}
		v.Set("msg", "New config loaded!")
		redirect = true

		err := reloadConfig()
		if err != nil {
			v.Set("msg", "Failed to reload config: "+err.Error())
		} else {
			// The access table and the grants sit beside the config now, so a
			// reload that stopped at the config would leave them as they were.
			err = loadCommonConfig(r.Context())
			if err != nil {
				v.Set("msg", "Config reloaded, but: "+err.Error())
			}
		}

	case "checkpoints":
		v = url.Values{}
		redirect = true

		err := reloadCheckpoints()
		if err != nil {
			v.Set("msg", "Failed to reload checkpoints: "+err.Error())
		} else {
			v.Set("msg", "Chart checkpoints reloaded")
		}

	case "snapshot":
		v = url.Values{}
		v.Set("msg", "Moving data to timeseries in the background...")
		redirect = true

		if IsStashingInProgress() {
			v.Set("msg", "Stashing is already in progress")
		} else {
			go tracked(jobStash, s.stashInTimeseries)()
		}

	case "metricsfold":
		v = url.Values{}
		v.Set("msg", foldMetricsNow())
		redirect = true

	case "server":
		v = url.Values{}
		v.Set("msg", "Restarting the server...")
		redirect = true

		go restartServer()

	case "endlogins":
		// Answered on the page, so the email is in no URL
		email := strings.TrimSpace(r.PostFormValue("email"))
		if email == "" || UserStateDB == nil {
			pageVars.InfoMessage = "error: missing email or user_state database"
			break
		}
		hash, now := userstate.HashEmail(email), time.Now()
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		sessions, err := UserStateDB.EndLogins(ctx, hash, now)
		if err != nil {
			pageVars.InfoMessage = "error: " + err.Error()
			break
		}
		loginsEnded(ctx, hash, now)
		LogPages["Admin"].Printf("logout: email=%q ended by an admin, sessions=%d", email, sessions)
		pageVars.InfoMessage = fmt.Sprintf("Logged out %s on every site, saved logins removed: %d", email, sessions)

	case "newKey", "demokey":
		user := r.PostFormValue("user")
		if user == "" {
			user = DefaultAPIDemoUser
		}
		dur := r.PostFormValue("duration")
		// A blank duration is the picker back on its placeholder, not a request for a permanent key.
		if dur == "" {
			dur = "30"
		}
		duration, err := strconv.Atoi(dur)
		if err != nil {
			duration = 30
		}

		scope, modes := "ALL_ACCESS", "all"
		if tool == "demokey" && r.PostFormValue("package") != "" {
			var err error
			scope, modes, err = demoKeyScope(p, r.PostFormValue("package"), r.PostFormValue("store"))
			if err != nil {
				pageVars.InfoMessage = "error: " + err.Error()
				break
			}
		}

		key, err := generateAPIKey(r.Context(), user, scope, modes, time.Duration(duration)*24*time.Hour)
		if err != nil {
			pageVars.InfoMessage = "error: " + err.Error()
			break
		}
		w.Header().Set("Cache-Control", "no-store")
		pageVars.InfoMessage = key
		pageVars.SelectableField = true
		pageVars.SelectableLabel = "New key"

	}
	if redirect {
		localRedirect(w, r, r.URL.Path, v)
		return true
	}
	return false
}

// adminConfigEditor saves a config posted from the dashboard's editor, then
// fills the editor with the config as it stands, or with the posted text
// when the save failed.
func adminConfigEditor(r *http.Request, pageVars *PageVars) {
	// -- Config: handle POST if submitted --
	newConfig := r.PostFormValue("textArea")
	if newConfig != "" {
		var config ConfigType
		err := json.Unmarshal([]byte(newConfig), &config)
		if err != nil {
			pageVars.WarningMessage = err.Error()
		} else {
			err = saveConfig(r.Context(), config)
			if err != nil {
				log.Println(err)
				pageVars.WarningMessage = err.Error()
			} else {
				pageVars.InfoMessage = "Config updated"
				// The access table, grants and affiliate data are served
				// from their own files, not this config; reload them here
				// in case the edit changed the paths that name them.
				err = loadCommonConfig(r.Context())
				if err != nil {
					pageVars.WarningMessage = err.Error()
				}
			}
		}
	}

	// -- Config: load editor text --
	// If the POST failed, keep the submitted text so the user can fix it
	if newConfig != "" && pageVars.WarningMessage != "" {
		pageVars.CleanSearchQuery = newConfig
	} else {
		text, err := configEditorText()
		if err != nil {
			if pageVars.InfoMessage == "" {
				pageVars.InfoMessage = err.Error()
			}
		} else {
			pageVars.CleanSearchQuery = text
		}
	}
}

// adminCheckpointsEditor saves chart checkpoints posted from the dashboard's
// editor, then fills the editor with the checkpoints as they stand.
func adminCheckpointsEditor(r *http.Request, pageVars *PageVars) {
	// -- Checkpoints: handle POST if submitted --
	newCheckpoints := r.PostFormValue("checkpointsTextArea")
	if newCheckpoints != "" {
		var parsed checkpointsFile
		if err := json.Unmarshal([]byte(newCheckpoints), &parsed); err != nil {
			pageVars.WarningMessage = "Checkpoints JSON invalid: " + err.Error()
		} else if err := saveCheckpoints(r.Context(), parsed.Events); err != nil {
			pageVars.WarningMessage = "Checkpoints save failed: " + err.Error()
		} else {
			pageVars.InfoMessage = "Checkpoints updated"
		}
	}

	// -- Checkpoints: always load current text for the editor --
	if cpText, err := currentCheckpointsJSON(); err != nil {
		if pageVars.InfoMessage == "" {
			pageVars.InfoMessage = err.Error()
		}
	} else {
		pageVars.CheckpointsText = cpText
	}
}

// adminACLEditor saves an access table posted from the dashboard's editor,
// then fills the editor with the table as it stands and where it is read
// from.
func adminACLEditor(r *http.Request, pageVars *PageVars) {
	// -- Access table: handle POST if submitted --
	newACL := r.PostFormValue("aclTextArea")
	if newACL != "" {
		var parsed access.Table
		err := json.Unmarshal([]byte(newACL), &parsed)
		if err == nil {
			err = validateACLTable(parsed)
		}
		if err == nil {
			err = saveACL(r.Context(), parsed)
		}
		if err != nil {
			pageVars.WarningMessage = "Access table not saved: " + err.Error()
		} else {
			pageVars.InfoMessage = "Access table updated"
		}
	}

	// -- Access table: always load current text for the editor --
	aclText, aclErr := json.MarshalIndent(ACL(), "", "    ")
	if aclErr != nil {
		if pageVars.InfoMessage == "" {
			pageVars.InfoMessage = aclErr.Error()
		}
	} else {
		pageVars.ACLText = string(aclText)
	}
	pageVars.ACLSource = Config().ACLPath
	if pageVars.ACLSource == "" {
		pageVars.ACLSource = "not configured"
	}
}

// adminAffiliatesEditor saves affiliate codes posted from the dashboard's
// editor, then fills the editor with the codes as they stand and where they
// are read from.
func adminAffiliatesEditor(r *http.Request, pageVars *PageVars) {
	// -- Affiliates: handle POST if submitted --
	newAffiliates := r.PostFormValue("affiliatesTextArea")
	if newAffiliates != "" {
		var parsed AffiliatesConfig
		decoder := json.NewDecoder(strings.NewReader(newAffiliates))
		// The value is a fixed three-key struct, so an unknown key is a typo
		// that would otherwise be dropped without a word.
		decoder.DisallowUnknownFields()
		err := decoder.Decode(&parsed)
		if err == nil {
			err = saveAffiliates(r.Context(), parsed)
		}
		if err != nil {
			pageVars.WarningMessage = "Affiliates not saved: " + err.Error()
		} else {
			pageVars.InfoMessage = "Affiliates updated"
		}
	}

	// -- Affiliates: always load current text for the editor --
	affiliatesText, affErr := json.MarshalIndent(Affiliates(), "", "    ")
	if affErr != nil {
		if pageVars.InfoMessage == "" {
			pageVars.InfoMessage = affErr.Error()
		}
	} else {
		pageVars.AffiliatesText = string(affiliatesText)
	}
	pageVars.AffiliatesSource = Config().AffiliatesPath
	if pageVars.AffiliatesSource == "" {
		pageVars.AffiliatesSource = "not configured"
	}
}

// adminDatasetsEditor saves chart datasets posted from the dashboard's editor;
// the template reads them back through datasets_text and datasets_path.
func adminDatasetsEditor(r *http.Request, pageVars *PageVars) {
	newDatasets := r.PostFormValue("datasetsTextArea")
	if newDatasets == "" {
		return
	}
	var parsed []DatasetConfig
	decoder := json.NewDecoder(strings.NewReader(newDatasets))
	// A typoed key would otherwise be dropped without a word.
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&parsed)
	if err == nil {
		err = saveDatasets(r.Context(), parsed)
	}
	if err != nil {
		pageVars.WarningMessage = "Datasets not saved: " + err.Error()
	} else {
		pageVars.InfoMessage = "Datasets updated"
	}
}

// adminInfrastructureEditor saves the infrastructure settings posted from the
// dashboard's editor, saying which of the changes wait for a restart; the
// template reads them back through infrastructure_text and
// infrastructure_path.
func adminInfrastructureEditor(r *http.Request, pageVars *PageVars) {
	newInfrastructure := r.PostFormValue("infrastructureTextArea")
	if newInfrastructure == "" {
		return
	}
	var parsed *infrastructure.Config
	decoder := json.NewDecoder(strings.NewReader(newInfrastructure))
	// A typoed key would otherwise be dropped without a word.
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&parsed)
	if err == nil && parsed == nil {
		err = errors.New("the settings are null")
	}
	before := Infrastructure()
	if err == nil {
		err = saveInfrastructure(r.Context(), *parsed)
	}
	if err != nil {
		pageVars.WarningMessage = "Infrastructure not saved: " + err.Error()
		return
	}
	pageVars.InfoMessage = "Infrastructure updated"
	restart := infrastructureRestartKeys(before, Infrastructure())
	if len(restart) == 1 {
		pageVars.InfoMessage += "; " + restart[0] + " takes effect on restart"
	} else if len(restart) > 1 {
		pageVars.InfoMessage += "; " + strings.Join(restart, ", ") + " take effect on restart"
	}
}

// adminKeyOverrides saves key overrides posted from the dashboard's editor and
// reloads the scrapers they touch, then fills the editor.
func (s *site) adminKeyOverrides(r *http.Request, b *matcher.Backend, pageVars *PageVars) {
	// -- Key overrides: handle POST if submitted --
	newOverrides := r.PostFormValue("keyOverridesTextArea")
	if newOverrides != "" {
		var parsed KeyOverrides
		if err := json.Unmarshal([]byte(newOverrides), &parsed); err != nil {
			pageVars.WarningMessage = "Key overrides JSON invalid: " + err.Error()
		} else if bad := validateKeyOverrides(b, parsed); len(bad) > 0 {
			pageVars.WarningMessage = "Key overrides have unknown target UUIDs: " + strings.Join(bad, "; ")
		} else {
			// Reload every shorthand touched by either the old or new set, so
			// removed overrides revert and added ones apply right away.
			affected := map[string]struct{}{}
			for shorthand := range GetKeyOverrides() {
				affected[shorthand] = struct{}{}
			}
			for shorthand := range parsed {
				affected[shorthand] = struct{}{}
			}
			if err := saveKeyOverrides(parsed); err != nil {
				pageVars.WarningMessage = "Key overrides save failed: " + err.Error()
			} else {
				s.reloadOverriddenScrapers(affected)
				pageVars.InfoMessage = "Key overrides updated"
				// Non-blocking: flag any chained remaps that slipped in.
				if chains := detectOverrideChains(parsed); len(chains) > 0 {
					pageVars.WarningMessage = "Chained overrides (ambiguous at load): " + strings.Join(chains, "; ")
				}
			}
		}
	}

	// -- Key overrides: load editor text (keep submitted text on failure) --
	if newOverrides != "" && pageVars.WarningMessage != "" {
		pageVars.KeyOverridesText = newOverrides
	} else if koText, err := currentKeyOverridesJSON(); err != nil {
		if pageVars.InfoMessage == "" {
			pageVars.InfoMessage = err.Error()
		}
	} else {
		pageVars.KeyOverridesText = koText
	}
}

// adminScraperTable appends the dashboard's retail or buylist table to the
// page, as kind (sessionstore.Retail or Buylist) says: one row per seller or
// vendor, with its staleness measured against now.
func adminScraperTable(p *prices, kind string, now time.Time, pageVars *PageVars) {
	// What a row shows of a seller or a vendor besides its info: when its
	// prices were taken, and how many there are.
	type dashScraper struct {
		info    mtgban.ScraperInfo
		updated *time.Time
		entries int
		dropped bool
	}
	var scrapers []dashScraper
	affiliates := Affiliates().List
	blocklist := Config().Stores.SearchRetailBlockList
	if kind == sessionstore.Retail {
		for _, seller := range p.sellers {
			scrapers = append(scrapers, dashScraper{seller.Info(), seller.Info().InventoryTimestamp, len(seller.Inventory()), false})
		}
	} else {
		affiliates = Affiliates().BuylistList
		blocklist = Config().Stores.SearchBuylistBlockList
		for _, vendor := range p.vendors {
			scrapers = append(scrapers, dashScraper{vendor.Info(), vendor.Info().BuylistTimestamp, len(vendor.Buylist()), false})
		}
	}
	for _, store := range droppedStoresOf(p, kind) {
		scrapers = append(scrapers, dashScraper{store.info, &store.updated, 0, true})
	}

	var table [][]string
	for _, scraper := range scrapers {
		key := "UNKNOWN"
		store, found := p.storeOf(scraper.info.Shorthand)
		if found {
			key = store
		}

		lastUpdate := ""
		ts := scraper.updated
		if ts != nil && !ts.IsZero() {
			lastUpdate = ts.UTC().Format(time.RFC3339)
		}

		// A running workflow overrides this to 🔶 once the poll answers.
		status := "✅"
		if scraper.entries == 0 {
			status = "🔴"
		}

		name := gradedName(scraper.info, scraper.info.Name)
		if scraper.info.SealedMode {
			name += " 📦"
		}
		if scraper.info.MetadataOnly {
			name += " 🎯"
		}

		ref := ""
		if slices.Contains(affiliates, scraper.info.Shorthand) ||
			slices.Contains(affiliates, key) {
			ref = "👍"
		}

		// A store published from an upload has no workflow to refresh it
		// or log it, and can be removed from here instead. One the config
		// has since claimed is a real store, whatever the registry says.
		session := ""
		if key == "UNKNOWN" && Sessions.Is(kind, scraper.info.Shorthand) {
			key = "session"
			session = kind
		}

		// An auction seller has its own rule (12 hours, auctionlots_job.go) and
		// is removed by it, so a row shown is never stale by the store rules;
		// its time is the crawl's last sighting.
		badge := ""
		if !auctionSeller(scraper.info) {
			badge = staleBadge(scraper.updated, now)
		}
		if scraper.dropped {
			badge = "dropped " + staleAge(*scraper.updated, now)
		}

		// Why the public does not see the store, empty when it does, and
		// the lock that says so.
		hidden, lock := "", "🔒"
		switch {
		case auctionSeller(scraper.info):
			hidden = "Shown only with Live Auctions access"
		case Config().apiOnly(scraper.info.Shorthand):
			hidden, lock = "Served only by the price API", "🔐"
		case slices.Contains(blocklist, scraper.info.Shorthand):
			hidden = "Hidden from public search"
		}

		row := []string{
			name,
			scraper.info.Shorthand,
			key,
			lastUpdate,
			fmt.Sprint(scraper.entries),
			ref,
			status,
			session,
			badge,
			hidden,
			lock,
		}
		table = append(table, row)
	}
	pageVars.Tables = append(pageVars.Tables, table)
}

// adminPageTable appends the dashboard's table of registered pages to the page.
func adminPageTable(pageVars *PageVars) {
	// -- Dashboard: Registered Pages --
	var pageTable [][]string
	for _, navName := range OrderNav {
		nav := ExtraNavs[navName]

		row := []string{
			nav.Short,
			nav.Name,
			nav.Link,
			nav.Page,
		}
		pageTable = append(pageTable, row)
	}
	pageVars.Tables = append(pageVars.Tables, pageTable)
}

// adminGrantSave saves the Patreon grant a People form posted: a new one
// from the quick-add form, or the row updateEmail names rewritten with the
// row's fields. Nothing is saved when the email, tier or overrides are
// invalid, or another person already holds the email.
func adminGrantSave(r *http.Request, pageVars *PageVars) {
	// -- People: add or edit a Patreon grant --
	// Reuses the config editor's persistence: the amended list is written to
	// the grants source and swapped in memory, so the change survives
	// restarts and shows in the table below immediately.
	was := strings.ToLower(strings.TrimSpace(r.PostFormValue("updateEmail")))
	if was == "" && strings.TrimSpace(r.PostFormValue("grantEmail")) == "" {
		return
	}
	if grantsMoved(r, pageVars) {
		return
	}

	grants := PatreonGrants()
	idx := -1
	if was != "" {
		idx = slices.IndexFunc(grants, func(person PatreonGrant) bool {
			return strings.EqualFold(person.Email, was)
		})
	}
	grant, warning := grantFromForm(r)
	holder := slices.IndexFunc(grants, func(person PatreonGrant) bool {
		return strings.EqualFold(person.Email, grant.Email)
	})

	switch {
	case was != "" && idx < 0:
		pageVars.WarningMessage = "no grant found for " + was
	case warning != "":
		pageVars.WarningMessage = warning
	case holder >= 0 && holder != idx:
		pageVars.WarningMessage = grant.Email + " already has a grant"
	case idx >= 0 && grants[idx].Equal(grant):
		pageVars.InfoMessage = "No changes to the grant for " + grant.Email
	case idx >= 0:
		next := slices.Clone(grants)
		next[idx] = grant
		err := saveGrants(r.Context(), grants, next)
		if err != nil {
			log.Println(err)
			pageVars.WarningMessage = err.Error()
		} else {
			pageVars.InfoMessage = fmt.Sprintf("Updated the grant for %s: %s tier", grant.Email, grant.Tier)
			LogPages["Admin"].Printf("Grant updated: %+v -> %+v", grants[idx], grant)
		}
	default:
		err := saveGrants(r.Context(), grants, append(slices.Clone(grants), grant))
		if err != nil {
			log.Println(err)
			pageVars.WarningMessage = err.Error()
		} else {
			pageVars.InfoMessage = fmt.Sprintf("Granted %s tier to %s", grant.Tier, grant.Email)
			LogPages["Admin"].Printf("Grant added: %+v", grant)
		}
	}
}

// grantFromForm reads the grant a People form posted and says what is wrong
// with it, or nothing when it can be saved as it is.
func grantFromForm(r *http.Request) (PatreonGrant, string) {
	grant := PatreonGrant{
		Category: strings.TrimSpace(r.PostFormValue("grantCategory")),
		Email:    strings.ToLower(strings.TrimSpace(r.PostFormValue("grantEmail"))),
		Name:     strings.TrimSpace(r.PostFormValue("grantName")),
		Tier:     r.PostFormValue("grantTier"),
	}
	if !strings.Contains(grant.Email, "@") {
		return grant, "invalid grant email: " + grant.Email
	}
	_, tierExists := ACL()[grant.Tier]
	if !tierExists {
		return grant, "unknown tier: " + grant.Tier
	}
	raw := strings.TrimSpace(r.PostFormValue("grantOverrides"))
	if raw != "" {
		err := json.Unmarshal([]byte(raw), &grant.Overrides)
		if err != nil {
			return grant, "invalid overrides JSON: " + err.Error()
		}
	}
	feature, key, empty := emptyOption(grant.Overrides)
	if empty {
		return grant, fmt.Sprintf("override %s.%s is an empty string; remove the key, or use none for AlertChannels", feature, key)
	}
	return grant, ""
}

// adminGrantRevoke removes the Patreon grant of the person the request names.
func adminGrantRevoke(r *http.Request, pageVars *PageVars) {
	// -- People: remove a Patreon grant --
	// Persists like the quick-add above, so the row disappears from the
	// table rendered below and stays gone after a restart.
	revokeEmail := strings.ToLower(strings.TrimSpace(r.PostFormValue("revokeEmail")))
	if revokeEmail != "" && !grantsMoved(r, pageVars) {
		grants := PatreonGrants()
		idx := slices.IndexFunc(grants, func(person PatreonGrant) bool {
			return strings.EqualFold(person.Email, revokeEmail)
		})
		if idx < 0 {
			pageVars.WarningMessage = "no grant found for " + revokeEmail
		} else {
			removed := grants[idx]

			err := saveGrants(r.Context(), grants, slices.Delete(slices.Clone(grants), idx, idx+1))
			if err != nil {
				log.Println(err)
				pageVars.WarningMessage = err.Error()
			} else {
				pageVars.InfoMessage = fmt.Sprintf("Removed %s grant from %s", removed.Tier, removed.Email)
				LogPages["Admin"].Printf("Grant removed: %+v", removed)
			}
		}
	}
}

// grantsStamp is a short digest of a grants list, which the People forms
// post back to name the list their table was drawn from.
func grantsStamp(grants []PatreonGrant) string {
	raw, _ := json.Marshal(grants)
	sum := sha1.Sum(raw)
	return hex.EncodeToString(sum[:8])
}

// grantsMoved reports whether a People form was posted from a table drawn
// from another grants list than the current one, and warns when it was. A
// form with no stamp passes, as one drawn before the stamp existed.
func grantsMoved(r *http.Request, pageVars *PageVars) bool {
	stamp := r.PostFormValue("grantsStamp")
	if stamp == "" || stamp == grantsStamp(PatreonGrants()) {
		return false
	}
	pageVars.WarningMessage = access.ErrGrantsChanged.Error()
	return true
}

// adminPeopleTables appends the Patreon grants and the API users tables to the
// page, after the grant forms have changed them.
func adminPeopleTables(pageVars *PageVars) {
	// -- People: Patreon Grants --
	grants := PatreonGrants()
	pageVars.GrantsStamp = grantsStamp(grants)
	var userTable [][]string
	for i, person := range grants {
		overrides := ""
		if len(person.Overrides) > 0 {
			if raw, err := json.Marshal(person.Overrides); err == nil {
				overrides = string(raw)
			}
		}
		row := []string{
			fmt.Sprintf("%d", i+1),
			person.Category,
			person.Email,
			person.Name,
			person.Tier,
			overrides,
		}
		userTable = append(userTable, row)
	}
	pageVars.Tables = append(pageVars.Tables, userTable)

	// -- People: API Users --
	var apiTable [][]string
	for i, email := range apiUsers() {
		row := []string{
			fmt.Sprintf("%d", i+1),
			email,
		}
		apiTable = append(apiTable, row)
	}
	pageVars.Tables = append(pageVars.Tables, apiTable)
}

// usageCacheTTL bounds how stale the Usage tab may be. Everything behind it
// aggregates a 30-day window, so the numbers barely move minute to minute and
// a reload costs nothing until the copy ages out.
const usageCacheTTL = 5 * time.Minute

// UsageDashboard holds the telemetry aggregates rendered on /admin?page=usage.
type UsageDashboard struct {
	Since       time.Time
	IncludeBots bool
	Instance    string
	TopPages    []observability.PathAgg
	ByTier      []observability.TierAgg
	ByDevice    []observability.DeviceAgg
	SubViews    []observability.PathAgg
	Dropped     int64
	Failed      int64
}

type usageCacheEntry struct {
	dash    *UsageDashboard
	fetched time.Time
}

// usageCache holds one entry per bots setting, the only axis the dashboard
// varies on. The lock covers the queries as well as the map, so a second
// viewer waits for the first one's answer instead of starting the same scans.
var usageCache = struct {
	mu     sync.Mutex
	byBots map[bool]usageCacheEntry
}{byBots: map[bool]usageCacheEntry{}}

// loadUsageDashboard returns the telemetry aggregates for the Usage tab,
// reusing a recent copy when there is one.
func loadUsageDashboard(ctx context.Context, includeBots bool) *UsageDashboard {
	usageCache.mu.Lock()
	defer usageCache.mu.Unlock()

	entry, found := usageCache.byBots[includeBots]
	if found && time.Since(entry.fetched) < usageCacheTTL {
		return withRecorderLoss(entry.dash)
	}

	since := time.Now().AddDate(0, 0, -30)
	dash := &UsageDashboard{Since: since, IncludeBots: includeBots, Instance: observabilityInstance}

	failed := false
	var err error
	dash.TopPages, err = ObservabilityDB.TopPages(ctx, since, includeBots, observabilityInstance)
	if err != nil {
		log.Println("usage: top pages:", err)
		failed = true
	}
	dash.ByTier, err = ObservabilityDB.UsageByTier(ctx, since, includeBots, observabilityInstance)
	if err != nil {
		log.Println("usage: by tier:", err)
		failed = true
	}
	dash.ByDevice, err = ObservabilityDB.DeviceSplit(ctx, since, includeBots, observabilityInstance)
	if err != nil {
		log.Println("usage: device split:", err)
		failed = true
	}
	dash.SubViews = subViewsOf(dash.TopPages)

	// A query that failed leaves its table empty, so let the next view retry
	// rather than serving the gap for the rest of the window.
	if !failed {
		usageCache.byBots[includeBots] = usageCacheEntry{dash: dash, fetched: time.Now()}
	}

	return withRecorderLoss(dash)
}

// withRecorderLoss copies a dashboard with this process's live, uncached loss counts.
func withRecorderLoss(d *UsageDashboard) *UsageDashboard {
	c := *d
	c.Dropped = ObservabilityRecorder.Dropped()
	c.Failed = ObservabilityRecorder.Failed()
	return &c
}

// subViewPrefixes are the paths the Usage tab breaks out in their own table.
var subViewPrefixes = []string{"newspaper/", "sleepers/"}

// subViewsOf narrows the per-path aggregate to the sub-view rows. The database
// used to answer this with a second query, identical to the one behind
// TopPages but for a prefix filter on path. That filter tests the grouping key
// alone, so it can be applied here to the same effect - as long as TopPages
// stays unlimited, or rows past its cut would go missing from this table.
func subViewsOf(all []observability.PathAgg) []observability.PathAgg {
	var out []observability.PathAgg
	for _, agg := range all {
		for _, prefix := range subViewPrefixes {
			if strings.HasPrefix(agg.Path, prefix) {
				out = append(out, agg)
				break
			}
		}
	}
	return out
}

func isBusyGithubAction(ctx context.Context, wf bantoolWorkflow) (bool, error) {
	totProgres, err := queryGithubAction(ctx, wf.File, "in_progress")
	if err != nil {
		return false, errors.New("cannot retrieve in_progress status")
	}
	totQueue, err := queryGithubAction(ctx, wf.File, "queued")
	if err != nil {
		return false, errors.New("cannot retrieve queued status")
	}
	if totProgres+totQueue > 0 {
		return true, nil
	}
	return false, nil
}

func queryGithubAction(ctx context.Context, file, state string) (int, error) {
	url := workflowURL + file + "/runs?status=" + state

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+Config().API["github_action_token"])

	resp, err := cleanhttp.DefaultClient().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		return 0, errors.New("unsupported status code")
	}

	var payload struct {
		TotalCount int `json:"total_count"`
	}
	err = json.NewDecoder(resp.Body).Decode(&payload)
	if err != nil {
		return 0, err
	}
	return payload.TotalCount, nil
}

func sendGithubAction(ctx context.Context, game matcher.Game, store string) error {
	wf := newBantoolWorkflow(game, store)

	busy, err := isBusyGithubAction(ctx, wf)
	if err != nil {
		return err
	}
	if busy {
		return errors.New("job already running")
	}

	payload := strings.NewReader(`{"event_type":"` + wf.EventType + `"}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dispatchURL, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+Config().API["github_action_token"])

	resp, err := cleanhttp.DefaultClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 204 {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	return nil
}

// serveRunningWorkflows answers the dashboard's status poll.
func serveRunningWorkflows(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	err := json.NewEncoder(w).Encode(struct {
		Running []string `json:"running"`
	}{runningWorkflows()})
	if err != nil {
		log.Println("workflow status:", err)
	}
}

// runningWorkflows lists the workflows queued or in progress. The two states
// are queried at once: they are independent, and serialized they doubled the
// wait. Empty without a token to ask with, and on failure - the dashboard
// simply leaves its rows as rendered. A state whose fetch panics is skipped
// the same way, once the panic is reported.
func runningWorkflows() []string {
	if Config().API["github_action_token"] == "" {
		return nil
	}

	states := []string{"in_progress", "queued"}
	results := make([][]string, len(states))

	var wg sync.WaitGroup
	for i, state := range states {
		wg.Go(func() {
			defer recoverJob("admin workflow fetch " + state)
			names, err := gaFetch(state)
			if err != nil {
				log.Println(err)
				return
			}
			results[i] = names
		})
	}
	wg.Wait()

	var names []string
	for _, result := range results {
		names = append(names, result...)
	}
	return names
}

// overridable in tests
var gaFetch = snapshotGithubAction

func snapshotGithubAction(state string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, gaStatusURL+state, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+Config().API["github_action_token"])

	resp, err := cleanhttp.DefaultClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		return nil, errors.New("unsupported status code")
	}

	var payload struct {
		TotalCount   int `json:"total_count"`
		WorkflowRuns []struct {
			Name string `json:"name"`
		} `json:"workflow_runs"`
	}
	err = json.NewDecoder(resp.Body).Decode(&payload)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, payload.TotalCount)
	for _, run := range payload.WorkflowRuns {
		names = append(names, run.Name)
	}

	return names, nil
}

// Custom time.Duration format to print days as well
func uptime() string {
	since := time.Since(StartTime)
	days := int(since.Hours() / 24)
	hours := int(since.Hours()) % 24
	minutes := int(since.Minutes()) % 60
	seconds := int(since.Seconds()) % 60
	return fmt.Sprintf("%d days, %02d:%02d:%02d", days, hours, minutes, seconds)
}

func mem() string {
	memData, err := memory.Get()
	if err != nil {
		return "N/A"
	}
	return fmt.Sprintf("%.2f%% of %.2fGB", float64(memData.Used)/float64(memData.Total)*100, float64(memData.Total)/1024/1024/1024)
}

func disk() string {
	wd, err := os.Getwd()
	if err != nil {
		return "N/A"
	}
	used, total, err := diskusage.Stats(wd)
	if err != nil || total == 0 {
		return "N/A"
	}
	return fmt.Sprintf("%.2f%% of %.2fGB", float64(used)/float64(total)*100, float64(total)/1024/1024/1024)
}

const DefaultAPIDemoUser = "demo@mtgban.com"

func writeConfigFile(config ConfigType, writer io.Writer) error {
	e := json.NewEncoder(writer)
	// Avoids & -> \u0026 and similar
	e.SetEscapeHTML(false)
	e.SetIndent("", "    ")
	return e.Encode(&config)
}

// configEditorText is the live config as the admin editor shows it.
func configEditorText() (string, error) {
	var text bytes.Buffer
	err := writeConfigFile(*Config(), &text)
	return text.String(), err
}

// apiUsers lists the users that hold an API secret, sorted.
func apiUsers() []string {
	var emails []string
	for email := range Config().APIUserSecrets {
		emails = append(emails, email)
	}
	sort.Strings(emails)
	return emails
}

// storeConfigFile writes config to the config file, giving up after
// configFileTimeout.
func storeConfigFile(ctx context.Context, config ConfigType) error {
	ctx, cancel := context.WithTimeout(ctx, configFileTimeout)
	defer cancel()
	writer, err := simplecloud.InitWriter(ctx, ConfigBucket, Config().sourcePath)
	if err != nil {
		return err
	}
	err = writeConfigFile(config, writer)
	// Close finalises the upload, so its error is the write's error too, and
	// a failure there must not be reported as a save.
	cerr := writer.Close()
	if err != nil {
		return err
	}
	return cerr
}

// saveConfig writes config to the config file and, once it is there, makes
// it the live one: the admin editor's save.
func saveConfig(ctx context.Context, config ConfigType) error {
	err := checkEbayMaxAge(config.EbayListingMaxAgeHours)
	if err != nil {
		return err
	}

	configMu.Lock()
	defer configMu.Unlock()

	err = storeConfigFile(ctx, config)
	if err != nil {
		return err
	}
	config.sourcePath = Config().sourcePath
	// No applyOverrides: the saved text goes live as written. With the
	// running values, the editor would re-render the old ones and the next
	// save would write them back to the file.
	finishConfig(config)
	return nil
}

// demoKeyScope is the store scope and modes the price list's package sells,
// as the gateway signs them: an explicit package's stores are its bundled
// family's shorthands plus those of the store family picked. A demo key
// carries no lookback, so a history one reads the 30-day default.
func demoKeyScope(p *prices, pkgKey, family string) (scope, modes string, err error) {
	pkg, found := apiProducts.Package(pkgKey)
	if !found {
		return "", "", fmt.Errorf("unknown package %q", pkgKey)
	}
	modes = strings.Join(pkg.Modes, ",")
	if pkg.StoreScope != apiproductlist.StoreScopeExplicit {
		return pkg.StoreScope, modes, nil
	}

	bundled, stores, _ := storeFamilies(p)
	b := slices.IndexFunc(bundled, func(f StoreFamily) bool { return strings.EqualFold(f.Key, pkg.BundledStore) })
	if b < 0 {
		return "", "", fmt.Errorf("bundled store %q not served", pkg.BundledStore)
	}
	i := slices.IndexFunc(stores, func(f StoreFamily) bool { return f.Key == family })
	if i < 0 {
		return "", "", fmt.Errorf("unknown store %q", family)
	}
	shorthands := slices.Concat(bundled[b].Shorthands, stores[i].Shorthands)
	slices.Sort(shorthands)
	return strings.Join(slices.Compact(shorthands), ","), modes, nil
}

// generateAPIKey mints a key for user under the scope and modes given,
// creating the user's API secret when there is none yet.
func generateAPIKey(ctx context.Context, user, scope, modes string, duration time.Duration) (string, error) {
	if user == "" {
		return "", errors.New("missing user")
	}
	if user == DefaultAPIDemoUser && duration == 0 {
		return "", errors.New("demo user API keys must expire")
	}

	configMu.Lock()
	defer configMu.Unlock()

	key, found := Config().APIUserSecrets[user]
	if !found {
		var err error
		key, err = randomString(15)
		if err != nil {
			return "", err
		}

		if Config().APIUserSecrets == nil {
			return "", errors.New("config not loaded")
		}

		// Saved before it goes live, so a save that fails, even by
		// panicking, leaves no key behind.
		secrets := make(map[string]string, len(Config().APIUserSecrets)+1)
		for email, secret := range Config().APIUserSecrets {
			secrets[email] = secret
		}
		secrets[user] = key
		config := *Config()
		config.APIUserSecrets = secrets
		err = storeConfigFile(ctx, config)
		if err != nil {
			return "", err
		}

		liveConfig.Store(&config)
	}

	claims := apisig.Claims{
		API:    scope,
		Fields: url.Values{apisig.APIFields[0]: {modes}, apisig.APIFields[1]: {user}},
	}
	if duration != 0 {
		claims.Expires = time.Now().Add(duration).Unix()
	}

	link := signatureLink()
	return apisig.Mint([]byte(key), link, claims), nil
}

// randomString returns l printable ASCII characters (33 through 125) read
// from crypto/rand: the result names an API secret, so it has to be
// unpredictable, not merely uniform.
func randomString(l int) (string, error) {
	out := make([]byte, 0, l)
	buf := make([]byte, 64)
	for len(out) < l {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			// 93 characters divide 255 unevenly; rejecting the tail past
			// their largest multiple keeps the draw uniform.
			if b >= 186 {
				continue
			}
			out = append(out, 33+b%93)
			if len(out) == l {
				break
			}
		}
	}
	return string(out), nil
}
