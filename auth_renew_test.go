package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/internal/access"
	"github.com/mtgban/mtgban-website/internal/alerts"
	"github.com/mtgban/mtgban-website/internal/infrastructure"
	"github.com/mtgban/mtgban-website/internal/pledge"
	"github.com/mtgban/mtgban-website/internal/poke"
	"github.com/mtgban/mtgban-website/ratelimit"
	"github.com/mtgban/mtgban-website/userstate"
	"golang.org/x/oauth2"
)

// Whether a signature renews comes down to how old it is against after_days
// and, once it ran out, how long ago against grace_days; one too young to
// renew on its age is young, for a poke or a stamp to renew, with or without
// a session. The other inputs each end it on their own.
func TestDecideRenewal(t *testing.T) {
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	block := infrastructure.PatreonRenewal{AfterDays: 8, GraceDays: 3}

	for _, tc := range []struct {
		name    string
		expires time.Duration // from now
		signed  bool
		cookie  bool
		session bool
		cfg     infrastructure.PatreonRenewal
		want    renewalDecision
	}{
		{"just minted", 11 * day, true, true, true, block, renewalYoung},
		{"a week old", 4 * day, true, true, true, block, renewalYoung},
		{"a second short of after_days", 3*day + time.Second, true, true, true, block, renewalYoung},
		{"exactly after_days old", 3 * day, true, true, true, block, renewalDue},
		{"a day from running out", day, true, true, true, block, renewalDue},
		{"a second from running out", time.Second, true, true, true, block, renewalDue},
		{"running out now", 0, true, true, true, block, renewalDue},
		{"a second past", -time.Second, true, true, true, block, renewalGrace},
		{"a day past", -day, true, true, true, block, renewalGrace},
		{"exactly grace_days past", -3 * day, true, true, true, block, renewalGrace},
		{"a second beyond grace_days", -3*day - time.Second, true, true, true, block, renewalSkip},
		{"long gone", -30 * day, true, true, true, block, renewalSkip},

		{"not written by this host, due", day, false, true, true, block, renewalSkip},
		{"not written by this host, in grace", -day, false, true, true, block, renewalSkip},
		{"from ?sig=, due", day, true, false, true, block, renewalSkip},
		{"from ?sig=, in grace", -day, true, false, true, block, renewalSkip},
		{"no session cookie, due", day, true, true, false, block, renewalSkip},
		{"no session cookie, in grace", -day, true, true, false, block, renewalSkip},
		{"no session cookie, young", 4 * day, true, true, false, block, renewalYoung},
		{"not written by this host, young", 4 * day, false, true, true, block, renewalSkip},
		{"from ?sig=, young", 4 * day, true, false, true, block, renewalSkip},
		{"after_days 0, young", 4 * day, true, true, true, infrastructure.PatreonRenewal{GraceDays: 3}, renewalSkip},

		{"after_days 0, due", day, true, true, true, infrastructure.PatreonRenewal{GraceDays: 3}, renewalSkip},
		{"after_days 0, in grace", -day, true, true, true, infrastructure.PatreonRenewal{GraceDays: 3}, renewalSkip},
		{"an empty block", day, true, true, true, infrastructure.PatreonRenewal{}, renewalSkip},
		{"grace_days 0, due", day, true, true, true, infrastructure.PatreonRenewal{AfterDays: 8}, renewalDue},
		{"grace_days 0, a second past", -time.Second, true, true, true, infrastructure.PatreonRenewal{AfterDays: 8}, renewalSkip},

		{"daily, a day old", 10 * day, true, true, true, infrastructure.PatreonRenewal{AfterDays: 1}, renewalDue},
		{"daily, a second short", 10*day + time.Second, true, true, true, infrastructure.PatreonRenewal{AfterDays: 1}, renewalYoung},
		{"after_days past the signature's life, running out", time.Second, true, true, true, infrastructure.PatreonRenewal{AfterDays: 12, GraceDays: 3}, renewalYoung},
		{"after_days past the signature's life, a day past", -day, true, true, true, infrastructure.PatreonRenewal{AfterDays: 12, GraceDays: 3}, renewalGrace},
	} {
		got := decideRenewal(tc.signed, now.Add(tc.expires), now, tc.cookie, tc.session, tc.cfg)
		if got != tc.want {
			t.Errorf("%s: decided %d, want %d", tc.name, got, tc.want)
		}
	}
}

// renewalConfig installs the renewal block and a Patreon client id for the
// test, and puts back what it found.
func renewalConfig(t *testing.T, block infrastructure.PatreonRenewal, clientID string) {
	t.Helper()
	savedBlock, savedPatreon := Config().Config.PatreonRenewal, Config().Config.Patreon
	t.Cleanup(func() { Config().Config.PatreonRenewal, Config().Config.Patreon = savedBlock, savedPatreon })
	Config().Config.PatreonRenewal = block
	Config().Config.Patreon = infrastructure.Patreon{
		Source: "main",
		Client: map[string]string{"main": clientID},
		Secret: map[string]string{"main": "client-secret"},
	}
}

// Each of the four things besides the block turns renewal off alone, and so
// does the block when it names no after_days or is not there.
func TestRenewalEnabledNeedsEveryPiece(t *testing.T) {
	saved := UserStateDB
	t.Cleanup(func() { UserStateDB = saved })

	on := infrastructure.PatreonRenewal{AfterDays: 8, GraceDays: 3}
	signingEnabled(t, false)
	for _, tc := range []struct {
		name     string
		block    infrastructure.PatreonRenewal
		database bool
		sigCheck bool
		clientID string
		want     bool
	}{
		{"everything there", on, true, true, "client-id", true},
		{"only after_days", infrastructure.PatreonRenewal{AfterDays: 1}, true, true, "client-id", true},
		{"no block", infrastructure.PatreonRenewal{}, true, true, "client-id", false},
		{"after_days 0", infrastructure.PatreonRenewal{GraceDays: 3, MaxSessionDays: 30, ClearOnNegative: true}, true, true, "client-id", false},
		{"no database", on, false, true, "client-id", false},
		{"signatures unchecked", on, true, false, "client-id", false},
		{"no Patreon client id", on, true, true, "", false},
	} {
		SigCheck = tc.sigCheck
		renewalConfig(t, tc.block, tc.clientID)
		UserStateDB = nil
		if tc.database {
			UserStateDB = &userstate.Client{}
		}
		got := renewalEnabled()
		if got != tc.want {
			t.Errorf("%s: renewal enabled %v, want %v", tc.name, got, tc.want)
		}
	}

	// A source the client map has no id for is no client at all
	SigCheck = true
	renewalConfig(t, on, "client-id")
	Config().Config.Patreon.Source = "elsewhere"
	UserStateDB = &userstate.Client{}
	if renewalEnabled() {
		t.Error("renewal enabled with no client id for the Patreon source")
	}
}

// stubAnswer is a canned reply of the stub Patreon: a status and a body.
type stubAnswer struct {
	code int
	body string
}

// patreonStub is the Patreon a renewal reaches through the request's context.
// Like the real one it keeps one refresh token per account, rotated by every
// refresh and dead once spent, and answers the token, identity and membership
// endpoints from what it is told about the reader.
type patreonStub struct {
	server *httptest.Server
	db     *userstate.Client

	// What Patreon says about the reader
	email      string
	name       string
	verified   bool
	discord    string // the linked Discord id, none when empty
	membership bool   // whether the identity lists a membership of the campaign
	title      string // the tier title the pledge entitles; none when empty

	// A canned answer replaces the real one for its endpoint
	token, identity, member *stubAnswer
	// beforeToken runs before the token answer
	beforeToken func()
	// timeOutIdentity answers the identity lookup as its deadline passing
	timeOutIdentity bool
	// What the last token and identity calls had left of their deadlines
	tokenLeft, identityLeft time.Duration

	mu            sync.Mutex
	live          string   // the refresh token Patreon honours
	issued        []string // every token it has handed out or honoured
	refreshes     []string // the refresh tokens it was asked to spend
	identityCalls int
	memberCalls   int
	inUse         int // most database connections held while it was asked
	rotations     int
}

// newPatreonStub starts a stub that knows user as a patron of a LEGACY tier,
// whose refresh token is refresh-0.
func newPatreonStub(t *testing.T, db *userstate.Client, user *pledge.User) *patreonStub {
	t.Helper()
	p := &patreonStub{
		db:         db,
		email:      user.Email,
		name:       user.FullName,
		verified:   user.EmailVerified,
		membership: true,
		title:      "LEGACY",
		live:       "refresh-0",
		issued:     []string{"refresh-0"},
	}
	p.server = httptest.NewServer(p)
	t.Cleanup(p.server.Close)
	return p
}

func (p *patreonStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	held := p.db.DB().Stats().InUse
	if held > p.inUse {
		p.inUse = held
	}
	p.mu.Unlock()

	switch {
	case r.URL.Path == "/api/oauth2/token":
		p.serveToken(w, r)
	case r.URL.Path == "/api/oauth2/v2/identity":
		p.serveIdentity(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/oauth2/v2/members/"):
		p.serveMember(w)
	default:
		http.NotFound(w, r)
	}
}

// reply writes a canned answer.
func reply(w http.ResponseWriter, a stubAnswer) {
	w.WriteHeader(a.code)
	w.Write([]byte(a.body))
}

func (p *patreonStub) serveToken(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	presented := r.PostForm.Get("refresh_token")
	p.mu.Lock()
	p.refreshes = append(p.refreshes, presented)
	canned, before := p.token, p.beforeToken
	p.mu.Unlock()

	if before != nil {
		before()
	}
	// A reader that gave up on the answer did not get the new token
	if r.Context().Err() != nil {
		return
	}
	if canned != nil {
		reply(w, *canned)
		return
	}

	p.mu.Lock()
	if presented != p.live {
		p.mu.Unlock()
		reply(w, stubAnswer{http.StatusUnauthorized, `{"error":"invalid_grant"}`})
		return
	}
	p.rotations++
	access := fmt.Sprintf("access-%d", p.rotations)
	p.live = fmt.Sprintf("refresh-%d", p.rotations)
	p.issued = append(p.issued, access, p.live)
	body := fmt.Sprintf(`{"access_token":%q,"refresh_token":%q,"expires_in":100,"scope":"identity","token_type":"Bearer"}`, access, p.live)
	p.mu.Unlock()
	reply(w, stubAnswer{http.StatusOK, body})
}

func (p *patreonStub) serveIdentity(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.identityCalls++
	canned := p.identity
	p.mu.Unlock()
	if canned != nil {
		reply(w, *canned)
		return
	}

	var discord any
	if p.discord != "" {
		discord = map[string]string{"user_id": p.discord}
	}
	memberships := []map[string]string{}
	if p.membership {
		memberships = append(memberships, map[string]string{"id": "m1", "type": "member"})
	}
	body, err := json.Marshal(map[string]any{"data": map[string]any{
		"id": "u1",
		"attributes": map[string]any{
			"email":             p.email,
			"is_email_verified": p.verified,
			"full_name":         p.name,
			"social_connections": map[string]any{
				"discord": discord,
			},
		},
		"relationships": map[string]any{"memberships": map[string]any{"data": memberships}},
	}})
	if err != nil {
		panic(err)
	}
	reply(w, stubAnswer{http.StatusOK, string(body)})
}

func (p *patreonStub) serveMember(w http.ResponseWriter) {
	p.mu.Lock()
	p.memberCalls++
	canned := p.member
	p.mu.Unlock()
	if canned != nil {
		reply(w, *canned)
		return
	}
	if p.title == "" {
		reply(w, stubAnswer{http.StatusOK, `{"data":{"relationships":{"currently_entitled_tiers":{"data":[]}}}}`})
		return
	}
	body := fmt.Sprintf(`{"data":{"relationships":{"currently_entitled_tiers":{"data":[{"id":"t1","type":"tier"}]}}},"included":[{"id":"t1","type":"tier","attributes":{"title":%q}}]}`, p.title)
	reply(w, stubAnswer{http.StatusOK, body})
}

// viaStub sends every request to the stub, whatever address it names.
type viaStub struct {
	stub *patreonStub
}

func (v viaStub) RoundTrip(req *http.Request) (*http.Response, error) {
	target, err := url.Parse(v.stub.server.URL)
	if err != nil {
		return nil, err
	}
	deadline, _ := req.Context().Deadline()
	v.stub.mu.Lock()
	timeOut := false
	switch {
	case strings.Contains(req.URL.Path, "/token"):
		v.stub.tokenLeft = time.Until(deadline)
	case strings.Contains(req.URL.Path, "/identity"):
		v.stub.identityLeft = time.Until(deadline)
		timeOut = v.stub.timeOutIdentity
	}
	v.stub.mu.Unlock()
	if timeOut {
		return nil, context.DeadlineExceeded
	}
	req = req.Clone(req.Context())
	req.URL.Scheme = target.Scheme
	req.URL.Host = target.Host
	return v.stub.server.Client().Transport.RoundTrip(req)
}

// reach is req with a context whose Patreon calls go to the stub.
func (p *patreonStub) reach(req *http.Request) *http.Request {
	client := &http.Client{Transport: viaStub{p}}
	return req.WithContext(context.WithValue(req.Context(), oauth2.HTTPClient, client))
}

// calls is how many refreshes the stub was asked for.
func (p *patreonStub) calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.refreshes)
}

// liveToken is the refresh token the stub honours now.
func (p *patreonStub) liveToken() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.live
}

// spend makes token the only refresh token the stub honours, as another
// device's refresh would have.
func (p *patreonStub) spend(token string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.live = token
	p.issued = append(p.issued, token)
}

// renewalRig is a reader, a stub Patreon and the signing wrapper they meet in.
type renewalRig struct {
	t      *testing.T
	site   *site
	db     *userstate.Client
	stub   *patreonStub
	user   *pledge.User
	hash   string
	logged *strings.Builder
}

// day is a day, for ages and cookie lifetimes.
const day = 24 * time.Hour

// renewalBlock is the block the renewal tests run under unless they say.
var renewalBlock = infrastructure.PatreonRenewal{AfterDays: 8, GraceDays: 3, ClearOnNegative: true}

// newRenewalRig has signatures checked, the renewal on under block, a
// database to keep sessions in, and a stub Patreon that knows a new reader.
func newRenewalRig(t *testing.T, block infrastructure.PatreonRenewal) *renewalRig {
	t.Helper()
	signingEnabled(t, true)
	db := testUserStateDB(t)
	logged := captureAdminLog(t)
	renewalConfig(t, block, "client-id")
	savedLimiter := UserRateLimiter
	t.Cleanup(func() { UserRateLimiter = savedLimiter })
	UserRateLimiter = ratelimit.NewLimiter(1000, 1000)
	forgetRests(t)

	// The reader's rows are cleared by a client of its own, since a test may
	// close the one the site uses.
	user := sessionReader(t, openUserStateClient(t), "renew")
	return &renewalRig{
		t:      t,
		site:   testSite,
		db:     db,
		stub:   newPatreonStub(t, db, user),
		user:   user,
		hash:   userstate.HashEmail(user.Email),
		logged: logged,
	}
}

// session gives the reader another device: a session row holding token, the
// one Patreon honours when it is empty. It returns the session id.
func (rig *renewalRig) session(token string) string {
	rig.t.Helper()
	if token == "" {
		token = rig.stub.liveToken()
	}
	id, err := rig.db.CreatePatreonSession(rig.t.Context(), loginOf(rig.user, token), 0, 90*day)
	if err != nil {
		rig.t.Fatalf("CreatePatreonSession: %v", err)
	}
	return id
}

// sig is the reader's signature at tier, age days old: a login mints it
// DefaultSignatureDuration long.
func (rig *renewalRig) sig(tier string, age time.Duration) string {
	return sign(tier, rig.user, nil, DefaultSignatureDuration-age)
}

// request is a browser's request on mtgban.com holding cookies, whose Patreon
// calls go to the stub.
func (rig *renewalRig) request(method, target string, cookies ...*http.Cookie) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.Host = "mtgban.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return rig.stub.reach(req)
}

// form is a form posted from this site's own page, holding cookies.
func (rig *renewalRig) form(target string, fields url.Values, cookies ...*http.Cookie) *http.Request {
	req := rig.request(http.MethodPost, target, cookies...)
	req.Body = io.NopCloser(strings.NewReader(fields.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	return req
}

// browser is the cookies a reader's browser holds: a signature and a
// session, either left out when empty.
func browser(sig, session string) []*http.Cookie {
	var out []*http.Cookie
	if sig != "" {
		out = append(out, &http.Cookie{Name: signatureCookie, Value: sig})
	}
	if session != "" {
		out = append(out, &http.Cookie{Name: sessionCookie, Value: session})
	}
	return out
}

// served is what a handler behind the signing wrapper saw, and what the
// wrapper answered.
type served struct {
	rec     *httptest.ResponseRecorder
	reached bool
	sig     string // the signature the handler read
}

// expires is when the signature the handler read runs out.
func (s *served) expires() time.Time {
	return time.Unix(parseExpires(s.sig), 0)
}

func parseExpires(sig string) int64 {
	n, _ := strconv.ParseInt(GetParamFromSig(sig, "Expires"), 10, 64)
	return n
}

// serve runs req through the signing wrapper of a page, or of a /data/ route
// when script is set, in front of a handler that notes what it read.
func (rig *renewalRig) serve(req *http.Request, script bool) *served {
	rig.t.Helper()
	got := &served{rec: httptest.NewRecorder()}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.reached = true
		got.sig = verifiedSignature(r)
	})
	signing(rig.site, inner, script).ServeHTTP(got.rec, req)
	return got
}

// page is serve for a GET of a page that grants nothing special.
func (rig *renewalRig) page(cookies ...*http.Cookie) *served {
	rig.t.Helper()
	return rig.serve(rig.request(http.MethodGet, "/limited", cookies...), false)
}

// rows is the reader's session rows.
func (rig *renewalRig) rows() []sessionRow {
	rig.t.Helper()
	return sessionRowsOf(rig.t, rig.db, rig.hash)
}

// restingFor is how long, in seconds, a session waits before it may renew.
func (rig *renewalRig) restingFor(id string) float64 {
	rig.t.Helper()
	var wait float64
	err := rig.db.DB().QueryRowContext(rig.t.Context(),
		`SELECT extract(epoch FROM renew_after - now()) FROM patreon_sessions WHERE session_id = $1`, id).Scan(&wait)
	if err != nil {
		rig.t.Fatalf("reading session %s: %v", id, err)
	}
	return wait
}

// wantUntouched fails unless the request was served as it came: the handler
// read old and the response set no cookie at all.
func (rig *renewalRig) wantUntouched(got *served, old string) {
	rig.t.Helper()
	if !got.reached || got.sig != old {
		rig.t.Errorf("handler reached %v and read a signature that is old: %v, want it served on the old one", got.reached, got.sig == old)
	}
	cookies := got.rec.Header().Values("Set-Cookie")
	if len(cookies) != 0 {
		rig.t.Errorf("Set-Cookie %q, want none", cookies)
	}
}

// wantSessionDropped fails unless the request was served on old and the
// response cleared the session cookie, as a login sets it, and set nothing
// else.
func (rig *renewalRig) wantSessionDropped(got *served, req *http.Request, old string) {
	rig.t.Helper()
	if !got.reached || got.sig != old {
		rig.t.Errorf("handler reached %v and read the old signature: %v", got.reached, got.sig == old)
	}
	cleared := setCookies(got.rec)[sessionCookie]
	want := sessionCookieFor(req, "", -1)
	if len(got.rec.Result().Cookies()) != 1 || cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" ||
		cleared.Domain != want.Domain || cleared.Path != want.Path || !cleared.HttpOnly || !cleared.Secure || cleared.SameSite != want.SameSite {
		rig.t.Errorf("Set-Cookie %q, want the session cookie cleared and nothing else", got.rec.Header().Values("Set-Cookie"))
	}
}

// wantRenewed fails unless the request was served on a new signature, which
// the response set beside the session cookie, with the attributes a login
// gives them. It returns the new signature.
func (rig *renewalRig) wantRenewed(got *served, old, session string) string {
	rig.t.Helper()
	set := setCookies(got.rec)
	if len(got.rec.Result().Cookies()) != 2 || set[signatureCookie] == nil || set[sessionCookie] == nil {
		rig.t.Fatalf("Set-Cookie %q, want %s and %s", got.rec.Header().Values("Set-Cookie"), signatureCookie, sessionCookie)
	}
	fresh := set[signatureCookie]
	if !fresh.HttpOnly || !fresh.Secure || fresh.SameSite != http.SameSiteLaxMode || fresh.Path != "/" || fresh.Domain != "mtgban.com" {
		rig.t.Errorf("signature cookie %+v, want HttpOnly Secure Lax on mtgban.com at /", fresh)
	}
	left := time.Until(fresh.Expires)
	if left < 31*day-time.Minute || left > 31*day+time.Minute {
		rig.t.Errorf("signature cookie lasts %v, want 31 days", left)
	}
	_, valid := signatureIsValid(fresh.Value)
	if !valid || fresh.Value == old {
		rig.t.Errorf("signature cookie valid %v, unchanged %v; want a new valid one", valid, fresh.Value == old)
	}
	kept := set[sessionCookie]
	if kept.Value != session || kept.MaxAge != int(31*day/time.Second) || !kept.HttpOnly || !kept.Secure || kept.SameSite != http.SameSiteLaxMode || kept.Path != "/" || kept.Domain != "mtgban.com" {
		rig.t.Errorf("session cookie %+v, want the same id for 31 days with the login's attributes", kept)
	}
	if !got.reached || got.sig != fresh.Value {
		rig.t.Errorf("handler reached %v and read the new signature: %v", got.reached, got.sig == fresh.Value)
	}
	if got.expires().Sub(time.Now().Add(DefaultSignatureDuration)).Abs() > time.Minute {
		rig.t.Errorf("handler saw a signature running out %v, want about %v from now", got.expires(), DefaultSignatureDuration)
	}
	return fresh.Value
}

// wantNoTokens fails if the admin log holds any token the stub handed out or
// honoured.
func (rig *renewalRig) wantNoTokens() {
	rig.t.Helper()
	rig.stub.mu.Lock()
	issued := slices.Clone(rig.stub.issued)
	rig.stub.mu.Unlock()
	for _, token := range issued {
		if strings.Contains(rig.logged.String(), token) {
			rig.t.Errorf("admin log %q holds the token %q", rig.logged.String(), token)
		}
	}
}

// tampered is sig with the tier edited and the signature left as it was:
// it decodes, names the same reader, and does not check out.
func tampered(sig string) string {
	values := parseSig(sig)
	values.Set("UserTier", "Vintage")
	return base64.StdEncoding.EncodeToString([]byte(values.Encode()))
}

// installAccess serves the access table and grant list given as JSON for the
// test.
func installAccess(t *testing.T, table, grants string) {
	t.Helper()
	saved := Access
	t.Cleanup(func() { Access = saved })
	files := map[string]string{"acl": table, "grants": grants}
	Access = access.New(access.Hooks{
		Open: func(_ context.Context, path string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(files[path])), nil
		},
	})
	err := Access.Load(context.Background(), access.Sources{TablePath: "acl", GrantsPath: "grants"})
	if err != nil {
		t.Fatal(err)
	}
}

// forgetRests gives the test a process that has seen no session refuse a
// lease, as another site or a restart would be, and puts back the one it
// found.
func forgetRests(t *testing.T) {
	t.Helper()
	saved := restingSessions
	t.Cleanup(func() { restingSessions = saved })
	restingSessions = newSessionRests()
}

// aSecondAgo is when the tests poke a reader. The poke set rounds a poke up to
// the second, so a signature minted in the poke's own second reads as issued
// before it and renews once more; a poke a second back leaves the renewal it
// asks for alone, as one that lands a second or more later does on the site.
func aSecondAgo() time.Time {
	return time.Now().Add(-time.Second)
}

// freshPokes gives the test a poke set of its own, and puts back the one it
// found.
func freshPokes(t *testing.T) *poke.Set {
	t.Helper()
	saved := Pokes
	t.Cleanup(func() { Pokes = saved })
	Pokes = poke.New()
	return Pokes
}

// A signature old enough, in the cookie beside its session, is renewed in the
// request that finds it: the response sets the new signature and the same
// session for another 31 days, the sessions hold the token Patreon rotated
// to, and the handler already reads the new signature. The new signature has
// the keys a login's has, and no database connection is held while Patreon is
// asked.
func TestSigningRenewsADueSignature(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	other := rig.session("")
	old := rig.sig("Legacy", 9*day)

	got := rig.page(browser(old, session)...)
	fresh := rig.wantRenewed(got, old, session)

	values := parseSig(fresh)
	if values.Get("UserEmail") != rig.user.Email || values.Get("UserTier") != "Legacy" || values.Get("UserName") != rig.user.FullName {
		t.Errorf("renewed signature names %q %q %q, want the reader's own", values.Get("UserEmail"), values.Get("UserTier"), values.Get("UserName"))
	}
	login := parseSig(sign("Legacy", rig.user, nil, DefaultSignatureDuration))
	if !slices.Equal(slices.Sorted(maps.Keys(values)), slices.Sorted(maps.Keys(login))) {
		t.Errorf("renewed signature has keys %v, a login's has %v", slices.Sorted(maps.Keys(values)), slices.Sorted(maps.Keys(login)))
	}

	rotated := rig.stub.liveToken()
	if rotated == "refresh-0" || rig.stub.calls() != 1 {
		t.Errorf("Patreon honours %q after %d refreshes, want a rotated token after one", rotated, rig.stub.calls())
	}
	rows := rig.rows()
	if len(rows) != 2 || rows[0].token != rotated || rows[1].token != rotated {
		t.Errorf("rows %+v, want both holding %q", rows, rotated)
	}
	if rig.restingFor(other) > 0 {
		t.Error("a renewed session is still resting")
	}
	if rig.stub.inUse != 0 {
		t.Errorf("%d database connections were held while Patreon was asked", rig.stub.inUse)
	}
	if !strings.Contains(rig.logged.String(), "verdict=entitled tier=Legacy->Legacy err=<nil>") {
		t.Errorf("admin log %q does not tell the renewal", rig.logged.String())
	}
	rig.wantNoTokens()
}

// A renewal gives the tier Patreon reports now, higher or lower.
func TestSigningRenewalFollowsThePledge(t *testing.T) {
	for _, tc := range []struct{ name, before, title, want string }{
		{"up", "Pioneer", "VINTAGE", "Vintage"},
		{"down", "Vintage", "PIONEER", "Pioneer"},
		{"same", "Legacy", "LEGACY (Early Adopters)", "Legacy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			rig.stub.title = tc.title
			session := rig.session("")
			old := rig.sig(tc.before, 9*day)

			got := rig.page(browser(old, session)...)
			fresh := rig.wantRenewed(got, old, session)
			tier := GetParamFromSig(fresh, "UserTier")
			if tier != tc.want || GetParamFromSig(got.sig, "UserTier") != tc.want {
				t.Errorf("renewed tier %q, want %q", tier, tc.want)
			}
		})
	}
}

// An edit to the access table reaches a reader at their next renewal.
func TestSigningRenewalReadsTheCurrentAccessTable(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	installAccess(t, `{"Legacy":{"Search":{}}}`, `[]`)
	old := rig.sig("Legacy", 9*day)
	installAccess(t, `{"Legacy":{"Search":{},"Upload":{}}}`, `[]`)
	session := rig.session("")

	fresh := rig.wantRenewed(rig.page(browser(old, session)...), old, session)
	if GetParamFromSig(old, "Upload") != "" || GetParamFromSig(fresh, "Upload") != "true" {
		t.Errorf("Upload was %q before and %q after, want it granted by the renewal", GetParamFromSig(old, "Upload"), GetParamFromSig(fresh, "Upload"))
	}
}

// A grant decides the tier before Patreon's membership answer, so a reader
// with a grant and no pledge renews; take the grant away and the pledge
// decides, or nothing does.
func TestSigningRenewalGrantBeforePledge(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	rig.stub.membership = false
	grant := fmt.Sprintf(`[{"email":%q,"name":"Granted","category":"friend","tier":"Vintage"}]`, rig.user.Email)
	installAccess(t, `{}`, grant)
	session := rig.session("")

	old := rig.sig("Vintage", 9*day)
	fresh := rig.wantRenewed(rig.page(browser(old, session)...), old, session)
	tier := GetParamFromSig(fresh, "UserTier")
	if tier != "Vintage" || rig.stub.memberCalls != 0 {
		t.Errorf("a grant renewed to %q after %d membership calls, want Vintage with none", tier, rig.stub.memberCalls)
	}

	installAccess(t, `{}`, `[]`)
	rig.stub.membership = true
	old = rig.sig("Vintage", 10*day)
	fresh = rig.wantRenewed(rig.page(browser(old, session)...), old, session)
	tier = GetParamFromSig(fresh, "UserTier")
	if tier != "Legacy" {
		t.Errorf("without the grant the renewal gave %q, want the pledge's Legacy", tier)
	}

	rig.stub.membership = false
	old = rig.sig("Legacy", 9*day)
	got := rig.page(browser(old, session)...)
	if got.reached || !strings.Contains(got.rec.Body.String(), html.EscapeString(ErrMsgExpired)) {
		t.Errorf("a reader with neither grant nor pledge reached %v, want the logged-out page", got.reached)
	}
}

// A reader whose email changed on Patreon is signed under the new one, and
// every session follows, so the next renewal finds them there.
func TestSigningRenewalFollowsAChangedEmail(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	rig.stub.email = fmt.Sprintf("moved-%d@example.com", time.Now().UnixNano())
	newHash := userstate.HashEmail(rig.stub.email)
	t.Cleanup(func() {
		// t.Context() is already canceled when a cleanup runs
		_, err := rig.db.DeletePatreonSessions(context.Background(), newHash)
		if err != nil {
			t.Error(err)
		}
	})
	session := rig.session("")
	other := rig.session("")
	old := rig.sig("Legacy", 9*day)

	fresh := rig.wantRenewed(rig.page(browser(old, session)...), old, session)
	email := GetParamFromSig(fresh, "UserEmail")
	if email != rig.stub.email {
		t.Errorf("renewed signature names %q, want %q", email, rig.stub.email)
	}
	if len(rig.rows()) != 0 {
		t.Errorf("rows %+v are still under the old email", rig.rows())
	}
	moved := sessionRowsOf(t, rig.db, newHash)
	if len(moved) != 2 || moved[0].token != rig.stub.liveToken() || moved[1].token != rig.stub.liveToken() {
		t.Errorf("rows %+v under the new email, want both with the rotated token", moved)
	}
	if !strings.Contains(rig.logged.String(), fmt.Sprintf("email changed from %q to %q", rig.user.Email, rig.stub.email)) {
		t.Errorf("admin log %q does not say the email changed", rig.logged.String())
	}

	// The other device finds its session under the new email, and renews
	rig.user.Email = rig.stub.email
	rig.hash = newHash
	again := rig.sig("Legacy", 9*day)
	rig.wantRenewed(rig.page(browser(again, other)...), again, other)
	if rig.stub.calls() != 2 {
		t.Errorf("%d refreshes, want one per renewal", rig.stub.calls())
	}
}

// An email Patreon has not confirmed is flagged in the renewed signature, as
// a login flags it.
func TestSigningRenewalFlagsAnUnconfirmedEmail(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	rig.stub.verified = false
	session := rig.session("")
	old := rig.sig("Legacy", 9*day)

	fresh := rig.wantRenewed(rig.page(browser(old, session)...), old, session)
	if GetParamFromSig(fresh, "UserEmailUnverified") != "true" {
		t.Error("the renewed signature does not flag the unconfirmed email")
	}
}

// A renewal records what Patreon says about the reader for alerts the way a
// login does: the tier, or none for a grant, and the Discord account.
func TestSigningRenewalRecordsTheAlertContact(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	store, err := alerts.New(rig.db.DB())
	if err != nil {
		t.Fatal(err)
	}
	s := newSite()
	s.alerts.SetStore(store)
	rig.site = s
	t.Cleanup(func() {
		_, err := rig.db.DB().Exec(`DELETE FROM alert_contacts WHERE user_hash = $1`, rig.hash)
		if err != nil {
			t.Error(err)
		}
	})
	rig.stub.discord = "123456789012345678"
	session := rig.session("")

	old := rig.sig("Legacy", 9*day)
	rig.wantRenewed(rig.page(browser(old, session)...), old, session)
	contact, found, err := store.Contact(t.Context(), rig.hash)
	if err != nil || !found || contact.Tier != "Legacy" || contact.DiscordUserID != "123456789012345678" {
		t.Errorf("contact %+v (found %v, err %v), want the Legacy tier and the Discord account", contact, found, err)
	}

	installAccess(t, `{}`, fmt.Sprintf(`[{"email":%q,"name":"Granted","category":"friend","tier":"Vintage"}]`, rig.user.Email))
	rig.stub.discord = ""
	old = rig.sig("Vintage", 9*day)
	rig.wantRenewed(rig.page(browser(old, session)...), old, session)
	contact, _, err = store.Contact(t.Context(), rig.hash)
	if err != nil || contact.Tier != "" || contact.DiscordUserID != "" {
		t.Errorf("contact %+v (err %v) after a grant renewal, want no tier and no Discord account", contact, err)
	}
}

// When nothing is pledged and clear_on_negative is on, the reader is logged
// out: this browser's session is deleted and every cookie of the login is
// cleared, with the login button shown and the handler not reached. The other
// devices keep a live token, to find out for themselves.
func TestSigningRenewalLogsOutAReaderWhoPledgesNothing(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	rig.stub.title = ""
	here := rig.session("")
	elsewhere := rig.session("")
	old := rig.sig("Legacy", 9*day)

	req := rig.request(http.MethodGet, "/limited", browser(old, here)...)
	got := rig.serve(req, false)
	body := got.rec.Body.String()
	if got.reached || !strings.Contains(body, html.EscapeString(ErrMsgExpired)) || !strings.Contains(body, "Log in") || strings.Contains(body, "Logout") {
		t.Errorf("reached %v, page offers the logged-out message and the login: %v", got.reached, strings.Contains(body, html.EscapeString(ErrMsgExpired)))
	}
	checkLogoutClears(t, got.rec, map[string]*http.Cookie{
		signatureCookie: signatureCookieFor(req, "x", time.Now()),
		sessionCookie:   sessionCookieFor(req, "x", 1),
	})
	rows := rig.rows()
	if len(rows) != 1 || rows[0].id != elsewhere || rows[0].token != rig.stub.liveToken() {
		t.Errorf("rows %+v, want only the other device's, with the rotated token", rows)
	}
	if !strings.Contains(rig.logged.String(), "verdict=not entitled") {
		t.Errorf("admin log %q does not tell the verdict", rig.logged.String())
	}
	rig.wantNoTokens()
}

// Without clear_on_negative the same answer changes nothing: the signature
// stays, the sessions rest an hour, and the token Patreon rotated to is kept.
func TestSigningRenewalWithoutClearOnNegativeKeepsTheReader(t *testing.T) {
	rig := newRenewalRig(t, infrastructure.PatreonRenewal{AfterDays: 8, GraceDays: 3})
	rig.stub.title = ""
	session := rig.session("")
	old := rig.sig("Legacy", 9*day)

	rig.wantUntouched(rig.page(browser(old, session)...), old)
	rows := rig.rows()
	if len(rows) != 1 || rows[0].token != rig.stub.liveToken() || rig.restingFor(session) < 59*60 {
		t.Errorf("rows %+v resting %.0fs, want the rotated token and an hour", rows, rig.restingFor(session))
	}
	if !strings.Contains(rig.logged.String(), "verdict=not entitled") {
		t.Errorf("admin log %q does not tell the verdict", rig.logged.String())
	}

	// The hour is the backoff: asking again costs Patreon nothing
	rig.wantUntouched(rig.page(browser(old, session)...), old)
	if rig.stub.calls() != 1 {
		t.Errorf("%d refreshes inside the backoff, want 1", rig.stub.calls())
	}
}

// Whatever goes wrong with Patreon's answer, short of a refresh token it
// refuses for good, the reader keeps their signature and their sessions,
// nothing is set or cleared, and the sessions rest an hour: one wait per
// outage, not per request. A refresh that went through before the answer
// failed leaves the rotated token in the sessions, never a dead one.
func TestSigningRenewalNeverActsOnAnAnswerThatSettlesNothing(t *testing.T) {
	const wrongTier = `{"data":{"relationships":{"currently_entitled_tiers":{"data":[{"id":"t1","type":"tier"}]}}}}`
	for _, tc := range []struct {
		name                    string
		token, identity, member *stubAnswer
		title                   string
		closed                  bool
		slowIdentity            bool
	}{
		{name: "refresh 500", token: &stubAnswer{500, `{"errors":[{"title":"boom"}]}`}},
		{name: "refresh 429", token: &stubAnswer{429, `{"errors":[{"code_name":"RequestThrottled"}]}`}},
		{name: "refresh 502 from the edge", token: &stubAnswer{502, `<html>Bad Gateway</html>`}},
		{name: "refresh unreadable", token: &stubAnswer{200, `{"access_token": "cut`}},
		{name: "refresh without an access token", token: &stubAnswer{200, `{"access_token":"","refresh_token":"r","token_type":"Bearer"}`}},
		{name: "refresh without a refresh token", token: &stubAnswer{200, `{"access_token":"a","token_type":"Bearer"}`}},
		{name: "refresh refused for another reason", token: &stubAnswer{401, `{"error":"invalid_client"}`}},
		{name: "refresh unreachable", closed: true},
		{name: "identity too slow", slowIdentity: true},
		{name: "identity 401", identity: &stubAnswer{401, `{"errors":[{"title":"Unauthorized"}]}`}},
		{name: "identity 403", identity: &stubAnswer{403, `{}`}},
		{name: "identity 500", identity: &stubAnswer{500, ``}},
		{name: "identity with an errors array", identity: &stubAnswer{200, `{"errors":[{"title":"Unauthorized"}]}`}},
		{name: "identity unreadable", identity: &stubAnswer{200, `<html>`}},
		{name: "membership 404", member: &stubAnswer{404, `{"errors":[{"title":"Not Found"}]}`}},
		{name: "membership 403", member: &stubAnswer{403, `{}`}},
		{name: "membership 429", member: &stubAnswer{429, `{}`}},
		{name: "membership with an errors array", member: &stubAnswer{200, `{"errors":[{"title":"x","code_name":"y"}]}`}},
		{name: "membership unreadable", member: &stubAnswer{200, `{"data":`}},
		{name: "a tier with no title", member: &stubAnswer{200, wrongTier}},
		{name: "a tier title the site does not know", title: "SOMETHING NEW"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			rig.stub.token, rig.stub.identity, rig.stub.member = tc.token, tc.identity, tc.member
			if tc.title != "" {
				rig.stub.title = tc.title
			}
			rig.stub.timeOutIdentity = tc.slowIdentity
			session := rig.session("")
			elsewhere := rig.session("")
			old := rig.sig("Legacy", 9*day)
			if tc.closed {
				rig.stub.server.Close()
			}

			rig.wantUntouched(rig.page(browser(old, session)...), old)
			rows := rig.rows()
			if len(rows) != 2 {
				t.Fatalf("rows %+v, want both kept", rows)
			}
			for _, row := range rows {
				if row.token != rig.stub.liveToken() {
					t.Errorf("session %s holds %q, but Patreon honours %q", row.id, row.token, rig.stub.liveToken())
				}
			}
			wait := rig.restingFor(elsewhere)
			if wait < 59*60 || wait > 61*60 {
				t.Errorf("sessions rest %.0fs, want an hour", wait)
			}
			if !strings.Contains(rig.logged.String(), "verdict=unknown") {
				t.Errorf("admin log %q does not tell the verdict", rig.logged.String())
			}
			rig.wantNoTokens()

			// Inside the hour, asking again costs Patreon nothing
			before := rig.stub.calls()
			rig.wantUntouched(rig.page(browser(old, session)...), old)
			after := rig.stub.calls()
			if after != before {
				t.Errorf("%d refreshes inside the backoff, want %d", after, before)
			}
		})
	}
}

// A refresh token Patreon refuses for good is dead for every device, so every
// session of the email goes and the browser's session cookie is cleared; the
// signature stays, and the reader is served as before.
func TestSigningRenewalDropsSessionsWhoseTokenIsDead(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
	}{
		{"as Patreon answers it", http.StatusUnauthorized},
		{"as the OAuth standard has it", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			here := rig.session("")
			rig.session("")
			rig.stub.token = &stubAnswer{tc.code, `{"error":"invalid_grant"}`}
			old := rig.sig("Legacy", 9*day)

			req := rig.request(http.MethodGet, "/limited", browser(old, here)...)
			got := rig.serve(req, false)
			if !got.reached || got.sig != old {
				t.Errorf("handler reached %v and read the old signature: %v", got.reached, got.sig == old)
			}
			set := setCookies(got.rec)
			cleared := set[sessionCookie]
			want := sessionCookieFor(req, "", -1)
			if len(got.rec.Result().Cookies()) != 1 || cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" ||
				cleared.Domain != want.Domain || cleared.Path != want.Path || !cleared.HttpOnly || !cleared.Secure || cleared.SameSite != want.SameSite {
				t.Errorf("Set-Cookie %q, want the session cookie cleared and nothing else", got.rec.Header().Values("Set-Cookie"))
			}
			rows := rig.rows()
			if len(rows) != 0 {
				t.Errorf("rows %+v, want every session of the email gone", rows)
			}
			if !strings.Contains(rig.logged.String(), "verdict=invalid_grant") {
				t.Errorf("admin log %q does not tell the verdict", rig.logged.String())
			}

			// The browser dropped its session cookie, and the signature
			// carries on to its own end
			rig.wantUntouched(rig.page(browser(old, "")...), old)
			if rig.stub.calls() != 1 {
				t.Errorf("%d refreshes, want the one that found the token dead", rig.stub.calls())
			}
		})
	}
}

// A token another device already spent is dead the same way.
func TestSigningRenewalWithATokenAnotherDeviceSpent(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	rig.stub.spend("refresh-elsewhere")
	old := rig.sig("Legacy", 9*day)

	got := rig.page(browser(old, session)...)
	if !got.reached || got.sig != old || len(got.rec.Result().Cookies()) != 1 {
		t.Errorf("reached %v, Set-Cookie %q; want the old signature and the session cleared", got.reached, got.rec.Header().Values("Set-Cookie"))
	}
	rows := rig.rows()
	if len(rows) != 0 {
		t.Errorf("rows %+v, want none", rows)
	}
}

// A signature that ran out within grace_days is renewed from its cookie and
// session, and the reader never sees the expiry.
func TestSigningRenewsASignatureThatRanOutWithinGrace(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	old := rig.sig("Legacy", 11*day+2*time.Hour)

	got := rig.page(browser(old, session)...)
	rig.wantRenewed(got, old, session)

	// So does a script's fetch
	again := rig.sig("Legacy", 11*day+3*time.Hour)
	data := rig.serve(rig.request(http.MethodGet, "/data/prices/x", browser(again, session)...), true)
	rig.wantRenewed(data, again, session)
}

// Where grace cannot renew, the reader meets the page they would have met
// without it: the plain logged-out page, with nothing set or cleared, and no
// call to Patreon unless a renewal was possible.
func TestSigningGraceLeavesTodaysBehaviourWhereItCannotRenew(t *testing.T) {
	loggedOut := func(got *served) bool {
		body := got.rec.Body.String()
		return !got.reached && strings.Contains(body, html.EscapeString(ErrMsg)) && !strings.Contains(body, html.EscapeString(ErrMsgExpired)) && len(got.rec.Header().Values("Set-Cookie")) == 0
	}
	expired := 11*day + time.Hour

	t.Run("Patreon gives no answer", func(t *testing.T) {
		rig := newRenewalRig(t, renewalBlock)
		rig.stub.identity = &stubAnswer{500, ``}
		session := rig.session("")
		got := rig.page(browser(rig.sig("Legacy", expired), session)...)
		if !loggedOut(got) || rig.restingFor(session) < 59*60 {
			t.Errorf("reached %v, today's page %v, resting %.0fs; want today's page and an hour's rest", got.reached, loggedOut(got), rig.restingFor(session))
		}
	})
	t.Run("no session cookie", func(t *testing.T) {
		rig := newRenewalRig(t, renewalBlock)
		rig.session("")
		got := rig.page(browser(rig.sig("Legacy", expired), "")...)
		if !loggedOut(got) || rig.stub.calls() != 0 {
			t.Errorf("today's page %v after %d refreshes, want it with none", loggedOut(got), rig.stub.calls())
		}
	})
	t.Run("past grace_days", func(t *testing.T) {
		rig := newRenewalRig(t, renewalBlock)
		session := rig.session("")
		got := rig.page(browser(rig.sig("Legacy", 14*day+time.Hour), session)...)
		if !loggedOut(got) || rig.stub.calls() != 0 {
			t.Errorf("today's page %v after %d refreshes, want it with none", loggedOut(got), rig.stub.calls())
		}
	})
	t.Run("no signature cookie", func(t *testing.T) {
		rig := newRenewalRig(t, renewalBlock)
		session := rig.session("")
		got := rig.page(browser("", session)...)
		if !loggedOut(got) || rig.stub.calls() != 0 {
			t.Errorf("today's page %v after %d refreshes, want it with none", loggedOut(got), rig.stub.calls())
		}
	})
	t.Run("grace_days 0", func(t *testing.T) {
		rig := newRenewalRig(t, infrastructure.PatreonRenewal{AfterDays: 8})
		session := rig.session("")
		got := rig.page(browser(rig.sig("Legacy", expired), session)...)
		if !loggedOut(got) || rig.stub.calls() != 0 {
			t.Errorf("today's page %v after %d refreshes, want it with none", loggedOut(got), rig.stub.calls())
		}
	})
	t.Run("a session past max_session_days", func(t *testing.T) {
		rig := newRenewalRig(t, renewalBlock)
		id, err := rig.db.CreatePatreonSession(t.Context(), loginOf(rig.user, "refresh-0"), 0, -time.Second)
		if err != nil {
			t.Fatal(err)
		}
		// The cookie of a session past its cap names nothing, and goes
		req := rig.request(http.MethodGet, "/limited", browser(rig.sig("Legacy", expired), id)...)
		got := rig.serve(req, false)
		cookies := got.rec.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != sessionCookie || cookies[0].MaxAge >= 0 {
			t.Errorf("Set-Cookie %q, want the session cookie cleared and nothing else", got.rec.Header().Values("Set-Cookie"))
		}
		got.rec.Header().Del("Set-Cookie")
		if !loggedOut(got) || rig.stub.calls() != 0 {
			t.Errorf("today's page %v after %d refreshes, want it with none", loggedOut(got), rig.stub.calls())
		}
	})
	t.Run("a POST", func(t *testing.T) {
		rig := newRenewalRig(t, renewalBlock)
		session := rig.session("")
		got := rig.serve(rig.request(http.MethodPost, "/upload", browser(rig.sig("Legacy", expired), session)...), false)
		if got.rec.Code != http.StatusMethodNotAllowed || got.reached || rig.stub.calls() != 0 {
			t.Errorf("status %d after %d refreshes, want 405 and none", got.rec.Code, rig.stub.calls())
		}
	})
	t.Run("a reader who pledges nothing is logged out", func(t *testing.T) {
		rig := newRenewalRig(t, renewalBlock)
		rig.stub.title = ""
		session := rig.session("")
		req := rig.request(http.MethodGet, "/limited", browser(rig.sig("Legacy", expired), session)...)
		got := rig.serve(req, false)
		if got.reached || !strings.Contains(got.rec.Body.String(), html.EscapeString(ErrMsgExpired)) {
			t.Errorf("reached %v, want the logged-out page", got.reached)
		}
		checkLogoutClears(t, got.rec, map[string]*http.Cookie{
			signatureCookie: signatureCookieFor(req, "x", time.Now()),
			sessionCookie:   sessionCookieFor(req, "x", 1),
		})
		rows := rig.rows()
		if len(rows) != 0 {
			t.Errorf("rows %+v, want the session gone", rows)
		}
	})
}

// A signature that ran out is counted against the reader it names while
// grace is on, not against everyone else with an expired cookie.
func TestSigningGraceCountsAnExpiredSignatureByItsReader(t *testing.T) {
	for _, tc := range []struct {
		name           string
		block          infrastructure.PatreonRenewal
		anonymousSpent bool
	}{
		{"with grace_days", renewalBlock, false},
		{"without", infrastructure.PatreonRenewal{AfterDays: 8}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newRenewalRig(t, tc.block)
			UserRateLimiter = ratelimit.NewLimiter(1, 2)
			expired := browser(rig.sig("Legacy", 11*day+time.Hour), "")

			for range 2 {
				rig.page(expired...)
			}
			limited := func(got *served) bool { return strings.Contains(got.rec.Body.String(), "Too Many Requests") }
			anonymous := rig.page()
			if limited(anonymous) != tc.anonymousSpent {
				t.Errorf("a reader with no cookie was limited: %v, want %v", limited(anonymous), tc.anonymousSpent)
			}
			again := rig.page(expired...)
			if !limited(again) && !tc.anonymousSpent {
				t.Error("the reader with the expired signature was not limited by their own count")
			}
		})
	}
}

// unverifiedSignature still drops a signature that ran out, grace or not:
// the raw cookie is read in signing alone.
func TestUnverifiedSignatureStillDropsAnExpiredCookie(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	expired := rig.sig("Legacy", 11*day+time.Hour)
	got := unverifiedSignature(rig.request(http.MethodGet, "/limited", browser(expired, "x")...))
	if got != "" {
		t.Errorf("unverifiedSignature = %q for an expired cookie, want none", got)
	}
}

// What arrives as ?sig= never renews, expired or not, whatever session cookie
// comes with it: an invite link, or a reader's signature pasted into one.
func TestSigningNeverRenewsAQuerySignature(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	for name, age := range map[string]time.Duration{"due": 9 * day, "expired": 11*day + time.Hour} {
		sig := rig.sig("Legacy", age)
		got := rig.serve(rig.request(http.MethodGet, "/limited?sig="+url.QueryEscape(sig), browser("", session)...), false)
		set := setCookies(got.rec)
		if rig.stub.calls() != 0 {
			t.Errorf("%s: %d refreshes for a ?sig=, want none", name, rig.stub.calls())
		}
		if age < 11*day && (!got.reached || got.sig != sig || set[sessionCookie] != nil || set[signatureCookie] == nil || set[signatureCookie].Value != sig) {
			t.Errorf("%s: reached %v, Set-Cookie %q; want the signature kept as the cookie, as ever", name, got.reached, got.rec.Header().Values("Set-Cookie"))
		}
		if age > 11*day && (got.reached || !strings.Contains(got.rec.Body.String(), html.EscapeString(ErrMsgExpired))) {
			t.Errorf("%s: reached %v, want the logged-out page", name, got.reached)
		}
	}
	rows := rig.rows()
	if len(rows) != 1 || rows[0].token != "refresh-0" {
		t.Errorf("rows %+v, want the session untouched", rows)
	}
}

// An invite link names nobody: kept as the cookie, it grants its pages until
// its own end and is never renewed, even beside a session left by an earlier
// login, and it gets no grace.
func TestSigningInviteLinkIsNeverRenewed(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")

	// Two days left, which is the age a signature due for renewal has
	invite := sign("Legacy", nil, nil, 2*day)
	first := rig.serve(rig.request(http.MethodGet, "/limited?sig="+url.QueryEscape(invite)), false)
	kept := setCookies(first.rec)[signatureCookie]
	if !first.reached || kept == nil || kept.Value != invite || !kept.HttpOnly {
		t.Fatalf("reached %v, Set-Cookie %q; want the invite kept as an HttpOnly cookie", first.reached, first.rec.Header().Values("Set-Cookie"))
	}
	later := rig.page(browser(invite, session)...)
	rig.wantUntouched(later, invite)

	ended := sign("Legacy", nil, nil, -time.Hour)
	gone := rig.page(browser(ended, session)...)
	if gone.reached || !strings.Contains(gone.rec.Body.String(), html.EscapeString(ErrMsg)) || len(gone.rec.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("an ended invite reached %v, want the login page", gone.reached)
	}
	if rig.stub.calls() != 0 {
		t.Errorf("%d refreshes for an invite, want none", rig.stub.calls())
	}
}

// A signature that is not bound to the session beside it, by the email it
// names, the way it was written, or the session itself, never renews.
func TestSigningRenewalNeedsTheSessionToBeTheSignatures(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	stranger := sessionReader(t, rig.db, "stranger")
	due := rig.sig("Legacy", 9*day)

	for _, tc := range []struct {
		name    string
		sig     string
		session string
		refused bool
	}{
		{"another reader's signature", sign("Legacy", stranger, nil, DefaultSignatureDuration-9*day), session, false},
		{"no session cookie, the old shape of login", due, "", false},
		{"a signature that does not check out", tampered(due), session, true},
	} {
		got := rig.page(browser(tc.sig, tc.session)...)
		if rig.stub.calls() != 0 {
			t.Errorf("%s: %d refreshes, want none", tc.name, rig.stub.calls())
		}
		if tc.refused {
			if got.reached || len(got.rec.Header().Values("Set-Cookie")) != 0 {
				t.Errorf("%s: reached %v, Set-Cookie %q; want it refused as before", tc.name, got.reached, got.rec.Header().Values("Set-Cookie"))
			}
			continue
		}
		rig.wantUntouched(got, tc.sig)
	}

	// A session nobody holds cannot renew, and its cookie goes
	req := rig.request(http.MethodGet, "/limited", browser(due, "not-a-session-id")...)
	rig.wantSessionDropped(rig.serve(req, false), req, due)
	if rig.stub.calls() != 0 {
		t.Errorf("a session nobody holds: %d refreshes, want none", rig.stub.calls())
	}

	// A signature written under another secret
	t.Setenv("BAN_SECRET", "another-secret")
	got := rig.page(browser(due, session)...)
	if got.reached || rig.stub.calls() != 0 {
		t.Errorf("a signature from another secret reached %v after %d refreshes", got.reached, rig.stub.calls())
	}
	rows := rig.rows()
	if len(rows) != 1 || rows[0].token != "refresh-0" {
		t.Errorf("rows %+v, want the session untouched", rows)
	}
}

// A POST in the window renews, and so does a script's fetch of /data/.
func TestSigningRenewsOnAPostAndOnADataRoute(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	installAccess(t, `{"Legacy":{"Upload":{}}}`, `[]`)
	session := rig.session("")

	old := rig.sig("Legacy", 9*day)
	post := rig.serve(rig.request(http.MethodPost, "/upload", browser(old, session)...), false)
	rig.wantRenewed(post, old, session)

	old = rig.sig("Legacy", 10*day)
	data := rig.serve(rig.request(http.MethodGet, "/data/prices/x", browser(old, session)...), true)
	rig.wantRenewed(data, old, session)
}

// holdUntil blocks a stub's answer until released, or fails the test: a
// request that should have been served without it is waiting on it.
func holdUntil(t *testing.T, release <-chan struct{}) {
	t.Helper()
	select {
	case <-release:
	case <-time.After(5 * time.Second):
		t.Error("the answer was held past the deadline")
	}
}

// Of every request at once that finds the signature due, from one device or
// several, one asks Patreon; the others are served on the old signature, and
// every session ends on the new token.
func TestSigningRenewalIsSingleFlightAcrossDevices(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	devices := []string{rig.session(""), rig.session("")}
	old := rig.sig("Legacy", 9*day)

	const requests = 6
	rest := make(chan struct{})
	rig.stub.beforeToken = func() { holdUntil(t, rest) }
	results := make([]*served, requests)
	var finished atomic.Int32
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			results[i] = rig.serve(rig.request(http.MethodGet, "/limited", browser(old, devices[i%len(devices)])...), false)
			// The refresh answers once every other request has been served
			if finished.Add(1) == requests-1 {
				close(rest)
			}
		})
	}
	wg.Wait()

	renewed := 0
	for _, got := range results {
		if !got.reached {
			t.Error("a request was not served")
		}
		if len(got.rec.Result().Cookies()) == 2 {
			renewed++
		} else if len(got.rec.Header().Values("Set-Cookie")) != 0 || got.sig != old {
			t.Errorf("a request that lost the lease set %q and read a new signature: %v", got.rec.Header().Values("Set-Cookie"), got.sig != old)
		}
	}
	if renewed != 1 || rig.stub.calls() != 1 {
		t.Errorf("%d requests renewed after %d refreshes, want one each", renewed, rig.stub.calls())
	}
	for _, row := range rig.rows() {
		if row.token != rig.stub.liveToken() {
			t.Errorf("session %s holds %q, but Patreon honours %q", row.id, row.token, rig.stub.liveToken())
		}
	}
}

// A lease whose holder died, as it runs out, is taken over by the next
// request; one still running holds the others off.
func TestSigningRenewalLeaseOutlivesItsHolderForAMinute(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	old := rig.sig("Legacy", 9*day)

	_, _, leased, err := rig.db.LeasePatreonSessions(t.Context(), session, rig.hash, "client-id", time.Minute)
	if err != nil || !leased {
		t.Fatalf("lease: %v %v", leased, err)
	}
	rig.wantUntouched(rig.page(browser(old, session)...), old)
	if rig.stub.calls() != 0 {
		t.Errorf("%d refreshes while another request held the lease, want none", rig.stub.calls())
	}

	// The holder is gone and its minute is up, here as on the site that
	// remembered the refusal
	_, err = rig.db.DB().ExecContext(t.Context(), `UPDATE patreon_sessions SET renew_after = now() - interval '1 second' WHERE session_id = $1`, session)
	if err != nil {
		t.Fatal(err)
	}
	forgetRests(t)
	rig.wantRenewed(rig.page(browser(old, session)...), old, session)
}

// A reader logged out everywhere while their renewal waited on Patreon is
// not signed in again: the commit finds the sessions gone and nothing is set.
func TestSigningRenewalStopsWhenTheSessionsAreGone(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	old := rig.sig("Legacy", 9*day)
	rig.stub.beforeToken = func() {
		_, err := rig.db.DeletePatreonSessions(t.Context(), rig.hash)
		if err != nil {
			t.Error(err)
		}
	}

	rig.wantUntouched(rig.page(browser(old, session)...), old)
	rows := rig.rows()
	if len(rows) != 0 {
		t.Errorf("rows %+v, want none", rows)
	}
	if !strings.Contains(rig.logged.String(), "verdict=sessions gone") {
		t.Errorf("admin log %q does not say the sessions were gone", rig.logged.String())
	}
}

// A reader who logs out here while their renewal waits on Patreon is not
// signed in again, though another device's session still holds the lease,
// nor re-signed for an access table or grant edit the signature predates;
// the other session takes the token Patreon rotated to.
func TestSigningRenewalStopsWhenItsOwnSessionIsGone(t *testing.T) {
	for _, edit := range []string{"none", "acl", "grant"} {
		t.Run(edit, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			pokes := freshPokes(t)
			switch edit {
			case "acl":
				pokes.StampACL(time.Now())
			case "grant":
				pokes.StampGrant(rig.hash, time.Now(), DefaultSignatureDuration)
			}
			session := rig.session("")
			other := rig.session("")
			old := rig.sig("Legacy", 9*day)
			rig.stub.beforeToken = func() {
				logout := httptest.NewRecorder()
				rig.site.Home(logout, rig.request(http.MethodGet, "/?errmsg=logout", browser(old, session)...))
			}

			rig.wantUntouched(rig.page(browser(old, session)...), old)
			rows := rig.rows()
			if len(rows) != 1 || rows[0].id != other || rows[0].token != rig.stub.liveToken() {
				t.Errorf("rows %+v, want only the other device's, holding %s", rows, rig.stub.liveToken())
			}
			if !strings.Contains(rig.logged.String(), "verdict=session gone") {
				t.Errorf("admin log %q does not say this browser's session was gone", rig.logged.String())
			}
		})
	}
}

// A logout that lands before the renewal leases the session is not undone
// either: the request clears the session cookie and sets no signature.
func TestSigningRenewalStopsWhenItsSessionIsGoneBeforeTheLease(t *testing.T) {
	for _, edit := range []string{"none", "acl", "grant"} {
		t.Run(edit, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			pokes := freshPokes(t)
			switch edit {
			case "acl":
				pokes.StampACL(time.Now())
			case "grant":
				pokes.StampGrant(rig.hash, time.Now(), DefaultSignatureDuration)
			}
			session := rig.session("")
			old := rig.sig("Legacy", 9*day)
			logout := httptest.NewRecorder()
			rig.site.Home(logout, rig.request(http.MethodGet, "/?errmsg=logout", browser(old, session)...))

			req := rig.request(http.MethodGet, "/limited", browser(old, session)...)
			rig.wantSessionDropped(rig.serve(req, false), req, old)
			if rig.stub.calls() != 0 {
				t.Errorf("%d refreshes for a session that is gone, want none", rig.stub.calls())
			}
		})
	}
}

// Nor while the session rests, when the lease does not ask the database: the
// re-sign for an edit asks it first, and finds the logout.
func TestSigningRenewalStopsWhenARestingSessionIsGone(t *testing.T) {
	for _, edit := range []string{"acl", "grant"} {
		t.Run(edit, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			pokes := freshPokes(t)
			session := rig.session("")
			old := rig.sig("Legacy", 9*day)
			switch edit {
			case "acl":
				pokes.StampACL(time.Now())
			case "grant":
				pokes.StampGrant(rig.hash, time.Now(), DefaultSignatureDuration)
			}
			restingSessions.rest(session, "", time.Now().Add(time.Hour), time.Now())
			logout := httptest.NewRecorder()
			rig.site.Home(logout, rig.request(http.MethodGet, "/?errmsg=logout", browser(old, session)...))

			req := rig.request(http.MethodGet, "/limited", browser(old, session)...)
			rig.wantSessionDropped(rig.serve(req, false), req, old)
			if !strings.Contains(rig.logged.String(), "cause="+edit+" verdict=session gone") {
				t.Errorf("admin log %q does not say the session was gone", rig.logged.String())
			}
		})
	}
}

// A logout is not undone by the re-sign a young signature gets for an edit
// either: a request still holding the session it ended clears that cookie and
// sets no signature.
func TestSigningReSignStopsWhenItsSessionIsGone(t *testing.T) {
	for _, edit := range []string{"acl", "grant"} {
		t.Run(edit, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			pokes := freshPokes(t)
			session := rig.session("")
			young := rig.sig("Legacy", 1*day)
			switch edit {
			case "acl":
				pokes.StampACL(time.Now())
			case "grant":
				pokes.StampGrant(rig.hash, time.Now(), DefaultSignatureDuration)
			}
			logout := httptest.NewRecorder()
			rig.site.Home(logout, rig.request(http.MethodGet, "/?errmsg=logout", browser(young, session)...))

			req := rig.request(http.MethodGet, "/limited", browser(young, session)...)
			rig.wantSessionDropped(rig.serve(req, false), req, young)
			if !strings.Contains(rig.logged.String(), "cause="+edit+" verdict=session gone") {
				t.Errorf("admin log %q does not say the session was gone", rig.logged.String())
			}
		})
	}
}

// A database that cannot say whether the session stands costs the reader the
// edit no more than at the lease: the young signature is re-signed.
func TestSigningReSignsWithTheDatabaseDown(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)
	pokes.StampACL(time.Now())
	rig.db.Close()

	rig.wantReminted(rig.page(browser(young, session)...), young)
	if !strings.Contains(rig.logged.String(), "standing") {
		t.Errorf("admin log %q does not name the failure", rig.logged.String())
	}
}

// A reader who navigates away while their signature renews does not cost the
// session its token: Patreon rotated it, so the renewal finishes and stores it.
func TestSigningRenewalFinishesWhenTheReaderLeaves(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	old := rig.sig("Legacy", 9*day)

	req := rig.request(http.MethodGet, "/limited", browser(old, session)...)
	ctx, leave := context.WithCancel(req.Context())
	req = req.WithContext(ctx)
	rig.stub.beforeToken = leave
	rig.serve(req, false)

	rows := rig.rows()
	if len(rows) != 1 || rows[0].token != rig.stub.liveToken() || rig.stub.liveToken() == "refresh-0" {
		t.Errorf("rows %+v with Patreon honouring %q, want the session holding the rotated token", rows, rig.stub.liveToken())
	}
}

// A database that cannot be reached costs the reader nothing: they are served
// on the signature they have, with no cookie changed, and the log names the
// failure without a token.
func TestSigningRenewalWithTheDatabaseDown(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	spare := openUserStateClient(t)
	session := rig.session("")
	old := rig.sig("Legacy", 9*day)
	rig.db.Close()

	rig.wantUntouched(rig.page(browser(old, session)...), old)
	if rig.stub.calls() != 0 {
		t.Errorf("%d refreshes without a database, want none", rig.stub.calls())
	}
	if !strings.Contains(rig.logged.String(), "lease") {
		t.Errorf("admin log %q does not name the failure", rig.logged.String())
	}
	rows := sessionRowsOf(t, spare, rig.hash)
	if len(rows) != 1 || rows[0].token != "refresh-0" {
		t.Errorf("rows %+v, want the session untouched", rows)
	}
	rig.wantNoTokens()
}

// A database that fails after Patreon rotated the token cannot store it: the
// signature is not re-issued, the reader is served on the one they have, and
// the session keeps the token that is dead now, so it renews no more.
func TestSigningRenewalWhenTheRotatedTokenCannotBeStored(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	spare := openUserStateClient(t)
	session := rig.session("")
	old := rig.sig("Legacy", 9*day)
	rig.stub.beforeToken = func() { rig.db.Close() }

	rig.wantUntouched(rig.page(browser(old, session)...), old)
	rows := sessionRowsOf(t, spare, rig.hash)
	if len(rows) != 1 || rows[0].token != "refresh-0" || rig.stub.liveToken() == "refresh-0" {
		t.Errorf("rows %+v with Patreon honouring %q, want the session left with the dead token", rows, rig.stub.liveToken())
	}
	if !strings.Contains(rig.logged.String(), "commit") {
		t.Errorf("admin log %q does not name the failure", rig.logged.String())
	}
	rig.wantNoTokens()
}

// Each thing the renewal needs, missing alone, leaves it off: the reader is
// served as ever and Patreon is not asked.
func TestSigningRenewalNeedsEveryPiece(t *testing.T) {
	for _, tc := range []struct {
		name string
		turn string
	}{
		{"after_days 0", "block"},
		{"no database", "database"},
		{"signatures unchecked", "sigcheck"},
		{"no Patreon client id", "client"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			session := rig.session("")
			old := rig.sig("Legacy", 9*day)
			switch tc.turn {
			case "block":
				renewalConfig(t, infrastructure.PatreonRenewal{GraceDays: 3, ClearOnNegative: true}, "client-id")
			case "database":
				UserStateDB = nil
			case "sigcheck":
				SigCheck = false
			case "client":
				renewalConfig(t, renewalBlock, "")
			}

			rig.wantUntouched(rig.page(browser(old, session)...), old)
			if rig.stub.calls() != 0 {
				t.Errorf("%d refreshes, want none", rig.stub.calls())
			}
			rows := rig.rows()
			if len(rows) != 1 || rows[0].token != "refresh-0" || rig.restingFor(session) > 0 {
				t.Errorf("rows %+v, want the session untouched", rows)
			}
		})
	}
}

// A signature younger than after_days costs the database nothing: not a
// lease, not a read.
func TestSigningLeavesAYoungSignatureAlone(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	session := rig.session("")
	old := rig.sig("Legacy", 7*day)

	rig.wantUntouched(rig.page(browser(old, session)...), old)
	if rig.stub.calls() != 0 || rig.restingFor(session) > 0 {
		t.Errorf("%d refreshes, session resting %.0fs; want none and a session left alone", rig.stub.calls(), rig.restingFor(session))
	}
}

// The refresh has longer than renew_timeout_seconds gives the lookups: an
// answer given up on after Patreon rotated the token would leave the
// sessions holding a dead one.
func TestSigningRenewalGivesTheRefreshLongerThanTheLookups(t *testing.T) {
	block := renewalBlock
	block.RenewTimeoutSeconds = 1
	rig := newRenewalRig(t, block)
	session := rig.session("")
	old := rig.sig("Legacy", 9*day)

	rig.wantRenewed(rig.page(browser(old, session)...), old, session)
	if rig.stub.tokenLeft <= block.RenewTimeout() {
		t.Errorf("the refresh went out with %v left, want longer than the lookups' %v", rig.stub.tokenLeft, block.RenewTimeout())
	}
	if rig.stub.identityLeft <= 0 || rig.stub.identityLeft > block.RenewTimeout() {
		t.Errorf("the identity lookup went out with %v left, want at most %v", rig.stub.identityLeft, block.RenewTimeout())
	}
	rows := rig.rows()
	if len(rows) != 1 || rows[0].token != rig.stub.liveToken() || rig.stub.liveToken() == "refresh-0" {
		t.Errorf("rows %+v with Patreon honouring %q, want the session holding the rotated token", rows, rig.stub.liveToken())
	}
}

// A request already on its way with the signature just renewed, due or run
// out within grace, is served on the signature that renewal minted, and does
// not ask Patreon again.
func TestSigningRenewalServesARequestInFlightTheNewSignature(t *testing.T) {
	for name, age := range map[string]time.Duration{"due": 9 * day, "within grace": 11*day + 2*time.Hour} {
		t.Run(name, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			session := rig.session("")
			old := rig.sig("Legacy", age)

			fresh := rig.wantRenewed(rig.page(browser(old, session)...), old, session)
			sibling := rig.page(browser(old, session)...)
			cookie := setCookies(sibling.rec)[signatureCookie]
			if !sibling.reached || sibling.sig != fresh || cookie == nil || cookie.Value != fresh {
				t.Errorf("the request in flight reached %v on the new signature %v, cookie %v; want it served and set the new one", sibling.reached, sibling.sig == fresh, cookie != nil && cookie.Value == fresh)
			}
			if rig.stub.calls() != 1 {
				t.Errorf("%d refreshes, want the one", rig.stub.calls())
			}
		})
	}
}

// A request that arrives while its signature's renewal is still running loses
// the lease and is served as such a request is: a due signature on itself, one
// run out within grace logged out. Only one arriving after the renewal answered
// is served the new signature.
func TestSigningRenewalServesARequestDuringItAsALostLease(t *testing.T) {
	for _, tc := range []struct {
		name   string
		age    time.Duration
		served bool
	}{
		{"due", 9 * day, true},
		{"within grace", 11*day + 2*time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			session := rig.session("")
			old := rig.sig("Legacy", tc.age)
			var during *served
			rig.stub.beforeToken = func() { during = rig.page(browser(old, session)...) }

			rig.wantRenewed(rig.page(browser(old, session)...), old, session)
			if during == nil || during.reached != tc.served || len(during.rec.Result().Cookies()) != 0 {
				t.Fatalf("the request during the renewal: %+v, want reached %v with no cookie set", during, tc.served)
			}
			if tc.served && during.sig != old {
				t.Error("a due request during the renewal was not served on its own signature")
			}
			if rig.stub.calls() != 1 {
				t.Errorf("%d refreshes, want the one", rig.stub.calls())
			}
		})
	}
}

// After a renewal files the sessions under a changed email, the reader's other
// devices, whose signatures name the old one, cannot renew: they are served on
// what they have, and are not asked about again for an hour.
func TestSigningRenewalLeavesTheOtherDevicesOfAChangedEmail(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	spare := openUserStateClient(t)
	rig.stub.email = fmt.Sprintf("moved-%d@example.com", time.Now().UnixNano())
	newHash := userstate.HashEmail(rig.stub.email)
	t.Cleanup(func() {
		// t.Context() is already canceled when a cleanup runs
		_, err := spare.DeletePatreonSessions(context.Background(), newHash)
		if err != nil {
			t.Error(err)
		}
	})
	laptop, phone := rig.session(""), rig.session("")
	onLaptop, onPhone := rig.sig("Legacy", 9*day), rig.sig("Legacy", 10*day)

	rig.wantRenewed(rig.page(browser(onLaptop, laptop)...), onLaptop, laptop)
	rig.wantUntouched(rig.page(browser(onPhone, phone)...), onPhone)
	rig.db.Close()
	before := rig.logged.String()
	rig.wantUntouched(rig.page(browser(onPhone, phone)...), onPhone)
	if rig.logged.String() != before || rig.stub.calls() != 1 {
		t.Errorf("the phone asked again after %d refreshes: %q", rig.stub.calls(), strings.TrimPrefix(rig.logged.String(), before))
	}
}

// A device refused while another renewal holds the lease is not kept from
// asking again: once that renewal commits, it renews at its next request.
func TestSigningRenewalAsksAgainOnceAnotherRenewalCommits(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	laptop, phone := rig.session(""), rig.session("")
	onPhone := rig.sig("Legacy", 9*day)

	_, fence, leased, err := rig.db.LeasePatreonSessions(t.Context(), laptop, rig.hash, "client-id", time.Minute)
	if err != nil || !leased {
		t.Fatalf("lease: %v %v", leased, err)
	}
	rig.wantUntouched(rig.page(browser(onPhone, phone)...), onPhone)

	// The laptop's renewal commits the token Patreon rotated to
	rig.stub.spend("refresh-laptop")
	_, err = rig.db.CommitPatreonSessions(t.Context(), fence, rig.hash, "refresh-laptop", 0)
	if err != nil {
		t.Fatal(err)
	}
	rig.wantRenewed(rig.page(browser(onPhone, phone)...), onPhone, phone)
}

// A session whose account rests is not asked about again until the rest is
// over: a due reader costs the database one lease and one look per rest,
// not one per request.
func TestSigningRenewalRemembersASessionThatRests(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	spare := openUserStateClient(t)
	session := rig.session("")
	old := rig.sig("Legacy", 9*day)
	_, err := rig.db.DB().ExecContext(t.Context(), `UPDATE patreon_sessions SET renew_after = now() + interval '1 hour' WHERE session_id = $1`, session)
	if err != nil {
		t.Fatal(err)
	}

	rig.wantUntouched(rig.page(browser(old, session)...), old)
	// The database is gone: a request that asked it would log the failure
	rig.db.Close()
	before := rig.logged.String()
	rig.wantUntouched(rig.page(browser(old, session)...), old)
	if rig.logged.String() != before {
		t.Errorf("a resting session asked the database again: %q", strings.TrimPrefix(rig.logged.String(), before))
	}
	if rows := sessionRowsOf(t, spare, rig.hash); len(rows) != 1 {
		t.Errorf("rows %+v, want the session kept", rows)
	}
}

// A refresh token Patreon refused ends only the sessions that hold it: one
// that another renewal left holding a live token stays, and renews.
func TestSigningRenewalRevokesOnlyTheDeadToken(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	live := rig.session("")
	dead := rig.session("refresh-dead")
	old := rig.sig("Legacy", 9*day)

	req := rig.request(http.MethodGet, "/limited", browser(old, dead)...)
	rig.wantSessionDropped(rig.serve(req, false), req, old)
	rows := rig.rows()
	if len(rows) != 1 || rows[0].id != live {
		t.Fatalf("rows %+v, want only the session holding the live token", rows)
	}

	// The lease the refusal took runs out, and the other device renews
	_, err := rig.db.DB().ExecContext(t.Context(), `UPDATE patreon_sessions SET renew_after = now() WHERE session_id = $1`, live)
	if err != nil {
		t.Fatal(err)
	}
	rig.wantRenewed(rig.page(browser(old, live)...), old, live)
}

// A signature too young to renew is renewed in the request that follows its
// reader's poke, on the tier Patreon reports then, and the new signature, issued
// after the poke, is left alone: the next request on it leaves Patreon alone.
func TestSigningRenewsAPokedReaderOnTheNextRequest(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	rig.stub.title = "VINTAGE"
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)

	// Nobody poked: a young signature is left alone
	rig.wantUntouched(rig.page(browser(young, session)...), young)
	if rig.stub.calls() != 0 {
		t.Fatalf("%d refreshes for a signature nobody poked, want none", rig.stub.calls())
	}

	pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())
	got := rig.page(browser(young, session)...)
	fresh := rig.wantRenewed(got, young, session)
	tier := GetParamFromSig(got.sig, "UserTier")
	if tier != "Vintage" || GetParamFromSig(fresh, "UserTier") != "Vintage" {
		t.Errorf("the page was served at %q, want the new tier Vintage", tier)
	}
	if rig.stub.calls() != 1 {
		t.Errorf("%d refreshes, want 1", rig.stub.calls())
	}

	rig.wantUntouched(rig.page(browser(fresh, session)...), fresh)
	if rig.stub.calls() != 1 || !pokes.Poked(rig.hash, time.Now(), pokeWindow()) {
		t.Errorf("%d refreshes for the renewed signature, poked %v; want still 1 and the poke kept for the other devices", rig.stub.calls(), pokes.Poked(rig.hash, time.Now(), pokeWindow()))
	}
}

// A poke is per reader, and a reader has several devices: each signature issued
// before the poke renews once, at its own next request, whichever renewed first.
func TestSigningPokeRenewsEveryDeviceOnce(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	rig.stub.title = "VINTAGE"
	laptop, phone := rig.session(""), rig.session("")
	onLaptop, onPhone := rig.sig("Legacy", 1*day), rig.sig("Legacy", 2*day)
	pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())

	freshLaptop := rig.wantRenewed(rig.page(browser(onLaptop, laptop)...), onLaptop, laptop)
	freshPhone := rig.wantRenewed(rig.page(browser(onPhone, phone)...), onPhone, phone)
	if rig.stub.calls() != 2 || GetParamFromSig(freshPhone, "UserTier") != "Vintage" {
		t.Errorf("%d refreshes, phone renewed at %q; want one per device at the new tier", rig.stub.calls(), GetParamFromSig(freshPhone, "UserTier"))
	}

	rig.wantUntouched(rig.page(browser(freshLaptop, laptop)...), freshLaptop)
	rig.wantUntouched(rig.page(browser(freshPhone, phone)...), freshPhone)
	if rig.stub.calls() != 2 {
		t.Errorf("%d refreshes after both devices renewed, want still 2", rig.stub.calls())
	}
	rig.wantNoTokens()
}

// A poke is only for the reader it names.
func TestSigningPokeOfAnotherReaderRenewsNobodyElse(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)
	stranger := sessionReader(t, rig.db, "stranger")

	pokes.Poke(userstate.HashEmail(stranger.Email), time.Now(), pokeWindow())
	rig.wantUntouched(rig.page(browser(young, session)...), young)
	if rig.stub.calls() != 0 || !pokes.Poked(userstate.HashEmail(stranger.Email), time.Now(), pokeWindow()) {
		t.Errorf("%d refreshes, stranger poked %v; want none and the stranger's poke kept", rig.stub.calls(), pokes.Poked(userstate.HashEmail(stranger.Email), time.Now(), pokeWindow()))
	}
}

// A poke renews whatever the reader's signature has left, a script's fetch of
// /data/ and a POST included, and one that ran out within grace_days by the
// grace path it is.
func TestSigningPokeRenewsWhateverTheSignatureHasLeft(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	installAccess(t, `{"Legacy":{"Upload":{}}}`, `[]`)
	session := rig.session("")

	for _, age := range map[string]time.Duration{
		"minted a moment ago": time.Minute,
		"a week old":          7 * day,
		"about to run out":    11*day - time.Minute,
		"ran out an hour ago": 11*day + time.Hour,
	} {
		pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())
		old := rig.sig("Legacy", age)
		got := rig.page(browser(old, session)...)
		rig.wantRenewed(got, old, session)
	}

	pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())
	old := rig.sig("Legacy", 1*day)
	rig.wantRenewed(rig.serve(rig.request(http.MethodPost, "/upload", browser(old, session)...), false), old, session)

	pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())
	old = rig.sig("Legacy", 2*day)
	rig.wantRenewed(rig.serve(rig.request(http.MethodGet, "/data/prices/x", browser(old, session)...), true), old, session)
}

// A poke or a stamp lifts the age check and nothing else: where the signature
// or its session could not renew on age, they cannot on either, nothing is set,
// and a poke waits for a request that can.
func TestSigningPokeAndStampCannotRenewWhatAgeCannot(t *testing.T) {
	young := 1 * day
	readers := func(rig *renewalRig, age time.Duration) string { return rig.sig("Legacy", age) }
	invite := func(_ *renewalRig, age time.Duration) string {
		return sign("Legacy", nil, nil, DefaultSignatureDuration-age)
	}
	for _, tc := range []struct {
		name    string
		age     time.Duration
		sig     func(rig *renewalRig, age time.Duration) string
		session bool
		query   bool
	}{
		{"no session cookie", young, readers, false, false},
		{"a ?sig=", young, readers, true, true},
		{"a signature past the end of grace_days", 14*day + time.Hour, readers, true, false},
		{"an invite, which names nobody", young, invite, true, false},
	} {
		for _, lift := range []string{"a poke", "a stamp"} {
			t.Run(lift+", "+tc.name, func(t *testing.T) {
				rig := newRenewalRig(t, renewalBlock)
				pokes := freshPokes(t)
				session := rig.session("")
				if lift == "a poke" {
					pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())
					// A hash of no email is what an invite would be poked by; nothing
					// legitimate pokes it
					pokes.Poke(userstate.HashEmail(""), time.Now(), pokeWindow())
				} else {
					pokes.StampACL(time.Now())
				}
				sig := tc.sig(rig, tc.age)

				cookies := browser(sig, "")
				if tc.session {
					cookies = browser(sig, session)
				}
				target := "/limited"
				if tc.query {
					target += "?sig=" + url.QueryEscape(sig)
					cookies = browser("", session)
				}
				got := rig.serve(rig.request(http.MethodGet, target, cookies...), false)

				if rig.stub.calls() != 0 {
					t.Errorf("%d refreshes, want none", rig.stub.calls())
				}
				if setCookies(got.rec)[sessionCookie] != nil {
					t.Errorf("Set-Cookie %q, want the session cookie left alone", got.rec.Header().Values("Set-Cookie"))
				}
				if lift == "a poke" && !pokes.Poked(rig.hash, time.Now(), pokeWindow()) {
					t.Error("the poke was spent on a request that renewed nothing")
				}
				rows := rig.rows()
				if len(rows) != 1 || rows[0].token != "refresh-0" || rig.restingFor(session) > 0 {
					t.Errorf("rows %+v, want the session untouched", rows)
				}
			})
		}
	}
}

// A signature that does not check out is refused as it ever was, poked or not.
func TestSigningPokeDoesNotRenewASignatureThatDoesNotCheckOut(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	session := rig.session("")
	pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())

	got := rig.page(browser(tampered(rig.sig("Legacy", 1*day)), session)...)
	if got.reached || len(got.rec.Header().Values("Set-Cookie")) != 0 || rig.stub.calls() != 0 {
		t.Errorf("reached %v, Set-Cookie %q after %d refreshes; want it refused as before", got.reached, got.rec.Header().Values("Set-Cookie"), rig.stub.calls())
	}
}

// Each thing the renewal needs, missing alone, leaves a poke without effect.
func TestSigningPokeNeedsEveryPieceOfRenewal(t *testing.T) {
	for _, tc := range []struct {
		name string
		turn string
	}{
		{"after_days 0", "block"},
		{"no database", "database"},
		{"signatures unchecked", "sigcheck"},
		{"no Patreon client id", "client"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			pokes := freshPokes(t)
			session := rig.session("")
			pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())
			young := rig.sig("Legacy", 1*day)
			switch tc.turn {
			case "block":
				renewalConfig(t, infrastructure.PatreonRenewal{GraceDays: 3, ClearOnNegative: true}, "client-id")
			case "database":
				UserStateDB = nil
			case "sigcheck":
				SigCheck = false
			case "client":
				renewalConfig(t, renewalBlock, "")
			}

			rig.wantUntouched(rig.page(browser(young, session)...), young)
			if rig.stub.calls() != 0 {
				t.Errorf("%d refreshes, want none", rig.stub.calls())
			}
			rows := rig.rows()
			if len(rows) != 1 || rows[0].token != "refresh-0" || rig.restingFor(session) > 0 {
				t.Errorf("rows %+v, want the session untouched", rows)
			}
		})
	}
}

// A poke the age window has outlived renews nothing: the window would have
// caught the reader by then.
func TestSigningPokeThatLapsedRenewsNothing(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	session := rig.session("")
	pokes.Poke(rig.hash, time.Now().Add(-8*day-time.Minute), pokeWindow())
	young := rig.sig("Legacy", 1*day)

	rig.wantUntouched(rig.page(browser(young, session)...), young)
	if rig.stub.calls() != 0 {
		t.Errorf("%d refreshes for a lapsed poke, want none", rig.stub.calls())
	}
}

// While Patreon gives no answer the poke stays: the sessions rest an hour, a
// request inside it costs Patreon nothing, and the first request after it
// renews once Patreon is back.
func TestSigningPokeSurvivesPatreonBeingDown(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	rig.stub.token = &stubAnswer{http.StatusInternalServerError, `{"errors":[{"title":"boom"}]}`}
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)
	pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())

	rig.wantUntouched(rig.page(browser(young, session)...), young)
	if !pokes.Poked(rig.hash, time.Now(), pokeWindow()) {
		t.Fatal("the poke went while Patreon was down")
	}
	wait := rig.restingFor(session)
	if wait < 59*60 || wait > 61*60 {
		t.Errorf("sessions rest %.0fs, want an hour", wait)
	}

	rig.wantUntouched(rig.page(browser(young, session)...), young)
	if rig.stub.calls() != 1 || !pokes.Poked(rig.hash, time.Now(), pokeWindow()) {
		t.Errorf("%d refreshes inside the backoff, poked %v; want 1 and the poke kept", rig.stub.calls(), pokes.Poked(rig.hash, time.Now(), pokeWindow()))
	}

	// The hour is up and Patreon is back
	rig.stub.token = nil
	_, err := rig.db.DB().ExecContext(t.Context(), `UPDATE patreon_sessions SET renew_after = now() WHERE session_id = $1`, session)
	if err != nil {
		t.Fatal(err)
	}
	forgetRests(t)
	fresh := rig.wantRenewed(rig.page(browser(young, session)...), young, session)
	rig.wantUntouched(rig.page(browser(fresh, session)...), fresh)
	if rig.stub.calls() != 2 {
		t.Errorf("%d refreshes once Patreon was back, want 2 in all", rig.stub.calls())
	}
}

// A request that loses the lease leaves the poke for the one that holds it, or
// the next.
func TestSigningPokeSurvivesALostLease(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)
	pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())

	_, _, leased, err := rig.db.LeasePatreonSessions(t.Context(), session, rig.hash, "client-id", time.Minute)
	if err != nil || !leased {
		t.Fatalf("lease: %v %v", leased, err)
	}
	rig.wantUntouched(rig.page(browser(young, session)...), young)
	if rig.stub.calls() != 0 || !pokes.Poked(rig.hash, time.Now(), pokeWindow()) {
		t.Errorf("%d refreshes, poked %v; want none and the poke kept", rig.stub.calls(), pokes.Poked(rig.hash, time.Now(), pokeWindow()))
	}
}

// pledge:delete is the same poke: with clear_on_negative on, the reader's next
// request on each device finds nothing pledged and logs that device out.
// Without it the answer is treated as none, and the poke waits.
func TestSigningPokeAfterAPledgeDeleteLogsTheReaderOut(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	rig.stub.title = ""
	here := rig.session("")
	elsewhere := rig.session("")
	young := rig.sig("Legacy", 1*day)
	pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())

	req := rig.request(http.MethodGet, "/limited", browser(young, here)...)
	got := rig.serve(req, false)
	body := got.rec.Body.String()
	if got.reached || !strings.Contains(body, html.EscapeString(ErrMsgExpired)) || !strings.Contains(body, "Log in") {
		t.Errorf("reached %v, page offers the logged-out message and the login: %v", got.reached, strings.Contains(body, html.EscapeString(ErrMsgExpired)))
	}
	checkLogoutClears(t, got.rec, map[string]*http.Cookie{
		signatureCookie: signatureCookieFor(req, "x", time.Now()),
		sessionCookie:   sessionCookieFor(req, "x", 1),
	})
	rows := rig.rows()
	if len(rows) != 1 || rows[0].id != elsewhere {
		t.Errorf("rows %+v, want only the other device's", rows)
	}

	// The other device is logged out at its own next request
	got = rig.serve(rig.request(http.MethodGet, "/limited", browser(young, elsewhere)...), false)
	if got.reached || !strings.Contains(got.rec.Body.String(), html.EscapeString(ErrMsgExpired)) || len(rig.rows()) != 0 {
		t.Errorf("the other device: reached %v, logged out %v, rows %+v; want it logged out too", got.reached, strings.Contains(got.rec.Body.String(), html.EscapeString(ErrMsgExpired)), rig.rows())
	}
	if rig.stub.calls() != 2 || !pokes.Poked(rig.hash, time.Now(), pokeWindow()) {
		t.Errorf("%d refreshes, poked %v; want one per device and the poke kept", rig.stub.calls(), pokes.Poked(rig.hash, time.Now(), pokeWindow()))
	}
	rig.wantNoTokens()
}

// Without clear_on_negative a delete changes nothing the reader sees, and the
// poke waits for the hour to be up.
func TestSigningPokeAfterAPledgeDeleteWithoutClearOnNegativeKeepsTheReader(t *testing.T) {
	rig := newRenewalRig(t, infrastructure.PatreonRenewal{AfterDays: 8, GraceDays: 3})
	pokes := freshPokes(t)
	rig.stub.title = ""
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)
	pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())

	rig.wantUntouched(rig.page(browser(young, session)...), young)
	if !pokes.Poked(rig.hash, time.Now(), pokeWindow()) || rig.restingFor(session) < 59*60 {
		t.Errorf("poked %v, resting %.0fs; want the poke kept and an hour's rest", pokes.Poked(rig.hash, time.Now(), pokeWindow()), rig.restingFor(session))
	}
}

// Refresh now answers a poke too: the signature it mints is issued after the
// poke, so this browser's next request leaves Patreon alone, while the poke
// stays for the reader's other devices.
func TestRefreshNowAnswersAPoke(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)
	pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())

	rec := rig.account("refresh", browser(young, session)...)
	wantRedirect(t, rec, "/user?refreshed=yes")
	fresh := setCookies(rec)[signatureCookie]
	if fresh == nil || fresh.Value == young || rig.stub.calls() != 1 {
		t.Fatalf("Refresh now set %v after %d refreshes, want a new signature from one", fresh, rig.stub.calls())
	}

	rig.wantUntouched(rig.page(browser(fresh.Value, session)...), fresh.Value)
	if rig.stub.calls() != 1 || !pokes.Poked(rig.hash, time.Now(), pokeWindow()) {
		t.Errorf("%d refreshes for the refreshed signature, poked %v; want still 1 and the poke kept", rig.stub.calls(), pokes.Poked(rig.hash, time.Now(), pokeWindow()))
	}
}

// wantReminted fails unless the request was served on a signature re-signed
// from old under the access table now: the same reader, tier and Expires, set
// alone in the cookie, with Patreon not asked; the same signature, where the
// table gives the same flags. It returns the new signature.
func (rig *renewalRig) wantReminted(got *served, old string) string {
	rig.t.Helper()
	set := setCookies(got.rec)
	fresh := set[signatureCookie]
	if len(got.rec.Result().Cookies()) != 1 || fresh == nil {
		rig.t.Fatalf("Set-Cookie %q, want %s alone", got.rec.Header().Values("Set-Cookie"), signatureCookie)
	}
	_, valid := signatureIsValid(fresh.Value)
	if !valid || !got.reached || got.sig != fresh.Value {
		rig.t.Errorf("cookie valid %v, handler reached %v on it %v; want a valid signature served", valid, got.reached, got.sig == fresh.Value)
	}
	for _, key := range []string{"Expires", "UserEmail", "UserName", "UserTier"} {
		if GetParamFromSig(fresh.Value, key) != GetParamFromSig(old, key) {
			rig.t.Errorf("%s %q, want the old signature's %q", key, GetParamFromSig(fresh.Value, key), GetParamFromSig(old, key))
		}
	}
	if rig.stub.calls() != 0 {
		rig.t.Errorf("%d refreshes, want Patreon left alone", rig.stub.calls())
	}
	return fresh.Value
}

// An edit of the access table reaches a reader on their next request: the
// signature, young as it is, is re-signed under the table as it is now, the
// page flag the edit turned on comes with it, nothing else changes, and the
// re-signed signature is left alone. A browser with no session is reached
// too, since nothing is asked of Patreon.
func TestSigningReSignsAfterAnACLEdit(t *testing.T) {
	for name, withSession := range map[string]bool{"with a session": true, "without one": false} {
		t.Run(name, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			freshPokes(t)
			files := loadAccessFiles(t, `{"Legacy":{"Search":{}}}`, `[]`)
			session := ""
			if withSession {
				session = rig.session("")
			}
			young := rig.sig("Legacy", 1*day)
			if GetParamFromSig(young, "Upload") != "" {
				t.Fatal("the signature was minted with the flag the edit is to turn on")
			}

			// Nothing edited
			rig.wantUntouched(rig.page(browser(young, session)...), young)

			files.set("acl", `{"Legacy":{"Search":{},"Upload":{}}}`)
			err := reloadACL(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			got := rig.page(browser(young, session)...)
			fresh := rig.wantReminted(got, young)
			if GetParamFromSig(fresh, "Upload") != "true" {
				t.Errorf("the page was served with Upload %q, want the flag the edit turned on", GetParamFromSig(fresh, "Upload"))
			}
			if !strings.Contains(rig.logged.String(), "cause=acl verdict=reminted") {
				t.Errorf("admin log %q does not tell the cause", rig.logged.String())
			}
			rig.wantUntouched(rig.page(browser(fresh, session)...), fresh)
		})
	}
}

// The stamp asks for the signatures issued before it and no others, however
// young or old they are, and an age that is due renews for its age.
func TestSigningStampReSignsOnlyWhatWasIssuedBeforeIt(t *testing.T) {
	for _, tc := range []struct {
		name  string
		age   time.Duration
		cause string // none when the signature is left alone
	}{
		{"issued after the edit", 1 * day, ""},
		{"issued a minute after the edit", 2*day - time.Minute, ""},
		{"issued a minute before the edit", 2*day + time.Minute, "acl"},
		{"issued a week before the edit", 7 * day, "acl"},
		{"due for its age as well", 9 * day, "due"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			pokes := freshPokes(t)
			session := rig.session("")
			old := rig.sig("Legacy", tc.age)
			pokes.StampACL(time.Now().Add(-2 * day))

			got := rig.page(browser(old, session)...)
			switch tc.cause {
			case "":
				rig.wantUntouched(got, old)
				if rig.stub.calls() != 0 || rig.restingFor(session) > 0 {
					t.Errorf("%d refreshes, session resting %.0fs; want none and a session left alone", rig.stub.calls(), rig.restingFor(session))
				}
			case "acl":
				rig.wantReminted(got, old)
			default:
				rig.wantRenewed(got, old, session)
				if !strings.Contains(rig.logged.String(), "cause="+tc.cause+" verdict=entitled") {
					t.Errorf("admin log %q, want cause=%s", rig.logged.String(), tc.cause)
				}
			}
		})
	}
}

// An edit of the access table asks Patreon nothing, so Patreon being down
// neither keeps the edit from the reader nor rests their sessions.
func TestSigningStampReSignsWithPatreonDown(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	rig.stub.token = &stubAnswer{http.StatusInternalServerError, `{"errors":[{"title":"boom"}]}`}
	session := rig.session("")
	young := rig.sig("Legacy", 1*day)
	pokes.StampACL(time.Now())

	fresh := rig.wantReminted(rig.page(browser(young, session)...), young)
	if rig.restingFor(session) > 0 {
		t.Errorf("sessions rest %.0fs, want them left alone", rig.restingFor(session))
	}
	rig.wantUntouched(rig.page(browser(fresh, session)...), fresh)
}

// A reader both poked and behind an edit of the access table, in a browser
// with no session to renew from, is re-signed for the edit all the same.
func TestSigningStampReSignsAPokedReaderWithoutASession(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	files := loadAccessFiles(t, `{"Legacy":{"Search":{}}}`, `[]`)
	young := rig.sig("Legacy", 1*day)
	pokes.Poke(rig.hash, time.Now().Add(-time.Hour), pokeWindow())
	files.set("acl", `{"Legacy":{"Search":{},"Upload":{}}}`)
	err := reloadACL(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	fresh := rig.wantReminted(rig.page(browser(young, "")...), young)
	if GetParamFromSig(fresh, "Upload") != "true" {
		t.Errorf("re-signed with Upload %q, want the flag the edit turned on", GetParamFromSig(fresh, "Upload"))
	}
}

// A grant edit reaches the grantee on their next request, whichever way the
// site came to know of it, and their neighbours are left alone: the tier and
// the flags come from the grant as it is now.
func TestSigningRenewsAGrantedReaderWhoseGrantChanged(t *testing.T) {
	for _, via := range []string{"a reload", "a save"} {
		t.Run(via, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			pokes := freshPokes(t)
			rig.stub.membership = false
			grants := func(tier string) string {
				return `[` + grantFor(rig.user.Email, tier) + `,` + grantFor("neighbour@example.com", "Legacy") + `]`
			}
			files := loadAccessFiles(t, `{"Legacy":{"Search":{}},"Vintage":{"Search":{},"Upload":{}}}`, grants("Legacy"))
			session := rig.session("")
			young := rig.sig("Legacy", 1*day)
			rig.wantUntouched(rig.page(browser(young, session)...), young)

			var err error
			if via == "a reload" {
				files.set("grants", grants("Vintage"))
				err = reloadGrants(t.Context())
			} else {
				edited := slices.Clone(PatreonGrants())
				edited[0].Tier = "Vintage"
				err = saveGrants(t.Context(), PatreonGrants(), edited)
			}
			if err != nil {
				t.Fatal(err)
			}
			if pokes.Len() != 1 || !pokes.Poked(rig.hash, time.Now(), pokeWindow()) {
				t.Fatalf("%d poked, want only the grantee", pokes.Len())
			}

			got := rig.page(browser(young, session)...)
			fresh := rig.wantRenewed(got, young, session)
			if GetParamFromSig(fresh, "UserTier") != "Vintage" || GetParamFromSig(fresh, "Upload") != "true" || GetParamFromSig(got.sig, "UserTier") != "Vintage" {
				t.Errorf("renewed at %q with Upload %q, want the grant's Vintage tier and its flags", GetParamFromSig(fresh, "UserTier"), GetParamFromSig(fresh, "Upload"))
			}
			if !strings.Contains(rig.logged.String(), "cause=poke verdict=entitled") {
				t.Errorf("admin log %q does not tell the cause", rig.logged.String())
			}
			if rig.stub.memberCalls != 0 {
				t.Errorf("%d membership calls for a grant, want none", rig.stub.memberCalls)
			}
		})
	}
}

// Each renewal says in its line what asked for it, whatever Patreon answered.
func TestRenewalLogsWhatAskedForIt(t *testing.T) {
	for _, tc := range []struct {
		name    string
		age     time.Duration
		poke    bool
		stamp   bool
		refresh bool
		stub    func(*patreonStub)
		want    string // cause=… verdict=…
	}{
		{"an age that is due", 9 * day, false, false, false, nil, "cause=due verdict=entitled"},
		{"a signature that ran out within grace", 11*day + 2*time.Hour, false, false, false, nil, "cause=grace verdict=entitled"},
		{"a poke", 1 * day, true, false, false, nil, "cause=poke verdict=entitled"},
		{"an edit of the access table", 3 * day, false, true, false, nil, "cause=acl verdict=reminted"},
		{"a poke and an edit", 3 * day, true, true, false, nil, "cause=poke verdict=entitled"},
		{"a poke and an age that is due", 9 * day, true, false, false, nil, "cause=due verdict=entitled"},
		{"Refresh now", 1 * day, false, false, true, nil, "cause=refresh verdict=entitled"},
		{"a poke Patreon does not answer", 1 * day, true, false, false, func(p *patreonStub) { p.token = &stubAnswer{500, `{}`} }, "cause=poke verdict=unknown"},
		{"an edit, whatever Patreon would say", 3 * day, false, true, false, func(p *patreonStub) { p.title = "" }, "cause=acl verdict=reminted"},
		{"a poke with a refresh token Patreon refuses", 1 * day, true, false, false, func(p *patreonStub) { p.token = &stubAnswer{401, `{"error":"invalid_grant"}`} }, "cause=poke verdict=invalid_grant"},
		{"Refresh now when nothing is pledged", 1 * day, false, false, true, func(p *patreonStub) { p.title = "" }, "cause=refresh verdict=not entitled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			pokes := freshPokes(t)
			if tc.stub != nil {
				tc.stub(rig.stub)
			}
			session := rig.session("")
			old := rig.sig("Legacy", tc.age)
			if tc.poke {
				pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())
			}
			if tc.stamp {
				pokes.StampACL(time.Now().Add(-2 * day))
			}

			if tc.refresh {
				rig.account("refresh", browser(old, session)...)
			} else {
				rig.page(browser(old, session)...)
			}
			var renewals []string
			for _, line := range strings.Split(rig.logged.String(), "\n") {
				if strings.HasPrefix(line, "renew: ") {
					renewals = append(renewals, line)
				}
			}
			if len(renewals) != 1 || !strings.Contains(renewals[0], tc.want) {
				t.Errorf("admin log %q, want one renew line with %q", rig.logged.String(), tc.want)
			}
		})
	}
}

// The line that says a reader's email moved carries the cause as well, so
// every line of a renewal does.
func TestRenewalLogsWhatAskedForItWhenTheEmailMoved(t *testing.T) {
	rig := newRenewalRig(t, renewalBlock)
	pokes := freshPokes(t)
	rig.stub.email = fmt.Sprintf("moved-%d@example.com", time.Now().UnixNano())
	t.Cleanup(func() {
		// t.Context() is already canceled when a cleanup runs
		_, err := rig.db.DeletePatreonSessions(context.Background(), userstate.HashEmail(rig.stub.email))
		if err != nil {
			t.Error(err)
		}
	})
	session := rig.session("")
	pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())

	rig.page(browser(rig.sig("Legacy", 1*day), session)...)
	var renewals []string
	for _, line := range strings.Split(rig.logged.String(), "\n") {
		if strings.HasPrefix(line, "renew: ") {
			renewals = append(renewals, line)
		}
	}
	if len(renewals) != 2 || !strings.Contains(renewals[0], "cause=poke email changed from") || !strings.Contains(renewals[1], "cause=poke verdict=entitled") {
		t.Errorf("renew lines %q, want the move and the verdict each with cause=poke", renewals)
	}
}

// A signature minted under the old state in the same second as the edit or
// the poke that made it stale, which its Expires cannot tell from one minted
// after, is renewed all the same rather than kept for after_days.
func TestSigningStaleInTheEditsOwnSecond(t *testing.T) {
	t.Run("an edit", func(t *testing.T) {
		rig := newRenewalRig(t, renewalBlock)
		pokes := freshPokes(t)
		session := rig.session("")
		minted := rig.sig("Legacy", 0)
		pokes.StampACL(time.Now())
		rig.wantReminted(rig.page(browser(minted, session)...), minted)
	})
	t.Run("a poke", func(t *testing.T) {
		rig := newRenewalRig(t, renewalBlock)
		pokes := freshPokes(t)
		rig.stub.title = "VINTAGE"
		session := rig.session("")
		minted := rig.sig("Legacy", 0)
		pokes.Poke(rig.hash, time.Now(), pokeWindow())
		fresh := rig.wantRenewed(rig.page(browser(minted, session)...), minted, session)
		if GetParamFromSig(fresh, "UserTier") != "Vintage" {
			t.Errorf("renewed at %q, want the tier the poke was for", GetParamFromSig(fresh, "UserTier"))
		}
	})
}

// wantResigned fails unless the request was served on a signature re-signed
// from old, with the same reader and Expires and the tier and flag given, and
// a request on it is left alone. It returns the new signature.
func (rig *renewalRig) wantResigned(got *served, old, session, tier, flag string) string {
	rig.t.Helper()
	fresh := setCookies(got.rec)[signatureCookie]
	if fresh == nil {
		rig.t.Fatalf("Set-Cookie %q, want a re-signed %s", got.rec.Header().Values("Set-Cookie"), signatureCookie)
	}
	_, valid := signatureIsValid(fresh.Value)
	if !valid || !got.reached || got.sig != fresh.Value {
		rig.t.Errorf("cookie valid %v, handler reached %v on it %v; want a valid signature served", valid, got.reached, got.sig == fresh.Value)
	}
	for _, key := range []string{"Expires", "UserEmail", "UserName"} {
		if GetParamFromSig(fresh.Value, key) != GetParamFromSig(old, key) {
			rig.t.Errorf("%s %q, want the old signature's %q", key, GetParamFromSig(fresh.Value, key), GetParamFromSig(old, key))
		}
	}
	if GetParamFromSig(fresh.Value, "UserTier") != tier || GetParamFromSig(fresh.Value, flag) != "true" {
		rig.t.Errorf("re-signed at %q with %s %q, want %q and the flag", GetParamFromSig(fresh.Value, "UserTier"), flag, GetParamFromSig(fresh.Value, flag), tier)
	}
	again := rig.page(browser(fresh.Value, session)...)
	if setCookies(again.rec)[signatureCookie] != nil || again.sig != fresh.Value {
		rig.t.Error("the re-signed signature was re-signed again")
	}
	return fresh.Value
}

// An edit of the access table reaches a reader Patreon does not renew: one
// old enough to renew with no session to renew from, one due or poked whose
// renewal Patreon does not answer. Each is re-signed here; one that ran out
// is not, since its Expires is kept.
func TestSigningReSignsAnEditPatreonDoesNotRenew(t *testing.T) {
	for _, tc := range []struct {
		name    string
		age     time.Duration
		session bool
		poked   bool
		resign  bool
	}{
		{"old enough, with no session", 9 * day, false, false, true},
		{"due, with Patreon down", 9 * day, true, false, true},
		{"poked, with Patreon down", 1 * day, true, true, true},
		{"run out, with Patreon down", 12 * day, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			pokes := freshPokes(t)
			files := loadAccessFiles(t, `{"Legacy":{"Search":{}}}`, `[]`)
			rig.stub.token = &stubAnswer{http.StatusInternalServerError, `{"errors":[{"title":"boom"}]}`}
			session := ""
			if tc.session {
				session = rig.session("")
			}
			old := rig.sig("Legacy", tc.age)
			if tc.poked {
				pokes.Poke(rig.hash, aSecondAgo(), pokeWindow())
			}
			files.set("acl", `{"Legacy":{"Search":{},"Upload":{}}}`)
			err := reloadACL(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			got := rig.page(browser(old, session)...)
			if !tc.resign {
				if setCookies(got.rec)[signatureCookie] != nil {
					t.Errorf("Set-Cookie %q, want no signature for one that ran out", got.rec.Header().Values("Set-Cookie"))
				}
				return
			}
			rig.wantResigned(got, old, session, "Legacy", "Upload")
			if !strings.Contains(rig.logged.String(), "cause=acl verdict=reminted") {
				t.Errorf("admin log %q does not tell the cause", rig.logged.String())
			}
		})
	}
}

// A grant edit reaches a grantee Patreon does not renew, with no session or
// with Patreon down: re-signed here at the tier and with the flags the grant
// gives now.
func TestSigningReSignsAGrantEditPatreonDoesNotRenew(t *testing.T) {
	for name, withSession := range map[string]bool{"with no session": false, "with Patreon down": true} {
		t.Run(name, func(t *testing.T) {
			rig := newRenewalRig(t, renewalBlock)
			freshPokes(t)
			rig.stub.token = &stubAnswer{http.StatusInternalServerError, `{"errors":[{"title":"boom"}]}`}
			files := loadAccessFiles(t, `{"Legacy":{"Search":{}},"Vintage":{"Search":{},"Upload":{}}}`,
				`[`+grantFor(rig.user.Email, "Legacy")+`]`)
			session := ""
			if withSession {
				session = rig.session("")
			}
			young := rig.sig("Legacy", 1*day)
			files.set("grants", `[`+grantFor(rig.user.Email, "Vintage")+`]`)
			err := reloadGrants(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			rig.wantResigned(rig.page(browser(young, session)...), young, session, "Vintage", "Upload")
			if !strings.Contains(rig.logged.String(), "cause=grant verdict=reminted") {
				t.Errorf("admin log %q does not tell the cause", rig.logged.String())
			}
		})
	}
}
