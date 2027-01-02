package alerts

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/timeseries"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	if os.Getenv("USERSTATE_TEST") == "" {
		t.Skip("USERSTATE_TEST not set; skipping DB integration test")
	}
	// USERSTATE_TEST_HOST, _PORT, _USER, _PASSWORD and _DB name the server,
	// each defaulting to the local one's.
	port, err := strconv.Atoi(testEnv("USERSTATE_TEST_PORT", "5432"))
	if err != nil {
		t.Fatalf("USERSTATE_TEST_PORT: %v", err)
	}
	cfg := timeseries.SQLConfig{
		Host: testEnv("USERSTATE_TEST_HOST", "127.0.0.1"), Port: port, User: testEnv("USERSTATE_TEST_USER", "mtgban"),
		Password: testEnv("USERSTATE_TEST_PASSWORD", "mtgban"), DBName: testEnv("USERSTATE_TEST_DB", "user_state"), SSLMode: "disable",
	}
	db, err := sql.Open("postgres", cfg.DSN())
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s, err := New(db)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

// testEnv is the named variable when it is set, empty included, else def.
func testEnv(name, def string) string {
	v, ok := os.LookupEnv(name)
	if !ok {
		return def
	}
	return v
}

// freshUser returns a user hash unique to the test with no rows behind it.
func freshUser(t *testing.T, s *Store) string {
	t.Helper()
	h := "test-" + t.Name()
	clean := func() {
		_, _ = s.db.Exec(`DELETE FROM alerts WHERE user_hash = $1`, h)
		_, _ = s.db.Exec(`DELETE FROM alert_channels WHERE user_hash = $1`, h)
		_, _ = s.db.Exec(`DELETE FROM alert_contacts WHERE user_hash = $1`, h)
	}
	clean()
	t.Cleanup(clean)
	return h
}

// cleanUser clears a fixed, hand-picked user hash before and after a test
// that cannot use freshUser because it shares its hash with the brief's
// literal test code.
func cleanUser(t *testing.T, s *Store, h string) {
	t.Helper()
	clean := func() {
		_, _ = s.db.Exec(`DELETE FROM alerts WHERE user_hash = $1`, h)
		_, _ = s.db.Exec(`DELETE FROM alert_channels WHERE user_hash = $1`, h)
		_, _ = s.db.Exec(`DELETE FROM alert_contacts WHERE user_hash = $1`, h)
	}
	clean()
	t.Cleanup(clean)
}

// waitForBlocked waits until Postgres shows a query waiting on holder's locks,
// and fails the test with why when none does.
func waitForBlocked(t *testing.T, s *Store, holder *sql.Tx, why string) {
	t.Helper()
	var pid int
	must(t, holder.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid))
	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiting int
		must(t, s.db.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, pid).Scan(&waiting))
		if waiting > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(why)
		}
		time.Sleep(time.Millisecond)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// claimFor files userHash's confirm mail to address as claimed at at, the
// claim a link minted for it names, and answers at.
func claimFor(t *testing.T, s *Store, userHash, address string, at time.Time) time.Time {
	t.Helper()
	at = at.Truncate(time.Microsecond)
	_, err := s.db.Exec(`
		INSERT INTO alert_confirm_sends (user_hash, address, sent_at) VALUES ($1, lower($2), $3)
		ON CONFLICT (user_hash, address) DO UPDATE SET sent_at = EXCLUDED.sent_at`, userHash, address, at)
	must(t, err)
	t.Cleanup(func() {
		_, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE user_hash = $1 AND address = lower($2)`, userHash, address)
	})
	return at
}

func TestContactUpsertAndRead(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	ctx := context.Background()

	_, found, err := s.Contact(ctx, h)
	if err != nil || found {
		t.Fatalf("missing contact: found=%v err=%v", found, err)
	}
	err = s.UpsertContact(ctx, Contact{UserHash: h, DiscordKnown: true, DiscordUserID: "123", Tier: "Legacy"})
	if err != nil {
		t.Fatalf("UpsertContact: %v", err)
	}
	c, found, err := s.Contact(ctx, h)
	if err != nil || !found {
		t.Fatalf("Contact after upsert: found=%v err=%v", found, err)
	}
	if c.DiscordUserID != "123" || c.Tier != "Legacy" {
		t.Fatalf("unexpected contact %+v", c)
	}

	// A verified login that knows Discord is unlinked clears the id.
	err = s.UpsertContact(ctx, Contact{UserHash: h, DiscordKnown: true, Tier: "Vintage"})
	if err != nil {
		t.Fatalf("UpsertContact clear: %v", err)
	}
	c, _, _ = s.Contact(ctx, h)
	if c.DiscordUserID != "" || c.Tier != "Vintage" {
		t.Fatalf("unexpected contact after clear %+v", c)
	}
}

// TestUpsertContactUnknownDiscordKeepsExistingID covers a login whose
// Patreon answer had no opinion on the Discord id at all.
func TestUpsertContactUnknownDiscordKeepsExistingID(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	ctx := context.Background()

	err := s.UpsertContact(ctx, Contact{UserHash: h, DiscordKnown: true, DiscordUserID: "222", Tier: "Legacy"})
	if err != nil {
		t.Fatalf("seed UpsertContact: %v", err)
	}
	err = s.UpsertContact(ctx, Contact{UserHash: h, DiscordKnown: false, DiscordUserID: "999", Tier: "Modern"})
	if err != nil {
		t.Fatalf("UpsertContact unknown: %v", err)
	}
	c, _, _ := s.Contact(ctx, h)
	if c.DiscordUserID != "222" {
		t.Fatalf("unknown-discord login changed the discord id: %+v", c)
	}
	if c.Tier != "Modern" {
		t.Fatalf("tier should still update: %+v", c)
	}
}

// TestUpsertContactExplicitEmptyClearsWhenKnownAndVerified covers the third
// case: a verified login that knows Discord is unlinked (empty id) clears it.
func TestUpsertContactExplicitEmptyClearsWhenKnownAndVerified(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	ctx := context.Background()

	err := s.UpsertContact(ctx, Contact{UserHash: h, DiscordKnown: true, DiscordUserID: "333", Tier: "Legacy"})
	if err != nil {
		t.Fatalf("seed UpsertContact: %v", err)
	}
	err = s.UpsertContact(ctx, Contact{UserHash: h, DiscordKnown: true, DiscordUserID: "", Tier: "Legacy"})
	if err != nil {
		t.Fatalf("UpsertContact clear: %v", err)
	}
	c, _, _ := s.Contact(ctx, h)
	if c.DiscordUserID != "" {
		t.Fatalf("known, verified empty id should clear: %+v", c)
	}
}

func TestEnsureContactKeepsDiscordID(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	ctx := context.Background()

	err := s.EnsureContact(ctx, h, "Modern")
	if err != nil {
		t.Fatalf("EnsureContact new: %v", err)
	}
	err = s.UpsertContact(ctx, Contact{UserHash: h, DiscordKnown: true, DiscordUserID: "9", Tier: "Modern"})
	if err != nil {
		t.Fatalf("UpsertContact: %v", err)
	}
	err = s.EnsureContact(ctx, h, "Legacy")
	if err != nil {
		t.Fatalf("EnsureContact existing: %v", err)
	}
	c, _, _ := s.Contact(ctx, h)
	if c.DiscordUserID != "9" || c.Tier != "Modern" {
		t.Fatalf("EnsureContact must only insert, tier stays login's: %+v", c)
	}
}

func seedContact(t *testing.T, s *Store, h string) {
	t.Helper()
	err := s.UpsertContact(context.Background(), Contact{UserHash: h, DiscordUserID: "1", DiscordKnown: true, Tier: "Legacy"})
	if err != nil {
		t.Fatal(err)
	}
}

func sample(h string) Alert {
	return Alert{
		UserHash: h, Game: "magic", CardID: "card-1", Side: SideBuylist, Condition: "NM",
		Stores: []string{"CK"}, ReferencePrice: 10,
		Above: Threshold{Kind: KindAbs, Value: 12}, Below: Threshold{Kind: KindPct, Value: 15},
		Delivery: DeliveryDiscord, Card: Card{Name: "Bolt", Set: "LEA", Number: "161", Finish: "nonfoil"},
		AboveArmed: true, BelowArmed: true,
	}
}

func TestCreateAndUpdateWriteArmedStateAndOrigin(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()

	a := sample(h)
	a.BelowArmed, a.Origin = false, "https://lorcana.mtgban.com"
	created, err := s.Create(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if !created.AboveArmed || created.BelowArmed || created.Origin != "https://lorcana.mtgban.com" {
		t.Fatalf("Create armed above=%v below=%v origin=%q", created.AboveArmed, created.BelowArmed, created.Origin)
	}
	edit := created
	edit.AboveArmed, edit.BelowArmed, edit.Origin = false, true, "https://mtgban.com"
	ok, err := s.Update(ctx, edit)
	if err != nil || !ok {
		t.Fatalf("Update: ok=%v err=%v", ok, err)
	}
	got, _, _ := s.Get(ctx, created.ID, h)
	if got.AboveArmed || !got.BelowArmed || got.Origin != "https://mtgban.com" {
		t.Fatalf("Update armed above=%v below=%v origin=%q", got.AboveArmed, got.BelowArmed, got.Origin)
	}
}

func TestQuantityRoundTrips(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()

	a := sample(h)
	a.Quantity = 4
	created, err := s.Create(ctx, a)
	if err != nil || created.Quantity != 4 {
		t.Fatalf("Create quantity=%d err=%v", created.Quantity, err)
	}
	active, err := s.ListActive(ctx, "magic", []Side{SideBuylist})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range active {
		if x.ID == created.ID && x.Quantity != 4 {
			t.Fatalf("ListActive quantity=%d", x.Quantity)
		}
	}
	edit := created
	edit.Quantity = 0
	ok, err := s.Update(ctx, edit)
	if err != nil || !ok {
		t.Fatalf("Update: ok=%v err=%v", ok, err)
	}
	got, _, _ := s.Get(ctx, created.ID, h)
	if got.Quantity != 0 {
		t.Fatalf("Update quantity=%d", got.Quantity)
	}
}

func TestCreateListGetDelete(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()

	price := 11.0
	a := sample(h)
	a.CreatedPrice = &price
	created, err := s.Create(ctx, a)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.ID == 0 || created.Status != StatusActive || !created.AboveArmed || !created.BelowArmed {
		t.Fatalf("unexpected created row %+v", created)
	}

	list, err := s.ListByUser(ctx, h, "magic")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListByUser: n=%d err=%v", len(list), err)
	}
	got := list[0]
	if got.CardID != "card-1" || got.Stores[0] != "CK" || got.Above.Value != 12 || got.Below.Kind != KindPct || *got.CreatedPrice != 11 || got.Card.Name != "Bolt" {
		t.Fatalf("round trip lost fields: %+v", got)
	}
	other, _ := s.ListByUser(ctx, h, "lorcana")
	if len(other) != 0 {
		t.Fatal("another game sees the alert")
	}
	n, _ := s.CountByUser(ctx, h, "magic")
	if n != 1 {
		t.Fatalf("CountByUser = %d, want 1", n)
	}

	_, found, _ := s.Get(ctx, created.ID, "someone-else")
	if found {
		t.Fatal("Get answered for another user")
	}
	ok, _ := s.Delete(ctx, created.ID, "someone-else")
	if ok {
		t.Fatal("Delete worked for another user")
	}
	ok, err = s.Delete(ctx, created.ID, h)
	if err != nil || !ok {
		t.Fatalf("Delete: ok=%v err=%v", ok, err)
	}
}

func TestUpdateRearmsAndSetStatus(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()

	created, err := s.Create(ctx, sample(h))
	if err != nil {
		t.Fatal(err)
	}
	// Disarm through the evaluator's write, then edit: Update writes the
	// armed state it is handed.
	fired := time.Now()
	_, err = s.SetState(ctx, created.ID, created.UpdatedAt, State{Status: StatusActive, AboveArmed: false, BelowArmed: true, LastFiredAt: &fired})
	if err != nil {
		t.Fatal(err)
	}
	edit := created
	edit.Above = Threshold{Kind: KindAbs, Value: 20}
	edit.Stores = []string{"CK", "SCG"}
	ok, err := s.Update(ctx, edit)
	if err != nil || !ok {
		t.Fatalf("Update: ok=%v err=%v", ok, err)
	}
	got, _, _ := s.Get(ctx, created.ID, h)
	if got.Above.Value != 20 || len(got.Stores) != 2 || !got.AboveArmed {
		t.Fatalf("Update did not apply or re-arm: %+v", got)
	}

	ok, _ = s.SetStatus(ctx, created.ID, h, StatusPaused)
	if !ok {
		t.Fatal("SetStatus paused")
	}
	got, _, _ = s.Get(ctx, created.ID, h)
	if got.Status != StatusPaused {
		t.Fatalf("status = %s, want paused", got.Status)
	}
}

// TestUpdateKeepsTheParkReason covers an edit to an email alert parked for
// want of an address: it stays parked for that reason, so the address that
// later arrives restores it with the rest.
func TestUpdateKeepsTheParkReason(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	id := parkedEmailAlert(t, s, h, "card-1", ParkNoAddress)
	edit, _, err := s.Get(ctx, id, h)
	must(t, err)
	edit.Above = Threshold{Kind: KindAbs, Value: 20}
	ok, err := s.Update(ctx, edit)
	if err != nil || !ok {
		t.Fatalf("Update: ok=%v err=%v", ok, err)
	}
	got, _, _ := s.Get(ctx, id, h)
	if got.Status != StatusUndeliverable || got.LastError != ParkNoAddress {
		t.Fatalf("edited parked alert: status %s, last_error %q", got.Status, got.LastError)
	}
	now := time.Now()
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "pat@example.com", Source: SourcePatreon, VerifiedAt: &now}))
	if st := alertStatus(t, s, h, id); st != StatusActive {
		t.Fatalf("status %s after an address arrived, want active", st)
	}
}

// TestUpdateToAnotherChannelUnparks covers an email alert parked
// undeliverable and edited to deliver by Discord: no address will restore
// it now, so the edit makes it active for the evaluator to judge afresh.
func TestUpdateToAnotherChannelUnparks(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	id := parkedEmailAlert(t, s, h, "card-1", ParkBounced)
	edit, _, err := s.Get(ctx, id, h)
	must(t, err)
	edit.Delivery = DeliveryDiscord
	ok, err := s.Update(ctx, edit)
	if err != nil || !ok {
		t.Fatalf("Update: ok=%v err=%v", ok, err)
	}
	got, _, _ := s.Get(ctx, id, h)
	if got.Status != StatusActive || got.LastError != "" {
		t.Fatalf("parked alert moved to Discord: status %s, last_error %q", got.Status, got.LastError)
	}
}

// TestUpdateKeepsTheChannelPark covers an edit to an alert parked for a
// channel the tier no longer allows: it stays parked by its channel, so
// allowing the channel again restores it.
func TestUpdateKeepsTheChannelPark(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	a := sample(h)
	a.Delivery = DeliveryEmail
	created, err := s.Create(ctx, a)
	must(t, err)
	_, err = s.MarkChannelDisallowed(ctx, h, "magic", []ChannelKind{ChannelDiscord})
	must(t, err)
	edit, _, err := s.Get(ctx, created.ID, h)
	must(t, err)
	edit.Above = Threshold{Kind: KindAbs, Value: 20}
	ok, err := s.Update(ctx, edit)
	if err != nil || !ok {
		t.Fatalf("Update: ok=%v err=%v", ok, err)
	}
	got, _, _ := s.Get(ctx, created.ID, h)
	if got.Status != StatusOverAllowance || got.LastError != channelParkReason {
		t.Fatalf("edited channel-parked alert: status %s, last_error %q", got.Status, got.LastError)
	}
	moved, err := s.MarkChannelDisallowed(ctx, h, "magic", []ChannelKind{ChannelDiscord, ChannelEmail})
	must(t, err)
	if len(moved) != 1 || moved[0].Status != StatusActive {
		t.Fatalf("allowing the channel again moved %+v, want the alert active", moved)
	}
}

func TestEventsLastPerAlert(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	created, _ := s.Create(ctx, sample(h))

	for i, p := range []float64{12, 13} {
		e := Event{AlertID: created.ID, FiredAt: time.Now().Add(time.Duration(i) * time.Minute), Threshold: "above", Store: "CK", Price: p, Delivered: true}
		err := s.AddEvent(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
	}
	last, err := s.LastEvents(ctx, []int64{created.ID})
	if err != nil || last[created.ID].Price != 13 {
		t.Fatalf("LastEvents = %+v err=%v", last, err)
	}
}

// TestReserveMailKeepsTheCeiling covers the mail ledger: it counts one
// user's mails in the last 24 hours, whatever happens to their alerts, a
// released reservation does not count, and concurrent reservations at the
// last slot let only one through.
func TestReserveMailKeepsTheCeiling(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	clean := func() {
		_, _ = s.db.Exec(`DELETE FROM alert_mails WHERE user_hash = $1 OR user_hash = $2`, h, h+"-other")
	}
	clean()
	t.Cleanup(clean)
	now := time.Now()
	reserve := func(user string, at time.Time) bool {
		t.Helper()
		_, ok, err := s.ReserveMail(ctx, user, at, 3)
		must(t, err)
		return ok
	}
	if !reserve(h, now.Add(-25*time.Hour)) || !reserve(h, now) || !reserve(h, now) {
		t.Fatal("reservations under the ceiling refused")
	}
	failed, ok, err := s.ReserveMail(ctx, h, now, 3)
	if err != nil || !ok {
		t.Fatalf("third mail in the day: %v %v", ok, err)
	}
	must(t, s.ReleaseMail(ctx, failed))
	// Deleting the user's alerts leaves the ledger as it was.
	a, err := s.Create(ctx, sample(h))
	must(t, err)
	_, err = s.Delete(ctx, a.ID, h)
	must(t, err)
	if !reserve(h, now) || reserve(h, now) {
		t.Fatal("ceiling of three in the day not kept")
	}
	if !reserve(h+"-other", now) {
		t.Fatal("another user's ledger is not this one's")
	}

	// A reservation racing another for the last slot waits for it, then
	// counts it: here the other holds the user's lock and takes the slot.
	_, err = s.db.Exec(`DELETE FROM alert_mails WHERE user_hash = $1`, h)
	must(t, err)
	reserve(h, now)
	reserve(h, now)
	other, err := s.db.BeginTx(ctx, nil)
	must(t, err)
	defer func() { _ = other.Rollback() }()
	_, err = other.Exec(`SELECT pg_advisory_xact_lock($1, hashtext($2))`, mailLockID, h)
	must(t, err)
	result := make(chan bool, 1)
	go func() {
		_, ok, err := s.ReserveMail(ctx, h, now, 3)
		result <- ok && err == nil
	}()
	waitForBlocked(t, s, other, "reservation did not wait for the one holding the lock")
	_, err = other.Exec(`INSERT INTO alert_mails (user_hash, sent_at) VALUES ($1, $2)`, h, now)
	must(t, err)
	must(t, other.Commit())
	if <-result {
		t.Fatal("both reservations took the last slot")
	}
}

// TestNewLedgerBackfillsTheDay covers the deploy that creates alert_mails:
// it starts with the last day's mails as alert events counted them, one
// per message id, and a later start adds nothing.
func TestNewLedgerBackfillsTheDay(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	a, err := s.Create(ctx, sample(h))
	must(t, err)
	now := time.Now()
	for _, e := range []Event{
		{AlertID: a.ID, FiredAt: now, Threshold: "above", Store: "CK", Price: 1, Delivered: true, MessageID: "m1"},
		{AlertID: a.ID, FiredAt: now, Threshold: "below", Store: "SCG", Price: 2, Delivered: true, MessageID: "m1"},
		{AlertID: a.ID, FiredAt: now, Threshold: "above", Store: "CK", Price: 3, Delivered: true, MessageID: "m2"},
		{AlertID: a.ID, FiredAt: now.Add(-25 * time.Hour), Threshold: "above", Store: "CK", Price: 4, Delivered: true, MessageID: "m0"},
		{AlertID: a.ID, FiredAt: now, Threshold: "above", Store: "CK", Price: 5, Delivered: false},
	} {
		must(t, s.AddEvent(ctx, e))
	}
	_, err = s.db.ExecContext(ctx, `DROP TABLE alert_mails`)
	must(t, err)
	count := func() int {
		t.Helper()
		var n int
		must(t, s.db.QueryRowContext(ctx, `SELECT count(*) FROM alert_mails WHERE user_hash = $1`, h).Scan(&n))
		return n
	}
	for range 2 {
		_, err = New(s.db)
		must(t, err)
		if n := count(); n != 2 {
			t.Fatalf("ledger holds %d of the user's mails, want 2", n)
		}
	}
}

func TestListActiveJoinsContact(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	a, _ := s.Create(ctx, sample(h))
	r := sample(h)
	r.Side = SideRetail
	_, _ = s.Create(ctx, r)
	paused, _ := s.Create(ctx, sample(h))
	_, _ = s.SetStatus(ctx, paused.ID, h, StatusPaused)

	active, err := s.ListActive(ctx, "magic", []Side{SideBuylist})
	if err != nil {
		t.Fatal(err)
	}
	var mine []ActiveAlert
	for _, x := range active {
		if x.UserHash == h {
			mine = append(mine, x)
		}
	}
	if len(mine) != 1 || mine[0].ID != a.ID || mine[0].Contact.DiscordUserID != "1" || mine[0].Contact.Tier != "Legacy" {
		t.Fatalf("active = %+v", mine)
	}
}

func TestSetStateSkipsPausedRows(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	a, _ := s.Create(ctx, sample(h))
	_, _ = s.SetStatus(ctx, a.ID, h, StatusPaused)
	paused, _, _ := s.Get(ctx, a.ID, h)
	ok, err := s.SetState(ctx, a.ID, paused.UpdatedAt, State{Status: StatusUnresolvable})
	if err != nil || ok {
		t.Fatalf("SetState touched a paused row: ok=%v err=%v", ok, err)
	}
}

func TestSetStateSkipsRowsEditedSinceListed(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	listed, _ := s.Create(ctx, sample(h))
	edit := listed
	edit.Above = Threshold{Kind: KindAbs, Value: 20}
	ok, err := s.Update(ctx, edit)
	if err != nil || !ok {
		t.Fatalf("Update: ok=%v err=%v", ok, err)
	}
	ok, err = s.SetState(ctx, listed.ID, listed.UpdatedAt, State{Status: StatusActive, AboveArmed: true, BelowArmed: true})
	if err != nil || ok {
		t.Fatalf("SetState overwrote an edit made after the listing: ok=%v err=%v", ok, err)
	}
}

func TestMarkOverAllowanceKeepsTheNewest(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	var ids []int64
	for i := 0; i < 3; i++ {
		a, _ := s.Create(ctx, sample(h))
		ids = append(ids, a.ID)
	}
	moved, err := s.MarkOverAllowance(ctx, h, "magic", 2)
	if err != nil || len(moved) != 1 || moved[0].ID != ids[0] || moved[0].Status != StatusOverAllowance ||
		moved[0].Card.Name != "Bolt" || moved[0].Side != SideBuylist || moved[0].Condition != "NM" {
		t.Fatalf("mark: moved=%+v err=%v", moved, err)
	}
	oldest, _, _ := s.Get(ctx, ids[0], h)
	newest, _, _ := s.Get(ctx, ids[2], h)
	if oldest.Status != StatusOverAllowance || newest.Status != StatusActive {
		t.Fatalf("oldest=%s newest=%s", oldest.Status, newest.Status)
	}
	moved, _ = s.MarkOverAllowance(ctx, h, "magic", 0)
	if len(moved) != 2 || moved[0].ID != ids[2] || moved[1].ID != ids[1] {
		t.Fatalf("park all: moved=%+v, want the two still active, newest first", moved)
	}
	moved, _ = s.MarkOverAllowance(ctx, h, "magic", 5)
	if len(moved) != 3 || moved[0].Status != StatusActive {
		t.Fatalf("restore: moved=%+v, want all three back", moved)
	}
	oldest, _, _ = s.Get(ctx, ids[0], h)
	if oldest.Status != StatusActive {
		t.Fatalf("not restored: %s", oldest.Status)
	}
}

func TestPruneEvents(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	a, _ := s.Create(ctx, sample(h))
	old := Event{AlertID: a.ID, FiredAt: time.Now().Add(-100 * 24 * time.Hour), Threshold: "above", Store: "CK", Price: 1, Delivered: true}
	_ = s.AddEvent(ctx, old)
	_ = s.AddEvent(ctx, Event{AlertID: a.ID, FiredAt: time.Now(), Threshold: "above", Store: "CK", Price: 2, Delivered: true})
	n, err := s.PruneEvents(ctx, time.Now().Add(-90*24*time.Hour))
	if err != nil || n < 1 {
		t.Fatalf("prune: n=%d err=%v", n, err)
	}
	last, _ := s.LastEvents(ctx, []int64{a.ID})
	if last[a.ID].Price != 2 {
		t.Fatalf("pruned the wrong row: %+v", last[a.ID])
	}
}

func TestUsersWithAlertsIncludesParked(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	a, _ := s.Create(ctx, sample(h))
	_, err := s.MarkOverAllowance(ctx, h, "magic", 0)
	if err != nil {
		t.Fatal(err)
	}
	got, _, _ := s.Get(ctx, a.ID, h)
	if got.Status != StatusOverAllowance {
		t.Fatalf("not parked: %s", got.Status)
	}
	find := func() (Contact, bool) {
		users, err := s.UsersWithAlerts(ctx, "magic")
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range users {
			if c.UserHash == h {
				return c, true
			}
		}
		return Contact{}, false
	}
	c, ok := find()
	if !ok || c.Tier != "Legacy" || c.DiscordUserID != "1" {
		t.Fatalf("parked user missing or wrong: %+v ok=%v", c, ok)
	}
	_, err = s.SetStatus(ctx, a.ID, h, StatusPaused)
	if err != nil {
		t.Fatal(err)
	}
	_, ok = find()
	if ok {
		t.Fatal("user with only a paused alert listed")
	}
	users, _ := s.UsersWithAlerts(ctx, "lorcana")
	for _, c := range users {
		if c.UserHash == h {
			t.Fatal("listed under another game")
		}
	}
}

// TestUsersWithAlertsAndListActiveCarryUpdatedAt covers the evaluator's
// staleness check: both queries must return the contact's login time.
func TestUsersWithAlertsAndListActiveCarryUpdatedAt(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	before, _, _ := s.Contact(ctx, h)
	if before.UpdatedAt.IsZero() {
		t.Fatal("seeded contact has a zero updated_at")
	}
	a, _ := s.Create(ctx, sample(h))

	users, err := s.UsersWithAlerts(ctx, "magic")
	if err != nil {
		t.Fatal(err)
	}
	var found Contact
	var ok bool
	for _, c := range users {
		if c.UserHash == h {
			found, ok = c, true
		}
	}
	if !ok || !found.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("UsersWithAlerts updated_at = %v, want %v (found=%v)", found.UpdatedAt, before.UpdatedAt, ok)
	}

	active, err := s.ListActive(ctx, "magic", []Side{SideBuylist})
	if err != nil {
		t.Fatal(err)
	}
	var row ActiveAlert
	ok = false
	for _, x := range active {
		if x.ID == a.ID {
			row, ok = x, true
		}
	}
	if !ok || !row.Contact.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("ListActive contact updated_at = %v, want %v (found=%v)", row.Contact.UpdatedAt, before.UpdatedAt, ok)
	}
}

func TestClaimFireComparesAndSets(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	a, _ := s.Create(ctx, sample(h))

	ok, err := s.ClaimFire(ctx, a.ID, a.UpdatedAt, false, true, false, true)
	if err != nil || ok {
		t.Fatalf("stale flags claimed: ok=%v err=%v", ok, err)
	}
	ok, err = s.ClaimFire(ctx, a.ID, a.UpdatedAt.Add(-time.Second), true, true, false, true)
	if err != nil || ok {
		t.Fatalf("stale updated_at claimed: ok=%v err=%v", ok, err)
	}
	got, _, _ := s.Get(ctx, a.ID, h)
	if !got.AboveArmed || !got.BelowArmed || got.LastFiredAt != nil {
		t.Fatalf("failed claim changed the row: %+v", got)
	}

	ok, err = s.ClaimFire(ctx, a.ID, a.UpdatedAt, true, true, false, true)
	if err != nil || !ok {
		t.Fatalf("matching claim refused: ok=%v err=%v", ok, err)
	}
	got, _, _ = s.Get(ctx, a.ID, h)
	if got.AboveArmed || !got.BelowArmed || got.LastFiredAt != nil {
		t.Fatalf("claim wrote %+v", got)
	}
	ok, _ = s.ClaimFire(ctx, a.ID, a.UpdatedAt, true, true, false, true)
	if ok {
		t.Fatal("second claim of the same crossing succeeded")
	}
}

func TestChannelsResolveUserOverPatreonAndSkipDisabled(t *testing.T) {
	s := testStore(t)
	cleanUser(t, s, "u1")
	ctx := context.Background()
	if err := s.UpsertContact(ctx, Contact{UserHash: "u1", Tier: "Legacy", DiscordKnown: true, DiscordUserID: "d1"}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: "u1", Kind: ChannelEmail, Address: "ann@patreon.example", Source: SourcePatreon, VerifiedAt: &now}))
	ch, ok, err := s.ChannelFor(ctx, "u1", ChannelEmail)
	if err != nil || !ok || ch.Address != "ann@patreon.example" || ch.Source != SourcePatreon {
		t.Fatalf("patreon fallback: %+v %v %v", ch, ok, err)
	}
	must(t, s.UpsertChannel(ctx, Channel{UserHash: "u1", Kind: ChannelEmail, Address: "ann@other.example", Source: SourceUser}))
	ch, _, _ = s.ChannelFor(ctx, "u1", ChannelEmail)
	if ch.Source != SourcePatreon {
		t.Fatalf("unverified user row must not win: %+v", ch)
	}
	claimed := claimFor(t, s, "u1", "ann@other.example", now)
	ok, err = s.SetChannelVerified(ctx, "u1", ChannelEmail, SourceUser, "ann@other.example", claimed, now)
	if err != nil || !ok {
		t.Fatalf("verify: %v %v", ok, err)
	}
	ch, _, _ = s.ChannelFor(ctx, "u1", ChannelEmail)
	if ch.Address != "ann@other.example" {
		t.Fatalf("verified user row must win: %+v", ch)
	}
	must(t, s.DisableChannel(ctx, "u1", ChannelEmail, SourceUser, "bounced", now))
	ch, _, _ = s.ChannelFor(ctx, "u1", ChannelEmail)
	if ch.Source != SourcePatreon {
		t.Fatalf("disabled user row must fall back: %+v", ch)
	}
	must(t, s.DisableChannel(ctx, "u1", ChannelEmail, SourcePatreon, "unsubscribed", now))
	if _, ok, _ := s.ChannelFor(ctx, "u1", ChannelEmail); ok {
		t.Fatal("both disabled must give none")
	}
	// Discord reads through the legacy column when no row exists.
	d, ok, _ := s.ChannelFor(ctx, "u1", ChannelDiscord)
	if !ok || d.Address != "d1" || d.VerifiedAt == nil {
		t.Fatalf("discord read-through: %+v %v", d, ok)
	}
	// An explicit, disabled discord row beats the legacy fallback: disabled means none.
	must(t, s.UpsertChannel(ctx, Channel{UserHash: "u1", Kind: ChannelDiscord, Address: "d1", Source: SourcePatreon, VerifiedAt: &now}))
	must(t, s.DisableChannel(ctx, "u1", ChannelDiscord, SourcePatreon, "opted out", now))
	if _, ok, _ := s.ChannelFor(ctx, "u1", ChannelDiscord); ok {
		t.Fatal("disabled discord row must not fall back to the legacy column")
	}
}

func TestChannelByAddressAndPrune(t *testing.T) {
	s := testStore(t)
	cleanUser(t, s, "u2")
	ctx := context.Background()
	must(t, s.UpsertContact(ctx, Contact{UserHash: "u2", Tier: "Legacy"}))
	must(t, s.UpsertChannel(ctx, Channel{UserHash: "u2", Kind: ChannelEmail, Address: "Bob@Example.com", Source: SourceUser}))
	rows, err := s.ChannelByAddress(ctx, ChannelEmail, "bob@example.com")
	if err != nil || len(rows) != 1 || rows[0].UserHash != "u2" {
		t.Fatalf("by address: %+v %v", rows, err)
	}
	n, err := s.PruneUnverifiedChannels(ctx, time.Now().Add(time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
	if rows, _ := s.ChannelByAddress(ctx, ChannelEmail, "bob@example.com"); len(rows) != 0 {
		t.Fatal("pruned row still there")
	}
}

func TestChannelsDisabledSince(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	now := time.Now()
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "d@example.com", Source: SourcePatreon}))

	before, after := now.Add(-time.Minute), now.Add(time.Minute)
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourcePatreon, "bounced", now))
	n, err := s.ChannelsDisabledSince(ctx, before, after)
	if err != nil || n != 1 {
		t.Fatalf("disabled since before: %d %v", n, err)
	}
	n, err = s.ChannelsDisabledSince(ctx, after, after.Add(time.Minute))
	if err != nil || n != 0 {
		t.Fatalf("disabled since after: %d %v", n, err)
	}
	n, err = s.ChannelsDisabledSince(ctx, before.Add(-time.Minute), before)
	if err != nil || n != 0 {
		t.Fatalf("disabled at or after until counted: %d %v", n, err)
	}

	_, err = s.EnableChannel(ctx, h, ChannelEmail, SourcePatreon)
	must(t, err)
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourcePatreon, "unsubscribed", now))
	n, err = s.ChannelsDisabledSince(ctx, before, after)
	if err != nil || n != 0 {
		t.Fatalf("a reason other than bounced/complained must not count: %d %v", n, err)
	}
}

// TestSetChannelVerifiedChecksAddressAndEnables covers the confirm link:
// it verifies only the address it was minted for, and clears a bounce.
func TestSetChannelVerifiedChecksAddressAndEnables(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	now := time.Now()
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "bob@example.com", Source: SourceUser}))
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourceUser, "bounced", now))
	claimed := claimFor(t, s, h, "bob@example.com", now)
	ok, err := s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, "other@example.com", claimed, now)
	if err != nil || ok {
		t.Fatalf("stale address verified: %v %v", ok, err)
	}
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, "Bob@Example.com", claimed, now)
	if err != nil || !ok {
		t.Fatalf("verify: %v %v", ok, err)
	}
	chans, err := s.Channels(ctx, h)
	if err != nil || len(chans) != 1 || !chans[0].Active() || chans[0].DisabledReason != "" {
		t.Fatalf("verified row: %+v err=%v", chans, err)
	}
}

// TestUpsertChannelNewAddressSurvivesThePrune covers an old verified row
// changed to a new address: it counts as new, so the prune keeps it.
func TestUpsertChannelNewAddressSurvivesThePrune(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	now := time.Now()
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "old@example.com", Source: SourceUser, VerifiedAt: &now}))
	_, err := s.db.ExecContext(ctx, `UPDATE alert_channels SET created_at = now() - interval '10 days' WHERE user_hash = $1`, h)
	must(t, err)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "new@example.com", Source: SourceUser}))
	_, err = s.PruneUnverifiedChannels(ctx, now.Add(-unverifiedChannelMaxAge))
	must(t, err)
	chans, err := s.Channels(ctx, h)
	if err != nil || len(chans) != 1 || chans[0].Address != "new@example.com" || chans[0].VerifiedAt != nil {
		t.Fatalf("changed address pruned or still verified: %+v err=%v", chans, err)
	}
	// The same row left unverified past the age is pruned.
	_, err = s.db.ExecContext(ctx, `UPDATE alert_channels SET created_at = now() - interval '10 days' WHERE user_hash = $1`, h)
	must(t, err)
	_, err = s.PruneUnverifiedChannels(ctx, now.Add(-unverifiedChannelMaxAge))
	must(t, err)
	if chans, _ := s.Channels(ctx, h); len(chans) != 0 {
		t.Fatalf("stale unverified row kept: %+v", chans)
	}
}

// parkedEmailAlert creates an email alert parked undeliverable for reason.
func parkedEmailAlert(t *testing.T, s *Store, h, cardID, reason string) int64 {
	t.Helper()
	ctx := context.Background()
	a := sample(h)
	a.CardID, a.Delivery = cardID, DeliveryEmail
	created, err := s.Create(ctx, a)
	must(t, err)
	_, err = s.db.ExecContext(ctx, `UPDATE alerts SET status = 'undeliverable', last_error = $2 WHERE id = $1`, created.ID, reason)
	must(t, err)
	return created.ID
}

func alertStatus(t *testing.T, s *Store, h string, id int64) Status {
	t.Helper()
	a, ok, err := s.Get(context.Background(), id, h)
	if err != nil || !ok {
		t.Fatalf("get %d: %v %v", id, ok, err)
	}
	return a.Status
}

// TestEnableChannelRestoresParkedEmailAlerts covers Enable after an
// unsubscribe: alerts parked for the address come back, others stay.
func TestEnableChannelRestoresParkedEmailAlerts(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	now := time.Now()
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "pat@example.com", Source: SourcePatreon, VerifiedAt: &now}))
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourcePatreon, ReasonUnsubscribed, now))
	unsub := parkedEmailAlert(t, s, h, "card-1", ParkUnsubscribed)
	other := parkedEmailAlert(t, s, h, "card-2", "this address refused our mail")

	// A Discord enable leaves email alerts alone.
	_, err := s.EnableChannel(ctx, h, ChannelDiscord, SourcePatreon)
	must(t, err)
	if alertStatus(t, s, h, unsub) != StatusUndeliverable {
		t.Fatal("discord enable restored an email alert")
	}
	_, err = s.EnableChannel(ctx, h, ChannelEmail, SourcePatreon)
	must(t, err)
	if alertStatus(t, s, h, unsub) != StatusActive || alertStatus(t, s, h, other) != StatusUndeliverable {
		t.Fatalf("after enable: %s %s", alertStatus(t, s, h, unsub), alertStatus(t, s, h, other))
	}
}

// TestSetChannelVerifiedRestoresParkedEmailAlerts covers a first address
// confirmed after "no confirmed email address", and an unsubscribed row an
// old confirm link must not turn back on.
func TestSetChannelVerifiedRestoresParkedEmailAlerts(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	now := time.Now()
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "me@example.com", Source: SourceUser}))
	noAddr := parkedEmailAlert(t, s, h, "card-1", ParkNoAddress)
	claimed := claimFor(t, s, h, "me@example.com", now)
	ok, err := s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, "other@example.com", claimed, now)
	if err != nil || ok || alertStatus(t, s, h, noAddr) != StatusUndeliverable {
		t.Fatalf("unmatched confirm restored: %v %v", ok, err)
	}
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, "me@example.com", claimed, now)
	if err != nil || !ok || alertStatus(t, s, h, noAddr) != StatusActive {
		t.Fatalf("confirm: %v %v status %s", ok, err, alertStatus(t, s, h, noAddr))
	}

	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourceUser, ReasonUnsubscribed, now))
	unsub := parkedEmailAlert(t, s, h, "card-2", ParkUnsubscribed)
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, "me@example.com", claimed, now)
	if err != nil || ok || alertStatus(t, s, h, unsub) != StatusUndeliverable {
		t.Fatalf("old confirm link undid an unsubscribe: %v %v", ok, err)
	}
}

// TestComplainedChannelStaysDisabled covers a row marked as spam: a later
// bounce or unsubscribe keeps the complaint and its time, and a confirm
// link no longer turns it back on.
func TestComplainedChannelStaysDisabled(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	first := time.Now().Add(-time.Hour).Truncate(time.Second)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "me@example.com", Source: SourceUser, VerifiedAt: &first}))
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourceUser, ReasonComplained, first))
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "pat@example.com", Source: SourcePatreon, VerifiedAt: &first}))
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourcePatreon, ReasonComplained, first))
	parked := parkedEmailAlert(t, s, h, "card-1", ParkComplained)
	for _, reason := range []string{ReasonBounced, ReasonUnsubscribed} {
		must(t, s.DisableChannel(ctx, h, ChannelEmail, SourceUser, reason, time.Now()))
		chans, err := s.Channels(ctx, h)
		must(t, err)
		if chans[0].DisabledReason != ReasonComplained || chans[0].DisabledAt == nil || !chans[0].DisabledAt.Equal(first) {
			t.Fatalf("after %s: %+v", reason, chans[0])
		}
	}
	claimed := claimFor(t, s, h, "me@example.com", first)
	ok, err := s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, "me@example.com", claimed, time.Now())
	if err != nil || ok || alertStatus(t, s, h, parked) != StatusUndeliverable {
		t.Fatalf("confirm link undid a complaint: %v %v", ok, err)
	}
	// Enable refuses it too, whatever the caller read before.
	ok, err = s.EnableChannel(ctx, h, ChannelEmail, SourcePatreon)
	if err != nil || ok || alertStatus(t, s, h, parked) != StatusUndeliverable {
		t.Fatalf("enable undid a complaint: %v %v", ok, err)
	}
}

// TestUnsubscribedChannelOutlastsABounce covers a bounce reported after an
// unsubscribe: the row stays unsubscribed, with its time, so no confirm
// link or resend brings mail back; a complaint still overrides it.
func TestUnsubscribedChannelOutlastsABounce(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	first := time.Now().Add(-time.Hour).Truncate(time.Second)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "me@example.com", Source: SourceUser, VerifiedAt: &first}))
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourceUser, ReasonUnsubscribed, first))
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourceUser, ReasonBounced, time.Now()))
	chans, err := s.Channels(ctx, h)
	must(t, err)
	if chans[0].DisabledReason != ReasonUnsubscribed || chans[0].DisabledAt == nil || !chans[0].DisabledAt.Equal(first) {
		t.Fatalf("after a bounce: %+v", chans[0])
	}
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourceUser, ReasonComplained, time.Now()))
	chans, err = s.Channels(ctx, h)
	must(t, err)
	if chans[0].DisabledReason != ReasonComplained {
		t.Fatalf("after a complaint: %+v", chans[0])
	}
}

// TestWithdrawnReplacementStaysPut covers a replacement taken back: its link
// no longer moves the row and it no longer shows as pending, though it still
// holds its address's hourly slot.
func TestWithdrawnReplacementStaysPut(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	addr := "typo-" + strings.ToLower(t.Name()) + "@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE address = $1`, addr) }
	clean()
	t.Cleanup(clean)
	now := time.Now()
	verified := now.Add(-4 * time.Hour)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "old@example.com", Source: SourceUser, VerifiedAt: &verified}))
	claimedAt, claimed, err := s.StageEmail(ctx, h, addr)
	if err != nil || !claimed {
		t.Fatalf("claim: %v %v", claimed, err)
	}
	kept, err := s.WithdrawPending(ctx, h, "OLD@example.com")
	if err != nil || !kept {
		t.Fatalf("withdraw: %v %v", kept, err)
	}

	_, ok, err := s.PendingEmail(ctx, h, now.Add(-24*time.Hour))
	if err != nil || ok {
		t.Fatalf("withdrawn replacement still pending: %v %v", ok, err)
	}
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, addr, claimedAt, time.Now())
	if err != nil || ok {
		t.Fatalf("withdrawn link moved the row: %v %v", ok, err)
	}
	chans, err := s.Channels(ctx, h)
	if err != nil || len(chans) != 1 || chans[0].Address != "old@example.com" || !chans[0].Active() {
		t.Fatalf("row after the withdrawn link: %+v %v", chans, err)
	}
	_, claimed, err = s.ClaimConfirmSend(ctx, "someone-else", addr)
	if err != nil || claimed {
		t.Fatalf("withdrawn request freed the hourly slot: %v %v", claimed, err)
	}
}

// TestFinalDisableWithdrawsPendingDB covers a replacement waiting on a row
// that is then unsubscribed, or marked as spam: no link can move that row,
// so the replacement is withdrawn with it and no longer shows as pending.
func TestFinalDisableWithdrawsPendingDB(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	clean := func() {
		_, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE user_hash = $1`, h)
		_, _ = s.db.Exec(`DELETE FROM alert_channels WHERE user_hash = $1`, h)
	}
	clean()
	t.Cleanup(clean)
	for _, name := range []string{"unsubscribe", "complaint"} {
		clean()
		verified := time.Now().Add(-4 * time.Hour)
		must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "old@example.com", Source: SourceUser, VerifiedAt: &verified}))
		addr := name + "-" + strings.ToLower(t.Name()) + "@example.com"
		_, claimed, err := s.StageEmail(ctx, h, addr)
		if err != nil || !claimed {
			t.Fatalf("%s: stage: %v %v", name, claimed, err)
		}
		if name == "unsubscribe" {
			must(t, s.UnsubscribeEmail(ctx, h, time.Now()))
		} else {
			_, err = s.DisableAndPark(ctx, h, ChannelEmail, SourceUser, "old@example.com", ReasonComplained, ParkComplained, time.Now())
			must(t, err)
		}
		_, pending, err := s.PendingEmail(ctx, h, time.Now().Add(-24*time.Hour))
		if err != nil || pending {
			t.Fatalf("%s: replacement still pending: %v %v", name, pending, err)
		}
	}
}

// withdrawingStore withdraws a user's pending replacement right after a
// resend reads it, as the working address entered again just then would.
type withdrawingStore struct {
	*Store
	keep string
}

func (w withdrawingStore) PendingEmail(ctx context.Context, userHash string, since time.Time) (string, bool, error) {
	address, found, err := w.Store.PendingEmail(ctx, userHash, since)
	if err != nil {
		return "", false, err
	}
	_, err = w.WithdrawPending(ctx, userHash, w.keep)
	return address, found, err
}

// TestResendAfterAWithdrawalDB covers a resend racing the working address
// entered again: the replacement it read is withdrawn by the time it
// claims, so it mails nothing and the request stays withdrawn.
func TestResendAfterAWithdrawalDB(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	h := testHash("a@b.com")
	cleanUser(t, s, h)
	seedContact(t, s, h)
	addr := "typo-" + strings.ToLower(t.Name()) + "@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE address = $1`, addr) }
	clean()
	t.Cleanup(clean)
	now := time.Now()
	verified := now.Add(-4 * time.Hour)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "old@example.com", Source: SourceUser, VerifiedAt: &verified}))
	claimFor(t, s, h, addr, now.Add(-2*time.Hour))

	sent := []sentConfirm{}
	api := testChannelAPI(withdrawingStore{Store: s, keep: "old@example.com"}, &sent, nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, channelRequest("POST", "/api/alerts/channels/email/resend", `{}`, testCaller("a@b.com", "Legacy")))
	if w.Code != http.StatusNotFound || len(sent) != 0 {
		t.Fatalf("resend of a withdrawn replacement = %d %s sent=%+v", w.Code, w.Body, sent)
	}
	var withdrawn bool
	must(t, s.db.QueryRowContext(ctx, `SELECT withdrawn FROM alert_confirm_sends WHERE user_hash = $1 AND address = $2`, h, addr).Scan(&withdrawn))
	if !withdrawn {
		t.Fatal("resend claimed the withdrawn replacement back")
	}
}

// unsubscribingStore unsubscribes the user right after a resend reads
// their pending replacement, as the unsubscribe link clicked just then would.
type unsubscribingStore struct{ *Store }

func (u unsubscribingStore) PendingEmail(ctx context.Context, userHash string, since time.Time) (string, bool, error) {
	address, found, err := u.Store.PendingEmail(ctx, userHash, since)
	if err != nil {
		return "", false, err
	}
	return address, found, u.UnsubscribeEmail(ctx, userHash, time.Now())
}

// TestResendAfterAnUnsubscribeDB covers a resend racing an unsubscribe of
// the pending row it read: the claim, under the user's lock, finds the row
// unsubscribed and its request withdrawn, so nothing is mailed.
func TestResendAfterAnUnsubscribeDB(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	h := testHash("a@b.com")
	cleanUser(t, s, h)
	seedContact(t, s, h)
	addr := "pending-" + strings.ToLower(t.Name()) + "@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE address = $1`, addr) }
	clean()
	t.Cleanup(clean)
	_, claimed, err := s.StageEmail(ctx, h, addr)
	if err != nil || !claimed {
		t.Fatalf("stage: %v %v", claimed, err)
	}
	// The first mail went over an hour ago.
	_, err = s.db.ExecContext(ctx, `UPDATE alert_confirm_sends SET sent_at = sent_at - interval '2 hours' WHERE address = $1`, addr)
	must(t, err)

	sent := []sentConfirm{}
	api := testChannelAPI(unsubscribingStore{s}, &sent, nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, channelRequest("POST", "/api/alerts/channels/email/resend", `{}`, testCaller("a@b.com", "Legacy")))
	if w.Code != http.StatusNotFound || len(sent) != 0 {
		t.Fatalf("resend after the unsubscribe = %d %s sent=%+v", w.Code, w.Body, sent)
	}
	var withdrawn bool
	must(t, s.db.QueryRowContext(ctx, `SELECT withdrawn FROM alert_confirm_sends WHERE user_hash = $1 AND address = $2`, h, addr).Scan(&withdrawn))
	if !withdrawn {
		t.Fatal("resend claimed the unsubscribed row's request back")
	}
}

// confirmingStore confirms the user's replacement right after the page's
// read of their rows, as its link clicked just then would.
type confirmingStore struct {
	*Store
	address string
	claimed time.Time
	done    bool
}

func (c *confirmingStore) Channels(ctx context.Context, userHash string) ([]Channel, error) {
	rows, err := c.Store.Channels(ctx, userHash)
	if err != nil || c.done {
		return rows, err
	}
	c.done = true
	_, err = c.SetChannelVerified(ctx, userHash, ChannelEmail, SourceUser, c.address, c.claimed, time.Now())
	return rows, err
}

// TestReenterWorkingAddressAfterAMoveDB covers the working address entered
// again while its replacement's link moves the row: the withdrawal, under
// the user's lock, finds the row at the replacement, withdraws nothing,
// and the answer is the row as it now stands.
func TestReenterWorkingAddressAfterAMoveDB(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	h := testHash("a@b.com")
	cleanUser(t, s, h)
	seedContact(t, s, h)
	addr := "next-" + strings.ToLower(t.Name()) + "@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE user_hash = $1`, h) }
	clean()
	t.Cleanup(clean)
	verified := time.Now().Add(-4 * time.Hour)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "old@example.com", Source: SourceUser, VerifiedAt: &verified}))
	at, claimed, err := s.StageEmail(ctx, h, addr)
	if err != nil || !claimed {
		t.Fatalf("stage: %v %v", claimed, err)
	}

	api := testChannelAPI(&confirmingStore{Store: s, address: addr, claimed: at}, &[]sentConfirm{}, nil)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, channelRequest("POST", "/api/alerts/channels/email", `{"address":"old@example.com"}`, testCaller("a@b.com", "Legacy")))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"address":"`+addr+`"`) {
		t.Fatalf("working address entered again = %d %s", w.Code, w.Body)
	}
	chans, err := s.Channels(ctx, h)
	if err != nil || len(chans) != 1 || chans[0].Address != addr || !chans[0].Active() {
		t.Fatalf("row after the move: %+v %v", chans, err)
	}
}

// TestConfirmMovesAVerifiedRowToItsReplacement covers a change of address:
// the verified row stays and shows its replacement as pending, another
// user asking for the same address takes nothing from this one, and only
// the requested address's link moves the row.
func TestConfirmMovesAVerifiedRowToItsReplacement(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	addr := "new-" + strings.ToLower(t.Name()) + "@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE address = $1`, addr) }
	clean()
	t.Cleanup(clean)
	now := time.Now()
	verified := now.Add(-4 * time.Hour)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "old@example.com", Source: SourceUser, VerifiedAt: &verified}))
	claimedAt := claimFor(t, s, h, strings.ToUpper(addr), now.Add(-2*time.Hour))
	claimFor(t, s, "someone-else", addr, now)
	pending, ok, err := s.PendingEmail(ctx, h, time.Now().Add(-24*time.Hour))
	if err != nil || !ok || pending != addr {
		t.Fatalf("pending = %q %v %v", pending, ok, err)
	}

	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, "other@example.com", claimedAt, time.Now())
	if err != nil || ok {
		t.Fatalf("unrequested address verified: %v %v", ok, err)
	}
	// The working address's older link no longer confirms it, and the
	// replacement's link stays good.
	oldClaim := claimFor(t, s, h, "old@example.com", verified.Add(-time.Minute))
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, "old@example.com", oldClaim, time.Now())
	if err != nil || ok {
		t.Fatalf("working address confirmed over its replacement: %v %v", ok, err)
	}
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, addr, claimedAt, time.Now())
	if err != nil || !ok {
		t.Fatalf("requested address: %v %v", ok, err)
	}
	chans, err := s.Channels(ctx, h)
	if err != nil || len(chans) != 1 || chans[0].Address != addr || !chans[0].Active() {
		t.Fatalf("row after the move: %+v %v", chans, err)
	}
	_, ok, err = s.PendingEmail(ctx, h, time.Now().Add(-24*time.Hour))
	if err != nil || ok {
		t.Fatalf("still pending after the move: %v %v", ok, err)
	}
}

// TestConfirmMovesOnlyOnTheCurrentRequest covers stale links: a request
// superseded by a newer one, or made before the row was last verified,
// moves nothing, and neither does any link once the row unsubscribed.
func TestConfirmMovesOnlyOnTheCurrentRequest(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	typo, right := "typo-"+strings.ToLower(t.Name())+"@example.com", "right-"+strings.ToLower(t.Name())+"@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE user_hash = $1`, h) }
	clean()
	t.Cleanup(clean)
	now := time.Now().Truncate(time.Microsecond)
	verified := now.Add(-4 * time.Hour)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "old@example.com", Source: SourceUser, VerifiedAt: &verified}))
	claimFor(t, s, h, typo, now.Add(-3*time.Hour))
	claimFor(t, s, h, right, now.Add(-2*time.Hour))
	ok, err := s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, typo, now.Add(-3*time.Hour), now)
	if err != nil || ok {
		t.Fatalf("superseded link moved the row: %v %v", ok, err)
	}
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, right, now.Add(-2*time.Hour), now)
	if err != nil || !ok {
		t.Fatalf("current link: %v %v", ok, err)
	}
	// The typo's link stays dead once the right address is verified.
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, typo, now.Add(-3*time.Hour), now)
	if err != nil || ok {
		t.Fatalf("older link moved a newer verified row: %v %v", ok, err)
	}
	// An unsubscribed row does not move, even on the latest request.
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourceUser, ReasonUnsubscribed, now))
	claimFor(t, s, h, typo, now.Add(2*time.Hour))
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, typo, now.Add(2*time.Hour), now.Add(3*time.Hour))
	if err != nil || ok {
		t.Fatalf("link undid an unsubscribe: %v %v", ok, err)
	}
	chans, err := s.Channels(ctx, h)
	if err != nil || len(chans) != 1 || chans[0].Address != right || chans[0].DisabledReason != ReasonUnsubscribed {
		t.Fatalf("row after the refused links: %+v %v", chans, err)
	}
}

// TestFailedSendSupersedesNothing covers a request whose mail failed: the
// earlier address's link still moves the row, and that address, not the
// unsent one, shows as pending.
func TestFailedSendSupersedesNothing(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	sent, failed := "sent-"+strings.ToLower(t.Name())+"@example.com", "failed-"+strings.ToLower(t.Name())+"@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE user_hash = $1`, h) }
	clean()
	t.Cleanup(clean)
	now := time.Now().Truncate(time.Microsecond)
	verified := now.Add(-4 * time.Hour)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "old@example.com", Source: SourceUser, VerifiedAt: &verified}))
	claimFor(t, s, h, sent, now.Add(-3*time.Hour))
	claimFor(t, s, h, failed, now.Add(-2*time.Hour))
	must(t, s.ReleaseConfirmSend(ctx, h, failed, now.Add(-2*time.Hour)))
	pending, ok, err := s.PendingEmail(ctx, h, now.Add(-24*time.Hour))
	if err != nil || !ok || pending != sent {
		t.Fatalf("pending = %q %v %v, want the sent one", pending, ok, err)
	}
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, sent, now.Add(-3*time.Hour), now)
	if err != nil || !ok {
		t.Fatalf("the sent address's link after a failed newer send: %v %v", ok, err)
	}
}

// TestConfirmLinkNamesItsClaim covers an address asked for again after the
// hour: only the newest claim's link confirms it, whether the link moves a
// working row or verifies the row already holding the address.
func TestConfirmLinkNamesItsClaim(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	a, b := "a-"+strings.ToLower(t.Name())+"@example.com", "b-"+strings.ToLower(t.Name())+"@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE user_hash = $1`, h) }
	clean()
	t.Cleanup(clean)
	now := time.Now().Truncate(time.Microsecond)
	verified := now.Add(-6 * time.Hour)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "old@example.com", Source: SourceUser, VerifiedAt: &verified}))
	first := claimFor(t, s, h, a, now.Add(-5*time.Hour))
	claimFor(t, s, h, b, now.Add(-4*time.Hour))
	latest := claimFor(t, s, h, a, now.Add(-3*time.Hour))
	ok, err := s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, a, first, now)
	if err != nil || ok {
		t.Fatalf("first link moved the row to the newer request: %v %v", ok, err)
	}
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, a, latest, now)
	if err != nil || !ok {
		t.Fatalf("latest link: %v %v", ok, err)
	}

	// The row now holds a, unverified; it is asked for again.
	_, err = s.db.ExecContext(ctx, `UPDATE alert_channels SET verified_at = NULL WHERE user_hash = $1`, h)
	must(t, err)
	again := claimFor(t, s, h, a, now.Add(-time.Hour))
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, a, latest, now)
	if err != nil || ok {
		t.Fatalf("older link verified the row in place: %v %v", ok, err)
	}
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, a, again, now)
	if err != nil || !ok {
		t.Fatalf("newest link in place: %v %v", ok, err)
	}
}

// TestOlderLinkLeavesANewerChange covers the working address bouncing
// after a replacement was asked for: its older link does not turn it back
// on over the replacement, whose link still moves the row.
func TestOlderLinkLeavesANewerChange(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	b := "b-" + strings.ToLower(t.Name()) + "@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE user_hash = $1`, h) }
	clean()
	t.Cleanup(clean)
	now := time.Now().Truncate(time.Microsecond)
	verified := now.Add(-4 * time.Hour)
	first := claimFor(t, s, h, "a@example.com", verified.Add(-time.Minute))
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "a@example.com", Source: SourceUser, VerifiedAt: &verified}))
	replacement := claimFor(t, s, h, b, now.Add(-2*time.Hour))
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourceUser, ReasonBounced, now.Add(-time.Hour)))
	ok, err := s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, "a@example.com", first, now)
	if err != nil || ok {
		t.Fatalf("older link re-enabled the bounced address: %v %v", ok, err)
	}
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, b, replacement, now)
	if err != nil || !ok {
		t.Fatalf("replacement link: %v %v", ok, err)
	}
	chans, err := s.Channels(ctx, h)
	if err != nil || len(chans) != 1 || chans[0].Address != b || !chans[0].Active() {
		t.Fatalf("row after the replacement: %+v %v", chans, err)
	}
}

// TestClaimConfirmSendOncePerAddress covers the confirm throttle: one claim
// per address in the window, from anyone and in any case, freed only by its
// own release.
func TestClaimConfirmSendOncePerAddress(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	addr := "claim-" + strings.ToLower(t.Name()) + "@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE address = $1`, addr) }
	clean()
	t.Cleanup(clean)
	// Both users have the address on their own row, as a resend needs.
	for _, h := range []string{"uA", "uB"} {
		cleanUser(t, s, h)
		seedContact(t, s, h)
		must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: addr, Source: SourceUser}))
	}
	at, ok, err := s.ClaimConfirmSend(ctx, "uA", addr)
	if err != nil || !ok {
		t.Fatalf("first claim: %v %v", ok, err)
	}
	_, ok, err = s.ClaimConfirmSend(ctx, "uB", strings.ToUpper(addr))
	if err != nil || ok {
		t.Fatalf("second claim in the hour: %v %v", ok, err)
	}
	must(t, s.ReleaseConfirmSend(ctx, "uA", addr, at.Add(time.Second)))
	must(t, s.ReleaseConfirmSend(ctx, "uB", addr, at))
	_, ok, _ = s.ClaimConfirmSend(ctx, "uB", addr)
	if ok {
		t.Fatal("another time's or user's release freed the claim")
	}
	must(t, s.ReleaseConfirmSend(ctx, "uA", addr, at))
	_, ok, err = s.ClaimConfirmSend(ctx, "uB", addr)
	if err != nil || !ok {
		t.Fatalf("claim after release: %v %v", ok, err)
	}
	_, err = s.db.ExecContext(ctx, `UPDATE alert_confirm_sends SET sent_at = sent_at - interval '2 hours' WHERE address = $1`, addr)
	must(t, err)
	_, ok, err = s.ClaimConfirmSend(ctx, "uA", addr)
	if err != nil || !ok {
		t.Fatalf("claim after the hour: %v %v", ok, err)
	}
}

// TestDisableAndParkSkipsAMovedRow covers a report about an address the
// row no longer holds: it disables and parks nothing.
func TestDisableAndParkSkipsAMovedRow(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	now := time.Now()
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "new@example.com", Source: SourceUser, VerifiedAt: &now}))
	a := sample(h)
	a.Delivery = DeliveryEmail
	created, err := s.Create(ctx, a)
	must(t, err)
	ok, err := s.DisableAndPark(ctx, h, ChannelEmail, SourceUser, "old@example.com", ReasonBounced, ParkBounced, now)
	if err != nil || ok || alertStatus(t, s, h, created.ID) != StatusActive {
		t.Fatalf("old address disabled the new one: %v %v", ok, err)
	}
	ok, err = s.DisableAndPark(ctx, h, ChannelEmail, SourceUser, "NEW@example.com", ReasonBounced, ParkBounced, now)
	if err != nil || !ok || alertStatus(t, s, h, created.ID) != StatusUndeliverable {
		t.Fatalf("own address: %v %v", ok, err)
	}
}

// TestDisableAndParkWaitsForAConfirm covers a bounce on the user's Patreon
// address landing while a confirm verifies their own one: the park waits
// for the confirm and then sees the new address working.
func TestDisableAndParkWaitsForAConfirm(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	now := time.Now()
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "pat@example.com", Source: SourcePatreon, VerifiedAt: &now}))
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "mine@example.com", Source: SourceUser}))
	a := sample(h)
	a.Delivery = DeliveryEmail
	created, err := s.Create(ctx, a)
	must(t, err)

	// The confirm, mid-way: it holds the user's lock and has verified the row.
	confirm, err := s.db.BeginTx(ctx, nil)
	must(t, err)
	defer func() { _ = confirm.Rollback() }()
	must(t, lockUser(ctx, confirm, h))
	_, err = confirm.ExecContext(ctx, `UPDATE alert_channels SET verified_at = now() WHERE user_hash = $1 AND source = 'user'`, h)
	must(t, err)
	result := make(chan error, 1)
	go func() {
		_, err := s.DisableAndPark(ctx, h, ChannelEmail, SourcePatreon, "pat@example.com", ReasonBounced, ParkBounced, now)
		result <- err
	}()
	waitForBlocked(t, s, confirm, "park did not wait for the confirm")
	must(t, confirm.Commit())
	must(t, <-result)
	if st := alertStatus(t, s, h, created.ID); st != StatusActive {
		t.Fatalf("alert %s with a working address", st)
	}
}

// TestStageEmailWaitsForAConfirm covers a new address entered while the
// pending one is being confirmed: the write waits for the confirm, then
// keeps the address it verified rather than overwrite it.
func TestStageEmailWaitsForAConfirm(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE user_hash = $1`, h) }
	clean()
	t.Cleanup(clean)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "a@example.com", Source: SourceUser}))

	// The confirm, mid-way: it holds the user's lock and has verified the row.
	confirm, err := s.db.BeginTx(ctx, nil)
	must(t, err)
	defer func() { _ = confirm.Rollback() }()
	must(t, lockUser(ctx, confirm, h))
	_, err = confirm.ExecContext(ctx, `UPDATE alert_channels SET verified_at = now() WHERE user_hash = $1 AND source = 'user'`, h)
	must(t, err)
	result := make(chan error, 1)
	go func() {
		_, _, err := s.StageEmail(ctx, h, "b@example.com")
		result <- err
	}()
	waitForBlocked(t, s, confirm, "stage did not wait for the confirm")
	must(t, confirm.Commit())
	must(t, <-result)
	chans, err := s.Channels(ctx, h)
	if err != nil || len(chans) != 1 || chans[0].Address != "a@example.com" || !chans[0].Active() {
		t.Fatalf("row after the stage: %+v %v", chans, err)
	}
	// With nothing working, the row takes the new address at once.
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourceUser, ReasonBounced, time.Now()))
	_, err = s.db.ExecContext(ctx, `UPDATE alert_confirm_sends SET sent_at = sent_at - interval '2 hours' WHERE user_hash = $1`, h)
	must(t, err)
	_, claimed, err := s.StageEmail(ctx, h, "b@example.com")
	if err != nil || !claimed {
		t.Fatalf("stage over a bounced row: %v %v", claimed, err)
	}
	chans, err = s.Channels(ctx, h)
	if err != nil || len(chans) != 1 || chans[0].Address != "b@example.com" || chans[0].VerifiedAt != nil {
		t.Fatalf("row after staging over a bounced one: %+v %v", chans, err)
	}
}

// TestParkForNoAddressWaitsForAConfirm covers the evaluator parking an
// email alert for want of an address while a confirm verifies one: the
// park waits for the confirm and then leaves the alert active.
func TestParkForNoAddressWaitsForAConfirm(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "mine@example.com", Source: SourceUser}))
	a := sample(h)
	a.Delivery = DeliveryEmail
	created, err := s.Create(ctx, a)
	must(t, err)

	confirm, err := s.db.BeginTx(ctx, nil)
	must(t, err)
	defer func() { _ = confirm.Rollback() }()
	must(t, lockUser(ctx, confirm, h))
	_, err = confirm.ExecContext(ctx, `UPDATE alert_channels SET verified_at = now() WHERE user_hash = $1 AND source = 'user'`, h)
	must(t, err)
	result := make(chan error, 1)
	go func() {
		_, err := s.ParkForNoAddress(ctx, h, created.ID, created.UpdatedAt, State{Status: StatusUndeliverable, AboveArmed: true, BelowArmed: true, LastError: ParkNoAddress})
		result <- err
	}()
	waitForBlocked(t, s, confirm, "park did not wait for the confirm")
	must(t, confirm.Commit())
	must(t, <-result)
	if st := alertStatus(t, s, h, created.ID); st != StatusActive {
		t.Fatalf("alert %s with a working address", st)
	}
	// With no address at all, the alert is parked.
	must(t, s.DeleteChannel(ctx, h, ChannelEmail, SourceUser))
	parked, err := s.ParkForNoAddress(ctx, h, created.ID, created.UpdatedAt, State{Status: StatusUndeliverable, AboveArmed: true, BelowArmed: true, LastError: ParkNoAddress})
	if err != nil || !parked || alertStatus(t, s, h, created.ID) != StatusUndeliverable {
		t.Fatalf("park with no address: %v %v", parked, err)
	}
}

// TestUnsubscribeEmailIsOneStep covers the unsubscribe link: it waits for
// another channel write of the user's, then disables every working email
// row, a complaint kept, and parks the email alerts together.
func TestUnsubscribeEmailIsOneStep(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	now := time.Now()
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "pat@example.com", Source: SourcePatreon, VerifiedAt: &now}))
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "mine@example.com", Source: SourceUser, VerifiedAt: &now}))
	must(t, s.DisableChannel(ctx, h, ChannelEmail, SourceUser, ReasonComplained, now))
	a := sample(h)
	a.Delivery = DeliveryEmail
	created, err := s.Create(ctx, a)
	must(t, err)

	enable, err := s.db.BeginTx(ctx, nil)
	must(t, err)
	defer func() { _ = enable.Rollback() }()
	must(t, lockUser(ctx, enable, h))
	result := make(chan error, 1)
	go func() { result <- s.UnsubscribeEmail(ctx, h, now) }()
	waitForBlocked(t, s, enable, "unsubscribe did not wait")
	must(t, enable.Commit())
	must(t, <-result)
	chans, err := s.Channels(ctx, h)
	must(t, err)
	for _, c := range chans {
		want := ReasonUnsubscribed
		if c.Source == SourceUser {
			want = ReasonComplained
		}
		if c.DisabledAt == nil || c.DisabledReason != want {
			t.Fatalf("row after unsubscribe: %+v", c)
		}
	}
	if st := alertStatus(t, s, h, created.ID); st != StatusUndeliverable {
		t.Fatalf("alert %s after unsubscribe", st)
	}
}

// TestUnsubscribeAfterAStagedAddress covers an unsubscribe landing after a
// new address was claimed and staged: neither that address's link nor a
// replacement's moves or verifies an unsubscribed row.
func TestUnsubscribeAfterAStagedAddress(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE user_hash = $1`, h) }
	clean()
	t.Cleanup(clean)
	now := time.Now()
	for _, tc := range []struct {
		name    string
		working bool
	}{{"pending row", false}, {"working row", true}} {
		_, err := s.db.ExecContext(ctx, `DELETE FROM alert_channels WHERE user_hash = $1`, h)
		must(t, err)
		clean()
		if tc.working {
			verified := now.Add(-time.Hour)
			must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "old@example.com", Source: SourceUser, VerifiedAt: &verified}))
		}
		claimedAt, claimed, err := s.StageEmail(ctx, h, "new@example.com")
		if err != nil || !claimed {
			t.Fatalf("%s: stage: %v %v", tc.name, claimed, err)
		}
		must(t, s.UnsubscribeEmail(ctx, h, now))
		ok, err := s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, "new@example.com", claimedAt, now.Add(time.Minute))
		if err != nil || ok {
			t.Fatalf("%s: link undid the unsubscribe: %v %v", tc.name, ok, err)
		}
	}
}

// TestUnsubscribeOverridesABounceDB covers an unsubscribe after a bounce:
// the bounced row turns unsubscribed, which a confirm link does not undo.
func TestUnsubscribeOverridesABounceDB(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	now := time.Now()
	verified := now.Add(-time.Hour)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "me@example.com", Source: SourceUser, VerifiedAt: &verified}))
	_, err := s.DisableAndPark(ctx, h, ChannelEmail, SourceUser, "me@example.com", ReasonBounced, ParkBounced, now)
	must(t, err)
	must(t, s.UnsubscribeEmail(ctx, h, now))
	chans, err := s.Channels(ctx, h)
	if err != nil || len(chans) != 1 || chans[0].DisabledReason != ReasonUnsubscribed {
		t.Fatalf("bounced row after an unsubscribe: %+v %v", chans, err)
	}
	claimed := claimFor(t, s, h, "me@example.com", now)
	ok, err := s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, "me@example.com", claimed, now)
	if err != nil || ok {
		t.Fatalf("confirm link undid the unsubscribe: %v %v", ok, err)
	}
}

// TestUpsertChannelRestoresParkedEmailAlerts covers a login writing the
// Patreon address of a user whose email alerts were parked for want of
// one: it waits on the user's lock, as a park does, and the alerts come
// back with it; a Discord row leaves them alone, and so does a login for
// alerts parked by an unsubscribe.
func TestUpsertChannelRestoresParkedEmailAlerts(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	now := time.Now()
	parked := parkedEmailAlert(t, s, h, "card-1", ParkNoAddress)
	unsubscribed := parkedEmailAlert(t, s, h, "card-2", ParkUnsubscribed)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelDiscord, Address: "d1", Source: SourcePatreon, VerifiedAt: &now}))
	if alertStatus(t, s, h, parked) != StatusUndeliverable {
		t.Fatal("a discord row restored an email alert")
	}
	other, err := s.db.BeginTx(ctx, nil)
	must(t, err)
	defer func() { _ = other.Rollback() }()
	must(t, lockUser(ctx, other, h))
	result := make(chan error, 1)
	go func() {
		result <- s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "pat@example.com", Source: SourcePatreon, VerifiedAt: &now})
	}()
	waitForBlocked(t, s, other, "it did not wait")
	chans, err := s.Channels(ctx, h)
	if err != nil || len(chans) != 1 {
		t.Fatalf("wrote while another write held the user's lock: %+v %v", chans, err)
	}
	must(t, other.Commit())
	must(t, <-result)
	if alertStatus(t, s, h, parked) != StatusActive || alertStatus(t, s, h, unsubscribed) != StatusUndeliverable {
		t.Fatalf("after the patreon address: %s %s", alertStatus(t, s, h, parked), alertStatus(t, s, h, unsubscribed))
	}
}

// TestUpsertChannelWaitsOnTheAddressLock covers a login writing an email
// row while a complaint about that address is being recorded: it waits for
// the complaint, so it sees it and starts the row disabled.
func TestUpsertChannelWaitsOnTheAddressLock(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	addr := "locked-" + strings.ToLower(t.Name()) + "@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE address = $1`, addr) }
	clean()
	t.Cleanup(clean)
	complaint, err := s.db.BeginTx(ctx, nil)
	must(t, err)
	defer func() { _ = complaint.Rollback() }()
	must(t, lockAddress(ctx, complaint, addr))
	now := time.Now()
	result := make(chan error, 1)
	go func() {
		result <- s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: addr, Source: SourcePatreon, VerifiedAt: &now})
	}()
	waitForBlocked(t, s, complaint, "it did not wait")
	chans, err := s.Channels(ctx, h)
	if err != nil || len(chans) != 0 {
		t.Fatalf("wrote while a complaint held the address's lock: %+v %v", chans, err)
	}
	_, err = complaint.ExecContext(ctx, `
		INSERT INTO alert_confirm_sends (user_hash, address, sent_at, complained_at) VALUES ('', $1, now(), now())`, addr)
	must(t, err)
	must(t, complaint.Commit())
	must(t, <-result)
	chans, err = s.Channels(ctx, h)
	if err != nil || len(chans) != 1 || chans[0].DisabledReason != ReasonComplained {
		t.Fatalf("row after the complaint: %+v %v", chans, err)
	}
}

// TestLaterCommitTakesTheLaterClaimDB covers two requests where the one
// begun first commits last: its claim is timed once it holds the user's
// lock, so its link moves the row and the other request's is refused.
func TestLaterCommitTakesTheLaterClaimDB(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	h := testHash("a@b.com")
	cleanUser(t, s, h)
	seedContact(t, s, h)
	a, b := "a-"+strings.ToLower(t.Name())+"@example.com", "b-"+strings.ToLower(t.Name())+"@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE user_hash = $1`, h) }
	clean()
	t.Cleanup(clean)
	verified := time.Now().Add(-4 * time.Hour)
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "old@example.com", Source: SourceUser, VerifiedAt: &verified}))

	// The request for a holds the user's lock while b's begins.
	other, err := s.db.BeginTx(ctx, nil)
	must(t, err)
	defer func() { _ = other.Rollback() }()
	must(t, lockUser(ctx, other, h))
	sent := []sentConfirm{}
	api := testChannelAPI(s, &sent, nil)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, channelRequest("POST", "/api/alerts/channels/email", `{"address":"`+b+`"}`, testCaller("a@b.com", "Legacy")))
		done <- w
	}()
	waitForBlocked(t, s, other, "it did not wait")
	var aAt time.Time
	must(t, other.QueryRowContext(ctx, `
		INSERT INTO alert_confirm_sends (user_hash, address, sent_at) VALUES ($1, $2, clock_timestamp()) RETURNING sent_at`, h, a).Scan(&aAt))
	must(t, other.Commit())
	w := <-done
	if w.Code != http.StatusAccepted || len(sent) != 1 {
		t.Fatalf("set b = %d %s sent=%+v", w.Code, w.Body, sent)
	}
	u, err := url.Parse(sent[0].link)
	must(t, err)
	tok, err := VerifyToken(testTokenSecret, u.Query().Get("token"), time.Now())
	if err != nil || !tok.Claimed.After(aAt) {
		t.Fatalf("b's claim %v is not after a's %v: %v", tok.Claimed, aAt, err)
	}
	ok, err := s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, a, aAt, time.Now())
	if err != nil || ok {
		t.Fatalf("a's link moved the row over b's later request: %v %v", ok, err)
	}
	ok, err = s.SetChannelVerified(ctx, h, ChannelEmail, SourceUser, b, tok.Claimed, time.Now())
	if err != nil || !ok {
		t.Fatalf("b's link: %v %v", ok, err)
	}
}

// TestRefusedStageGoesBackDB covers a new address whose confirm mail the
// provider refused: the pending row returns to the address it held, so the
// page and Resend agree, unless a newer request has moved it on since.
func TestRefusedStageGoesBackDB(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE user_hash = $1`, h) }
	clean()
	t.Cleanup(clean)
	row := func() string {
		t.Helper()
		chans, err := s.Channels(ctx, h)
		if err != nil || len(chans) != 1 {
			t.Fatalf("rows: %+v %v", chans, err)
		}
		return chans[0].Address
	}
	stage := func(addr string) time.Time {
		t.Helper()
		at, claimed, err := s.StageEmail(ctx, h, addr)
		if err != nil || !claimed {
			t.Fatalf("stage %s: %v %v", addr, claimed, err)
		}
		return at
	}
	name := strings.ToLower(t.Name())
	a, b, c, d := "a-"+name+"@example.com", "b-"+name+"@example.com", "c-"+name+"@example.com", "d-"+name+"@example.com"
	stage(a)
	atB := stage(b)
	must(t, s.ReleaseConfirmSend(ctx, h, b, atB))
	if got := row(); got != a {
		t.Fatalf("row after b's refusal = %s, want %s", got, a)
	}
	atC := stage(c)
	stage(d)
	must(t, s.ReleaseConfirmSend(ctx, h, c, atC))
	if got := row(); got != d {
		t.Fatalf("row after c's refusal with d newer = %s, want %s", got, d)
	}
}

// TestStageEmailClaimsAndStagesTogether covers the claim moving with the
// row: while another write holds the user's lock, neither happens.
func TestStageEmailClaimsAndStagesTogether(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	addr := "together-" + strings.ToLower(t.Name()) + "@example.com"
	clean := func() { _, _ = s.db.Exec(`DELETE FROM alert_confirm_sends WHERE address = $1`, addr) }
	clean()
	t.Cleanup(clean)
	other, err := s.db.BeginTx(ctx, nil)
	must(t, err)
	defer func() { _ = other.Rollback() }()
	must(t, lockUser(ctx, other, h))
	result := make(chan error, 1)
	go func() {
		_, _, err := s.StageEmail(ctx, h, addr)
		result <- err
	}()
	waitForBlocked(t, s, other, "it did not wait")
	var claims int
	must(t, s.db.QueryRowContext(ctx, `SELECT count(*) FROM alert_confirm_sends WHERE address = $1`, addr).Scan(&claims))
	if claims != 0 {
		t.Fatal("claimed while another write held the user's lock")
	}
	must(t, other.Commit())
	must(t, <-result)
	must(t, s.db.QueryRowContext(ctx, `SELECT count(*) FROM alert_confirm_sends WHERE address = $1`, addr).Scan(&claims))
	chans, err := s.Channels(ctx, h)
	if err != nil || claims != 1 || len(chans) != 1 || chans[0].Address != addr {
		t.Fatalf("after the stage: %d claims, rows %+v %v", claims, chans, err)
	}
}

// TestMarkOverAllowanceKeepsALatePause covers a pause landing between the
// ranking and its update: the alert the run would restore stays paused,
// and so does one the channel step would restore.
func TestMarkOverAllowanceKeepsALatePause(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	created, err := s.Create(ctx, sample(h))
	must(t, err)
	for _, step := range []struct {
		name, lastError string
		run             func() ([]Moved, error)
	}{
		{"allowance", "", func() ([]Moved, error) { return s.MarkOverAllowance(ctx, h, "magic", 10) }},
		{"channel", channelParkReason, func() ([]Moved, error) {
			return s.MarkChannelDisallowed(ctx, h, "magic", []ChannelKind{ChannelDiscord})
		}},
	} {
		_, err = s.db.ExecContext(ctx, `UPDATE alerts SET status = 'over_allowance', last_error = $2 WHERE id = $1`, created.ID, step.lastError)
		must(t, err)
		pause, err := s.db.BeginTx(ctx, nil)
		must(t, err)
		_, err = pause.ExecContext(ctx, `UPDATE alerts SET status = 'paused', updated_at = now() WHERE id = $1`, created.ID)
		must(t, err)
		type result struct {
			moved []Moved
			err   error
		}
		done := make(chan result, 1)
		go func() {
			moved, err := step.run()
			done <- result{moved, err}
		}()
		waitForBlocked(t, s, pause, "it did not wait")
		must(t, pause.Commit())
		r := <-done
		must(t, r.err)
		if st := alertStatus(t, s, h, created.ID); st != StatusPaused || len(r.moved) != 0 {
			t.Fatalf("%s: alert %s, moved %+v after a late pause", step.name, st, r.moved)
		}
	}
}

// TestCreateWithinWaitsForAnotherCreate covers two identical creates at
// once: the second waits for the first, then finds it a duplicate; and a
// create at the allowance is refused.
func TestCreateWithinWaitsForAnotherCreate(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	first, err := s.db.BeginTx(ctx, nil)
	must(t, err)
	defer func() { _ = first.Rollback() }()
	must(t, lockUser(ctx, first, h))
	made, err := createAlert(ctx, first, sample(h))
	must(t, err)
	type result struct {
		dup int64
		err error
	}
	done := make(chan result, 1)
	go func() {
		_, dup, err := s.CreateWithin(ctx, sample(h), 5)
		done <- result{dup, err}
	}()
	waitForBlocked(t, s, first, "create did not wait for the other")
	must(t, first.Commit())
	r := <-done
	if r.err != nil || r.dup != made.ID {
		t.Fatalf("second create = dup %d %v, want dup %d", r.dup, r.err, made.ID)
	}
	other := sample(h)
	other.CardID = "card-2"
	_, _, err = s.CreateWithin(ctx, other, 1)
	if !errors.Is(err, ErrAllowanceReached) {
		t.Fatalf("create past the allowance = %v", err)
	}
	if n, _ := s.CountByUser(ctx, h, "magic"); n != 1 {
		t.Fatalf("%d alerts, want 1", n)
	}
}

// TestUpsertChannelCaseInsensitiveAddressKeepsVerified covers that
// resubmitting the same address in a different case is not treated as a
// changed address, so it does not clear verified_at.
func TestUpsertChannelCaseInsensitiveAddressKeepsVerified(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	now := time.Now()
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "Bob@Example.com", Source: SourceUser, VerifiedAt: &now}))
	must(t, s.UpsertChannel(ctx, Channel{UserHash: h, Kind: ChannelEmail, Address: "bob@example.com", Source: SourceUser}))
	chans, err := s.Channels(ctx, h)
	if err != nil || len(chans) != 1 || chans[0].VerifiedAt == nil {
		t.Fatalf("case-insensitive re-upsert cleared verified_at: %+v err=%v", chans, err)
	}
}

// TestMarkChannelDisallowedParksAndRestores covers a user with a discord
// alert and an email alert: dropping email from the tier's allowed
// channels parks only that alert, and restoring the channel restores it.
func TestMarkChannelDisallowedParksAndRestores(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()

	discordAlert := sample(h)
	created1, err := s.Create(ctx, discordAlert)
	must(t, err)
	emailAlert := sample(h)
	emailAlert.Delivery = DeliveryEmail
	created2, err := s.Create(ctx, emailAlert)
	must(t, err)

	moved, err := s.MarkChannelDisallowed(ctx, h, "magic", []ChannelKind{ChannelDiscord})
	must(t, err)
	if len(moved) != 1 || moved[0].ID != created2.ID || moved[0].Status != StatusOverAllowance {
		t.Fatalf("park: moved=%+v", moved)
	}
	got, _, _ := s.Get(ctx, created2.ID, h)
	if got.Status != StatusOverAllowance || got.LastError != "channel not in your tier" {
		t.Fatalf("email alert not parked: %+v", got)
	}
	gotDiscord, _, _ := s.Get(ctx, created1.ID, h)
	if gotDiscord.Status != StatusActive {
		t.Fatalf("discord alert touched: %+v", gotDiscord)
	}

	moved, err = s.MarkChannelDisallowed(ctx, h, "magic", []ChannelKind{ChannelDiscord, ChannelEmail})
	must(t, err)
	if len(moved) != 1 || moved[0].ID != created2.ID || moved[0].Status != StatusActive {
		t.Fatalf("restore: moved=%+v", moved)
	}
	got, _, _ = s.Get(ctx, created2.ID, h)
	if got.Status != StatusActive || got.LastError != "" {
		t.Fatalf("email alert not restored: %+v", got)
	}
}

// TestChannelParkSitsOutOfTheAllowance covers the two park steps together:
// a channel-parked alert is neither ranked nor restored by the allowance,
// and an allowance-parked one whose channel drops stays parked silently.
func TestChannelParkSitsOutOfTheAllowance(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()

	// The email alert is the older, so an allowance of one parks it.
	emailAlert := sample(h)
	emailAlert.Delivery = DeliveryEmail
	email, err := s.Create(ctx, emailAlert)
	must(t, err)
	discord, err := s.Create(ctx, sample(h))
	must(t, err)

	moved, err := s.MarkChannelDisallowed(ctx, h, "magic", []ChannelKind{ChannelDiscord})
	must(t, err)
	if len(moved) != 1 || moved[0].ID != email.ID || moved[0].Status != StatusOverAllowance {
		t.Fatalf("channel park: moved=%+v", moved)
	}
	moved, err = s.MarkOverAllowance(ctx, h, "magic", 10)
	must(t, err)
	if len(moved) != 0 {
		t.Fatalf("allowance moved a channel-parked alert: %+v", moved)
	}
	got, _, _ := s.Get(ctx, email.ID, h)
	if got.Status != StatusOverAllowance || got.LastError != channelParkReason {
		t.Fatalf("email alert after the allowance: %+v", got)
	}

	moved, err = s.MarkChannelDisallowed(ctx, h, "magic", []ChannelKind{ChannelDiscord, ChannelEmail})
	must(t, err)
	if len(moved) != 1 || moved[0].ID != email.ID || moved[0].Status != StatusActive {
		t.Fatalf("channel restore: moved=%+v", moved)
	}
	moved, err = s.MarkOverAllowance(ctx, h, "magic", 1)
	must(t, err)
	if len(moved) != 1 || moved[0].ID != email.ID || moved[0].Status != StatusOverAllowance {
		t.Fatalf("allowance park: moved=%+v", moved)
	}
	got, _, _ = s.Get(ctx, email.ID, h)
	if got.Status != StatusOverAllowance || got.LastError == channelParkReason {
		t.Fatalf("allowance-parked email alert: %+v", got)
	}
	kept, _, _ := s.Get(ctx, discord.ID, h)
	if kept.Status != StatusActive {
		t.Fatalf("newer discord alert: %+v", kept)
	}

	// Its channel dropped while parked for the allowance: re-marked for the
	// channel without a report, and room returning does not restore it.
	moved, err = s.MarkChannelDisallowed(ctx, h, "magic", []ChannelKind{ChannelDiscord})
	must(t, err)
	if len(moved) != 0 {
		t.Fatalf("re-mark reported a move: %+v", moved)
	}
	moved, err = s.MarkOverAllowance(ctx, h, "magic", 10)
	must(t, err)
	if len(moved) != 0 {
		t.Fatalf("allowance restored a disallowed channel: %+v", moved)
	}
	got, _, _ = s.Get(ctx, email.ID, h)
	if got.Status != StatusOverAllowance || got.LastError != channelParkReason {
		t.Fatalf("email alert after the re-mark: %+v", got)
	}
}

// Delete all empties one user's alerts on one game and leaves the user's
// other games and other users alone.
func TestDeleteAllByUserKeepsOtherGamesAndUsers(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	other := h + "-other"
	cleanOther := func() {
		_, _ = s.db.Exec(`DELETE FROM alerts WHERE user_hash = $1`, other)
		_, _ = s.db.Exec(`DELETE FROM alert_contacts WHERE user_hash = $1`, other)
	}
	cleanOther()
	t.Cleanup(cleanOther)
	seedContact(t, s, other)
	ctx := context.Background()

	for _, row := range []struct{ user, game, card string }{
		{h, "magic", "card-1"}, {h, "magic", "card-2"}, {h, "lorcana", "card-1"}, {other, "magic", "card-1"},
	} {
		a := sample(row.user)
		a.Game, a.CardID = row.game, row.card
		if _, err := s.Create(ctx, a); err != nil {
			t.Fatalf("Create %+v: %v", row, err)
		}
	}

	n, err := s.DeleteAllByUser(ctx, h, "magic")
	if err != nil || n != 2 {
		t.Fatalf("DeleteAllByUser = %d, %v; want 2, nil", n, err)
	}
	if left, err := s.ListByUser(ctx, h, "magic"); err != nil || len(left) != 0 {
		t.Fatalf("magic alerts after delete all: n=%d err=%v, want none", len(left), err)
	}
	if kept, err := s.ListByUser(ctx, h, "lorcana"); err != nil || len(kept) != 1 {
		t.Fatalf("lorcana alerts: n=%d err=%v, want 1 untouched", len(kept), err)
	}
	if kept, err := s.ListByUser(ctx, other, "magic"); err != nil || len(kept) != 1 {
		t.Fatalf("the other user's alerts: n=%d err=%v, want 1 untouched", len(kept), err)
	}
	n, err = s.DeleteAllByUser(ctx, h, "magic")
	if err != nil || n != 0 {
		t.Fatalf("second DeleteAllByUser = %d, %v; want 0, nil", n, err)
	}
}

// The admin's view counts a game's alerts across every user and lists the
// newest first, capped; a game of its own keeps other tests' rows out.
func TestAdminTotalsAndListRecentAcrossUsers(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	other := h + "-other"
	cleanOther := func() {
		_, _ = s.db.Exec(`DELETE FROM alerts WHERE user_hash = $1`, other)
		_, _ = s.db.Exec(`DELETE FROM alert_contacts WHERE user_hash = $1`, other)
	}
	cleanOther()
	t.Cleanup(cleanOther)
	seedContact(t, s, other)
	ctx := context.Background()
	game := "test-" + t.Name()

	var ids []int64
	for _, row := range []struct {
		user string
		card string
		side Side
	}{
		{h, "card-1", SideBuylist},
		{h, "card-2", SideRetail},
		{other, "card-1", SideBuylist},
	} {
		a := sample(row.user)
		a.Game, a.CardID, a.Side = game, row.card, row.side
		created, err := s.Create(ctx, a)
		if err != nil {
			t.Fatalf("Create %+v: %v", row, err)
		}
		ids = append(ids, created.ID)
	}
	if ok, err := s.SetStatus(ctx, ids[1], h, StatusPaused); err != nil || !ok {
		t.Fatalf("SetStatus: ok=%v err=%v", ok, err)
	}

	totals, err := s.AdminTotals(ctx, game)
	if err != nil {
		t.Fatalf("AdminTotals: %v", err)
	}
	if totals.Alerts != 3 || totals.Users != 2 {
		t.Fatalf("totals = %d alerts from %d users, want 3 from 2", totals.Alerts, totals.Users)
	}
	if totals.ByStatus[StatusActive] != 2 || totals.ByStatus[StatusPaused] != 1 {
		t.Fatalf("by status = %v", totals.ByStatus)
	}
	if totals.BySide[SideBuylist] != 2 || totals.BySide[SideRetail] != 1 {
		t.Fatalf("by side = %v", totals.BySide)
	}
	if totals.ByDelivery[DeliveryDiscord] != 3 {
		t.Fatalf("by delivery = %v", totals.ByDelivery)
	}

	recent, err := s.ListRecent(ctx, game, 2)
	if err != nil || len(recent) != 2 {
		t.Fatalf("ListRecent: n=%d err=%v, want 2", len(recent), err)
	}
	if recent[0].ID != ids[2] || recent[1].ID != ids[1] {
		t.Fatalf("ListRecent order = %d, %d; want newest first %d, %d", recent[0].ID, recent[1].ID, ids[2], ids[1])
	}
	if recent[0].UserHash != other {
		t.Fatalf("ListRecent lost the owner: %q", recent[0].UserHash)
	}

	empty, err := s.AdminTotals(ctx, game+"-none")
	if err != nil || empty.Alerts != 0 || empty.Users != 0 || len(empty.ByStatus) != 0 {
		t.Fatalf("empty game totals = %+v, %v", empty, err)
	}
}

// An alert stored under another spelling of its card's id is listed and
// fetched under the current one, and refuses a second like it.
func TestStoredAlertsAreRespelled(t *testing.T) {
	s := testStore(t)
	h := freshUser(t, s)
	seedContact(t, s, h)
	ctx := context.Background()
	old, err := s.Create(ctx, sample(h))
	must(t, err)
	s.currentID = func(id string) string { return strings.TrimSuffix(id, "_n") + "_n" }

	list, err := s.ListByUser(ctx, h, "magic")
	must(t, err)
	if len(list) != 1 || list[0].CardID != "card-1_n" {
		t.Errorf("listed %+v, want card-1_n alone", list)
	}
	got, _, err := s.Get(ctx, old.ID, h)
	must(t, err)
	if got.CardID != "card-1_n" {
		t.Errorf("fetched %q, want card-1_n", got.CardID)
	}
	again := sample(h)
	again.CardID = "card-1_n"
	_, dup, err := s.CreateWithin(ctx, again, 5)
	must(t, err)
	if dup != old.ID {
		t.Errorf("dup = %d, want %d", dup, old.ID)
	}
}
