package main

import (
	"context"
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/mtgban/mtgban-website/internal/access"
	"github.com/mtgban/mtgban-website/userstate"
)

// Deployments that split the access table, the grant list, the affiliate
// data, the chart datasets and the infrastructure settings into their own
// bucket files can share those
// files - the grants and
// the affiliates are one value across the magic and lorcana sites. A save on
// one deployment then has to
// reach the others, and the shared price database already connects them all:
// the saver sends a Postgres NOTIFY on the changed file's channel, and every
// peer listening there re-reads that file - just that file, since the two
// change independently.

// The NOTIFY channels, one per shared file. The payload is the sender's
// instance name, so the sender can recognize and skip its own notification.
const (
	aclReloadChannel            = "acl_reload"
	grantsReloadChannel         = "grants_reload"
	affiliatesReloadChannel     = "affiliates_reload"
	datasetsReloadChannel       = "datasets_reload"
	infrastructureReloadChannel = "infrastructure_reload"
)

// patreonPokeChannel carries the webhook's pokes (auth_webhook.go) to the
// peers. It is not a file to re-read: the payload is the email hash of the
// reader to poke, then a space and the sender's instance name, by which the
// sender skips its own.
const patreonPokeChannel = "patreon_poke"

// endedLoginsChannel tells the peers that some reader's logins were ended. The
// moments are rows of the user-state database, which they re-read as they
// would a file, so a reconnect catches up on what it missed.
const endedLoginsChannel = "ended_logins"

// notifyAccessReload tells the peer deployments to re-read the file behind
// the channel. Best effort: the save it follows already succeeded, so a
// failure here only delays the peers until their next reload and is just
// logged.
func notifyAccessReload(ctx context.Context, channel string) {
	if PricesArchiveDB == nil {
		return
	}
	err := PricesArchiveDB.Notify(ctx, channel, Config().InstanceName)
	if err != nil {
		log.Printf("access reload: notify %s failed: %v", channel, err)
	}
}

// notifyPoke tells the peer deployments to poke the reader with the given
// email hash. Best effort: the sender's own set already has the poke, so a
// failure here only leaves the peers to the age window and is just logged.
func notifyPoke(ctx context.Context, hash string) {
	if PricesArchiveDB == nil {
		return
	}
	err := PricesArchiveDB.Notify(ctx, patreonPokeChannel, hash+" "+Config().InstanceName)
	if err != nil {
		log.Printf("patreon poke: notify failed: %v", err)
	}
}

// reloadACL re-reads the access table. A table that differs from the one it
// replaces stamps the poke set, so every signature issued before now renews on
// its next request; one that does not, as when the listener reconnects and
// re-reads every value, stamps nothing.
func reloadACL(ctx context.Context) error {
	before := ACL()
	err := Access.ReloadTable(ctx)
	if err != nil {
		return err
	}
	stampACLIfChanged(before)
	return nil
}

// stampACLIfChanged stamps the poke set when the live access table is not
// before, the one it replaced.
func stampACLIfChanged(before access.Table) {
	if !before.Equal(ACL()) {
		Pokes.StampACL(time.Now())
	}
}

// reloadGrants re-reads the grant list and pokes the grantees whose grant
// changed.
func reloadGrants(ctx context.Context) error {
	before := PatreonGrants()
	err := Access.ReloadGrants(ctx)
	if err != nil {
		return err
	}
	pokeGrantees(before, PatreonGrants())
	return nil
}

// pokeGrantees pokes and stamps each reader whose grant differs between
// before and after, so their next request renews onto the tier and overrides
// it now gives, or is re-signed with them where Patreon cannot renew it.
func pokeGrantees(before, after []PatreonGrant) {
	for _, email := range access.GrantsChanged(before, after) {
		hash := userstate.HashEmail(email)
		Pokes.Poke(hash, time.Now(), pokeWindow())
		Pokes.StampGrant(hash, time.Now(), DefaultSignatureDuration)
	}
}

// loginsEnded ends, here and on the peers, the signatures the reader with the
// given email hash was issued before at, once the database holds the moment.
func loginsEnded(ctx context.Context, hash string, at time.Time) {
	Pokes.EndLogins(hash, at, DefaultSignatureDuration)
	notifyAccessReload(ctx, endedLoginsChannel)
}

// reloadEndedLogins reads the logins ended within a signature's life. It only
// adds to what the poke set holds, since an end is never taken back.
func reloadEndedLogins(ctx context.Context) error {
	ended, err := UserStateDB.EndedLogins(ctx, time.Now().Add(-DefaultSignatureDuration))
	if err != nil {
		return err
	}
	for hash, at := range ended {
		Pokes.EndLogins(hash, at, DefaultSignatureDuration)
	}
	return nil
}

// skipAccessNotification reports whether a notification needs no reload:
// only the sender's own, and only when instance names can actually tell the
// deployments apart. A nil notification is lib/pq reporting a reconnect -
// NOTIFY has no queue, so anything sent while disconnected is gone and the
// only safe answer is to reload.
func skipAccessNotification(n *pq.Notification, instanceName string) bool {
	if n == nil {
		return false
	}
	return n.Extra != "" && n.Extra == instanceName
}

// takePoke pokes the reader a patreon_poke notification names, and says
// whether n was one. A nil notification is lib/pq reporting a reconnect, which
// pokes nothing: the age window catches a poke the dropped connection missed.
// The sender's own notification pokes nothing either, since the delivery
// poked its set already and a later poke would renew once more a reader who
// renewed in between; nor does a payload that names no email hash.
func takePoke(n *pq.Notification) bool {
	if n == nil || n.Channel != patreonPokeChannel {
		return false
	}
	hash, from, _ := strings.Cut(n.Extra, " ")
	if from != "" && from == Config().InstanceName {
		return true
	}
	if emailHashPattern.MatchString(hash) {
		Pokes.Poke(hash, time.Now(), pokeWindow())
	}
	return true
}

// emailHashPattern is what userstate.HashEmail returns: SHA-256 in lower-case
// hex.
var emailHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// startAccessReloadListener subscribes to the channel of every value
// accessReloads reloads and keeps that value in sync with the peers' saves,
// and to the channel the webhook's pokes arrive on. It needs the shared
// database to listen on, and returns before the subscription is in place:
// every value is read again once it is. The listener it returns is for a
// test to close, nil with no database.
func startAccessReloadListener() *pq.Listener {
	sqlConfig := Infrastructure().SQLConfig
	if sqlConfig == nil {
		return nil
	}
	reloads := accessReloads()

	// The listener holds its own connection outside PricesArchiveDB's pool:
	// LISTEN is per-session, and lib/pq reconnects and re-subscribes this one
	// on its own (backing off between the two durations below).
	listener := pq.NewListener(sqlConfig.SessionDSN(), 10*time.Second, time.Minute,
		func(event pq.ListenerEventType, err error) {
			if err != nil {
				log.Println("access reload: listener:", err)
			}
		})
	// Listen waits for its connection, for as long as the database refuses
	// one, so the subscribing is done off the caller's goroutine.
	go func() {
		defer recoverJob("access reload listener")
		for channel := range reloads {
			err := listener.Listen(channel)
			if err != nil {
				log.Println("access reload: listen failed, peer saves won't be picked up:", err)
				listener.Close()
				return
			}
		}
		err := listener.Listen(patreonPokeChannel)
		if err != nil {
			log.Println("access reload: listen failed, Patreon pokes won't be picked up:", err)
			listener.Close()
			return
		}
		log.Println("access reload: listening for", len(reloads)+1, "channels")

		// A save notified before the subscription was in place is lost, and
		// lib/pq announces no reconnect for its first connection.
		for channel, reload := range reloads {
			runAccessReload(channel, "listening", reload)
		}

		for {
			select {
			case n := <-listener.Notify:
				dispatchAccessNotification(n, reloads)
			case <-time.After(90 * time.Second):
				// A dead connection surfaces nothing on the Notify channel;
				// pinging is what makes the listener notice and reconnect.
				go listener.Ping()
			}
		}
	}()
	return listener
}

// accessReloads is the reload of each value this deployment reads from a file
// of its own, and of the ended logins where it has the user-state database, by
// the channel its peers announce a save of it on.
func accessReloads() map[string]func(context.Context) error {
	reloads := map[string]func(context.Context) error{}
	if Config().ACLPath != "" {
		reloads[aclReloadChannel] = reloadACL
	}
	if Config().PatreonGrantsPath != "" {
		reloads[grantsReloadChannel] = reloadGrants
	}
	if Config().AffiliatesPath != "" {
		reloads[affiliatesReloadChannel] = loadAffiliates
	}
	if Config().DatasetsPath != "" {
		reloads[datasetsReloadChannel] = loadDatasets
	}
	if Config().InfrastructurePath != "" {
		reloads[infrastructureReloadChannel] = loadInfrastructure
	}
	if UserStateDB != nil {
		reloads[endedLoginsChannel] = reloadEndedLogins
	}
	return reloads
}

// dispatchAccessNotification answers one notification off the listener: a
// poke pokes, a reconnect (nil) reloads every value, since anything notified
// while disconnected is lost, and a peer's save reloads that value.
func dispatchAccessNotification(n *pq.Notification, reloads map[string]func(context.Context) error) {
	if takePoke(n) {
		return
	}
	if skipAccessNotification(n, Config().InstanceName) {
		return
	}
	if n == nil {
		for channel, reload := range reloads {
			runAccessReload(channel, "reconnect", reload)
		}
		return
	}
	reload := reloads[n.Channel]
	if reload == nil {
		return
	}
	source := "notify"
	if n.Extra != "" {
		source = "notify from " + n.Extra
	}
	runAccessReload(n.Channel, source, reload)
}

func runAccessReload(channel, source string, reload func(context.Context) error) {
	// This runs on the listener's goroutine, which has to outlive a reload
	// that panics or stalls to serve the next notification.
	defer recoverJob("access reload " + channel)
	ctx, cancel := context.WithTimeout(ServerContext, configFileTimeout)
	defer cancel()

	err := reload(ctx)
	if err != nil {
		log.Printf("access reload: %s (%s): %v", channel, source, err)
		return
	}
	log.Printf("access reload: %s (%s): done", channel, source)
}
