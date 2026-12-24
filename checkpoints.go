package main

import (
	"context"
	"errors"
	"log"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mtgban/simplecloud"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/internal/bucketstore"
)

// CheckpointEvent is one record as authored in checkpoints.json. A single event
// can fan out into multiple ChartCheckpoint annotations (e.g. a ban announcement
// affecting several cards or carrying both banned and unbanned lists).
//
// AllCards skips the per-card filter so the event lands on every chart — used
// for game-wide news like a format launch ("Pioneer announced") where the
// banned/unbanned card lists don't apply. Type "format" is implicitly AllCards.
type CheckpointEvent struct {
	ID            string   `json:"id"`
	Type          string   `json:"type"` // "ban" | "format"
	Date          string   `json:"date"` // YYYY-MM-DD
	Format        string   `json:"format,omitempty"`
	Title         string   `json:"title"`
	URL           string   `json:"url,omitempty"`
	SetCode       string   `json:"set_code,omitempty"`
	AllCards      bool     `json:"all_cards,omitempty"`
	CardsBanned   []string `json:"cards_banned,omitempty"`
	CardsUnbanned []string `json:"cards_unbanned,omitempty"`
	// Vintage restricts rather than bans; the announcement is the same event,
	// so restrictions ride the same "ban" type and share its toggle.
	CardsRestricted   []string `json:"cards_restricted,omitempty"`
	CardsUnrestricted []string `json:"cards_unrestricted,omitempty"`
}

type checkpointsFile struct {
	Events []CheckpointEvent `json:"events"`
}

// ChartCheckpoint is the per-chart annotation shape sent to the frontend.
// One record == one vertical line on the chart.
//
// Bans/unbans/restrictions carry an IconURL pointing to a local white-stroked SVG.
// Releases/reprints carry a KeyruneCode so the frontend can render the set
// glyph from the Keyrune font (already loaded for the search page) — that
// avoids fetching and recoloring external SVGs at render time.
// Format events carry an IconText (the format name, e.g. "Pioneer") which
// the frontend draws directly as the label content.
type ChartCheckpoint struct {
	Type        string `json:"type"`   // "ban" | "unban" | "restrict" | "unrestrict" | "release" | "reprint" | "format"
	Date        string `json:"date"`   // YYYY-MM-DD
	Title       string `json:"title"`  // headline, e.g. set name or ban announcement title
	Detail      string `json:"detail"` // sub-line, e.g. "Banned in Modern"
	URL         string `json:"url,omitempty"`
	IconURL     string `json:"iconUrl,omitempty"`
	IconText    string `json:"iconText,omitempty"`
	KeyruneCode string `json:"keyruneCode,omitempty"`
	SetCode     string `json:"-"` // a release's or reprint's set
}

// checkpointsStore holds the checkpoints document that checkpoints_path names.
var checkpointsStore = &bucketstore.Store[checkpointsFile]{
	Bucket: func(ctx context.Context) (simplecloud.ReadWriter, string, error) {
		path := Config().CheckpointsPath
		bucket, err := writableBucket(ctx, path)
		return bucket, path, err
	},
}

// reloadCheckpoints refreshes whatever this game draws its ban markers from.
// Magic reads the published ban list, which is not ours to edit; every other
// game reads the curated document checkpoints_path names, and with no path has
// nothing to read.
func reloadCheckpoints() error {
	if Config().Game == DefaultGame {
		return reloadBanlist(context.Background())
	}

	path := Config().CheckpointsPath
	if path == "" {
		checkpointsStore.Clear()
		log.Println("checkpoints: no checkpoints_path, no curated markers")
		return nil
	}
	err := checkpointsStore.Load(context.Background())
	if err != nil {
		return err
	}
	log.Printf("checkpoints: loaded %d events from %s", len(checkpointsStore.Get().Events), path)
	return nil
}

// saveCheckpoints pushes events to the bucket and, on success, atomically
// swaps the in-memory cache. Magic derives its markers instead, and has
// nothing here to write.
func saveCheckpoints(ctx context.Context, events []CheckpointEvent) error {
	if Config().Game == DefaultGame {
		return errors.New("checkpoints for Magic come from the published ban list and cannot be edited")
	}
	if Config().CheckpointsPath == "" {
		return errors.New("checkpoints_path not configured")
	}
	if configBucketName() == "" {
		return errors.New("checkpoints are edited only with the config on B2")
	}
	return checkpointsStore.Save(ctx, checkpointsFile{Events: events})
}

// currentCheckpointsJSON returns the in-memory document serialized as JSON,
// for display in the admin editor. Magic, a game with no checkpoints_path, one
// with no document loaded and a config read from a local file have nothing to
// edit: an empty string is what tells the page to offer no editor at all.
func currentCheckpointsJSON() (string, error) {
	if Config().Game == DefaultGame || Config().CheckpointsPath == "" || configBucketName() == "" {
		return "", nil
	}
	return checkpointsStore.JSON()
}

// relevantCheckpoints returns the checkpoint markers that apply to a chart for
// the given card. Bans are curated; releases and reprints both come from
// SealedEditionsList — the same source that used to feed the keyrune-at-top
// renderer — so the two systems can't drift apart.
func relevantCheckpoints(ds *datastore, cardName string, earliest time.Time) []ChartCheckpoint {
	if cardName == "" {
		return nil
	}

	printingSet := map[string]bool{}
	if codes, err := ds.backend.Printings4Card(cardName); err == nil {
		for _, c := range codes {
			printingSet[strings.ToUpper(c)] = true
		}
	}

	out := curatedCheckpoints(cardName, earliest)
	out = append(out, setCheckpointsFromEditions(ds, cardName, earliest, printingSet)...)

	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Date < out[j].Date
	})
	return out
}

// multiCardCheckpoints builds the shared checkpoint timeline for a multi-card
// chart by merging every card's relevant checkpoints into one axis: the union
// of bans/unbans and reprints across all cards, plus set releases. When cards
// resolve the same set on the same day, a reprint (a card was actually
// reprinted there) takes precedence over a plain release marker.
func multiCardCheckpoints(ds *datastore, cardNames []string, earliest time.Time) []ChartCheckpoint {
	rank := func(t string) int {
		if t == "reprint" {
			return 1
		}
		return 0
	}
	setIdx := map[string]int{} // "date|title" -> index in out, collapses release/reprint dupes
	seen := map[string]bool{}  // full-identity dedup for bans/unbans/format
	var out []ChartCheckpoint

	for _, name := range cardNames {
		for _, cp := range relevantCheckpoints(ds, name, earliest) {
			if cp.Type == "release" || cp.Type == "reprint" {
				key := cp.Date + "|" + cp.Title
				if i, ok := setIdx[key]; ok {
					if rank(cp.Type) > rank(out[i].Type) {
						out[i] = cp
					}
					continue
				}
				setIdx[key] = len(out)
				out = append(out, cp)
				continue
			}
			key := cp.Type + "|" + cp.Date + "|" + cp.Title + "|" + cp.Detail
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, cp)
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Date < out[j].Date
	})
	return out
}

// cardEvents names what happened to a card since a day, for its place in a list
// of price moves or rising sales: each change to its legality, newest first, and
// with reprinted, its latest reprint since that printing came out. Callers ask
// for it where the price fell or sales rose: a reprint does not explain a price
// rise. A basic land is in every set, so it never names one.
func cardEvents(ds *datastore, cardID string, since time.Time, reprinted bool) []string {
	co, err := ds.backend.GetUUID(cardID)
	if err != nil || co.Sealed {
		return nil
	}
	var legality, reprints []ChartCheckpoint
	for _, cp := range relevantCheckpoints(ds, co.Name, since) {
		switch cp.Type {
		case "ban", "unban", "restrict", "unrestrict", "legal":
			legality = append(legality, cp)
		case "reprint":
			reprints = append(reprints, cp)
		}
	}
	sort.SliceStable(legality, func(i, j int) bool {
		if legality[i].Date != legality[j].Date {
			return legality[i].Date > legality[j].Date
		}
		return legality[i].Detail < legality[j].Detail
	})

	var out []string
	for _, cp := range legality {
		out = append(out, cp.Detail+", "+eventDay(cp.Date))
	}
	if !reprinted || len(reprints) == 0 || slices.Contains(co.Supertypes, "Basic") {
		return out
	}
	last := reprints[len(reprints)-1]
	released, err := ds.backend.CardReleaseDate(cardID)
	if err == nil && last.Date > released.Format("2006-01-02") {
		out = append(out, "Reprinted in "+last.SetCode+", "+eventDay(last.Date))
	}
	return out
}

// eventDay is a checkpoint's date as a tag shows it, "Dec 14".
func eventDay(date string) string {
	day, err := time.Parse("2006-01-02", date)
	if err != nil {
		return date
	}
	return day.Format("Jan 2")
}

func curatedCheckpoints(cardName string, earliest time.Time) []ChartCheckpoint {
	if Config().Game == DefaultGame {
		return banlistCheckpoints(cardName, earliest)
	}

	events := checkpointsStore.Get().Events

	earliestStr := earliest.Format("2006-01-02")
	var out []ChartCheckpoint

	for _, ev := range events {
		if ev.Date < earliestStr {
			continue
		}
		switch ev.Type {
		case "ban":
			if ev.AllCards || containsFold(ev.CardsBanned, cardName) {
				out = append(out, ChartCheckpoint{
					Type:    "ban",
					Date:    ev.Date,
					Title:   ev.Title,
					Detail:  banDetail("Banned", ev.Format),
					URL:     ev.URL,
					IconURL: "/img/checkpoints/hammer.svg",
				})
			}
			if ev.AllCards || containsFold(ev.CardsUnbanned, cardName) {
				out = append(out, ChartCheckpoint{
					Type:    "unban",
					Date:    ev.Date,
					Title:   ev.Title,
					Detail:  banDetail("Unbanned", ev.Format),
					URL:     ev.URL,
					IconURL: "/img/checkpoints/unlock.svg",
				})
			}
			// AllCards is deliberately not honoured here: an announcement that
			// applies to every card is a ban-style event, and claiming every
			// card was restricted would be wrong.
			if containsFold(ev.CardsRestricted, cardName) {
				out = append(out, ChartCheckpoint{
					Type:    "restrict",
					Date:    ev.Date,
					Title:   ev.Title,
					Detail:  banDetail("Restricted", ev.Format),
					URL:     ev.URL,
					IconURL: "/img/checkpoints/restricted.svg",
				})
			}
			if containsFold(ev.CardsUnrestricted, cardName) {
				out = append(out, ChartCheckpoint{
					Type:    "unrestrict",
					Date:    ev.Date,
					Title:   ev.Title,
					Detail:  banDetail("Unrestricted", ev.Format),
					URL:     ev.URL,
					IconURL: "/img/checkpoints/unlock.svg",
				})
			}
		case "format":
			// Format-launch events are inherently all-cards: every chart
			// should see "Pioneer announced" regardless of which card the
			// user is viewing.
			out = append(out, ChartCheckpoint{
				Type:     "format",
				Date:     ev.Date,
				Title:    ev.Title,
				Detail:   formatDetail(ev.Format),
				URL:      ev.URL,
				IconText: ev.Format,
			})
		}
	}
	return out
}

// setCheckpointsFromEditions walks SealedEditionsList (the same registry that
// drove the keyrune-at-top renderer) and emits one checkpoint per set whose
// release falls inside the chart window. Sets in the card's own printing
// history become "reprint" markers; all others become "release" markers.
//
// SLD (Secret Lair Drop) and PLST (The List) are perpetually-updated sets
// where individual cards ship on their own dates, not the set's overall
// release date. For reprints in those sets we emit one checkpoint per
// distinct card release date so the marker lands where the card actually
// appeared, rather than collapsing every drop onto SLD's original 2019 date.
func setCheckpointsFromEditions(ds *datastore, cardName string, earliest time.Time, printingSet map[string]bool) []ChartCheckpoint {
	sealedList := ds.editions.SealedEditionsList
	if sealedList == nil {
		return nil
	}
	now := time.Now()
	seen := map[string]bool{}
	var out []ChartCheckpoint

	// Collapse release markers to one per date, preferring the "main" set
	// when multiple sets land on the same day. Ranking is by MTGJSON set type
	// (expansion/core beats commander/promo/etc.) with set code as a stable
	// tiebreaker, so the choice is deterministic across requests. Reprints
	// stay independent so per-set reprint history isn't lost.
	type releasePick struct {
		cp       ChartCheckpoint
		priority int
		code     string
	}
	bestRelease := map[string]releasePick{}

	for _, entries := range sealedList {
		for _, e := range entries {
			if e.Code == "" || seen[e.Code] {
				continue
			}
			seen[e.Code] = true

			isReprint := printingSet[strings.ToUpper(e.Code)]

			if isReprint && (e.Code == "SLD" || e.Code == "PLST") {
				out = append(out, perCardSetCheckpoints(ds.backend, cardName, e, earliest, now)...)
				continue
			}

			if e.Date.IsZero() || e.Date.Before(earliest) || e.Date.After(now) {
				continue
			}

			cp := ChartCheckpoint{
				Date:        e.Date.Format("2006-01-02"),
				Title:       e.Name,
				KeyruneCode: e.Keyrune,
				SetCode:     e.Code,
			}
			if isReprint {
				cp.Type = "reprint"
				cp.Detail = "Reprinted"
				out = append(out, cp)
				continue
			}

			cp.Type = "release"
			cp.Detail = "Set released"
			pri := releasePriority(ds.backend, e.Code)
			existing, ok := bestRelease[cp.Date]
			if !ok || pri > existing.priority || (pri == existing.priority && e.Code < existing.code) {
				bestRelease[cp.Date] = releasePick{cp: cp, priority: pri, code: e.Code}
			}
		}
	}
	// Both maps range in a different order per request, and callers sort by
	// date alone: reprints go by date and set, then releases by date, so
	// markers sharing a day keep one order.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		if out[i].Title != out[j].Title {
			return out[i].Title < out[j].Title
		}
		return out[i].KeyruneCode < out[j].KeyruneCode
	})
	dates := make([]string, 0, len(bestRelease))
	for date := range bestRelease {
		dates = append(dates, date)
	}
	sort.Strings(dates)
	for _, date := range dates {
		out = append(out, bestRelease[date].cp)
	}
	return out
}

// releasePriority ranks a set's release marker so same-day candidates resolve
// to the "main" product. Higher wins. MTGJSON Set.Type buckets are the most
// reliable signal: expansion/core are full new-card sets, draft_innovation is
// a half-step down (Conspiracy/Battlebond/MH-style), and the rest (commander,
// promo, masters, starter, etc.) are typically companion products.
func releasePriority(b *matcher.Backend, code string) int {
	set, err := b.GetSet(code)
	if err != nil {
		return 0
	}
	switch set.Type {
	case "expansion":
		return 4
	case "core":
		return 3
	case "draft_innovation":
		return 2
	case "masters":
		return 1
	default:
		return 0
	}
}

// perCardSetCheckpoints emits a reprint checkpoint at each distinct date the
// card was printed in the given set. Falls back to the set's release date for
// printings that don't carry a per-card date in MTGJSON.
func perCardSetCheckpoints(b *matcher.Backend, cardName string, e EditionEntry, earliest, now time.Time) []ChartCheckpoint {
	cards := b.MatchInSet(cardName, e.Code)
	if len(cards) == 0 {
		return nil
	}

	setDateStr := ""
	if !e.Date.IsZero() {
		setDateStr = e.Date.Format("2006-01-02")
	}

	emitted := map[string]bool{}
	var out []ChartCheckpoint
	for _, card := range cards {
		dateStr := card.OriginalReleaseDate
		if dateStr == "" {
			dateStr = setDateStr
		}
		if dateStr == "" || emitted[dateStr] {
			continue
		}
		cardDate, err := time.Parse("2006-01-02", dateStr)
		if err != nil || cardDate.Before(earliest) || cardDate.After(now) {
			continue
		}
		emitted[dateStr] = true
		out = append(out, ChartCheckpoint{
			Type:        "reprint",
			Date:        dateStr,
			Title:       e.Name,
			Detail:      "Reprinted",
			KeyruneCode: e.Keyrune,
			SetCode:     e.Code,
		})
	}
	return out
}

func banDetail(action, format string) string {
	if format == "" {
		return action
	}
	return action + " in " + format
}

func formatDetail(format string) string {
	if format == "" {
		return "Format announced"
	}
	return format + " format announced"
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}

// refreshCheckpoints is reloadCheckpoints as the crons call it. A reload that
// fails leaves the markers as they are -- an empty index when the boot-time
// load failed too -- so it is worth reporting rather than only logging: for
// Magic the source is a document on someone else's server, and a chart quietly
// missing every ban marker looks like a chart with nothing to mark. A curated
// document nobody has written is not a failure, and is only logged.
func refreshCheckpoints() {
	err := reloadCheckpoints()
	if err == nil {
		return
	}
	if errors.Is(err, os.ErrNotExist) {
		log.Println("checkpoints: no curated markers:", err)
		return
	}
	ServerNotify("checkpoints", "reload failed: "+err.Error(), true)
}
