package auctionlots

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
)

// The ExtraValues keys of an entry: the lot's bid count, its end time in Unix
// seconds, and the house's buyer's premium in percent (absent where the house
// states none).
const (
	ExtraBids       = "bids"
	ExtraEndsAt     = "endsAt"
	ExtraPremiumPct = "premiumPct"
)

// The reasons a lot is left out of the seller, as LoadFrom's skipped map keys.
const (
	skipGrader   = "grader"   // a grader outside mtgban.Graders, PSA/DNA among them
	skipLabel    = "label"    // a grade label the site does not know
	skipGrade    = "grade"    // no grade
	skipCard     = "card"     // the verdict's product and printing resolve to no card
	skipPrice    = "price"    // no bid and no starting bid
	skipNegative = "negative" // a negative bid count or buyer's premium
	skipEnds     = "ends"     // ended already
	skipNotStart = "notstart" // not open for bids yet
	skipCurrency = "currency" // not priced in dollars
	skipEntry    = "entry"    // refused by the inventory
)

// StaleAfter is how long ago the lots crawl may have last seen a lot, or a
// house, for its bids to be served: a lot it stopped seeing keeps its bid
// frozen at that moment.
const StaleAfter = 12 * time.Hour

// lotsQuery is house $1's lots in game $2 (the newspaper's name) open for
// bids at $3 and seen since $4, with a verdict newer than the lot's last
// change. Grader and grade are the verdict's first, the label the house's
// where its grade is the one used, else the verdict's (ADR-0015, 4).
const lotsQuery = `
	SELECT l.lot_id, coalesce(l.url, ''), coalesce(nullif(m.grader, ''), nullif(l.grader, ''), ''),
	       m.grade, l.grade, coalesce(CASE WHEN m.grade IS NULL OR m.grade = l.grade THEN nullif(l.grade_label, '') END, m.grade_label, ''),
	       l.current_bid, l.starting_bid, coalesce(l.bid_count, 0), l.ends_at, l.starts_at,
	       l.buyer_premium_pct, m.tcgplayer_product_id, m.printing, l.currency
	  FROM auctionlotmodel l
	  JOIN auctionmatchmodel m ON m.kind = 'lot' AND m.source = l.source AND m.item_id = l.lot_id
	 WHERE l.source = $1 AND l.game = $2 AND l.status = 'live' AND l.ends_at > $3 AND l.last_seen_at >= $4
	   AND (l.starts_at IS NULL OR l.starts_at <= $3)
	   AND m.status = 'matched' AND m.matched_at >= l.updated_at
	   AND m.tcgplayer_product_id IS NOT NULL AND m.printing IS NOT NULL`

// seenQuery is the newest time the lots crawl saw a lot of house $1 in game $2
// still open by its end time at $3, null where the house has none. The
// newspaper ends a lot a run did not see on a complete read, and otherwise at
// its end time, so a crawl that stopped leaves its open lots' sightings aging,
// and a house between auctions has none open.
const seenQuery = `SELECT max(last_seen_at) FROM auctionlotmodel WHERE source = $1 AND game = $2 AND status = 'live' AND ends_at > $3`

// Lot is one row of lotsQuery.
type Lot struct {
	ID  string
	URL string
	// Grader, the grades and Label are as the tables have them: the grader as the
	// matcher read it, the label in the verdict's vocabulary.
	Grader string
	// VerdictGrade is the matcher's, HouseGrade the house's own field.
	VerdictGrade sql.NullFloat64
	HouseGrade   sql.NullFloat64
	Label        string
	CurrentBid   sql.NullFloat64
	StartingBid  sql.NullFloat64
	Bids         int
	EndsAt       time.Time
	StartsAt     sql.NullTime
	PremiumPct   sql.NullFloat64
	ProductID    int64
	Printing     string
	Currency     string
}

// Source answers the two reads a seller is built from; tests stand in for it.
type Source interface {
	// Lots is lotsQuery's rows, for the newspaper's name of a game and a
	// house's source.
	Lots(ctx context.Context, source, newspaperGame string, now time.Time) ([]Lot, error)
	// LastSeen is seenQuery's answer at now, the zero time for a house with no
	// lot open.
	LastSeen(ctx context.Context, source, newspaperGame string, now time.Time) (time.Time, error)
}

// Database is a Source read from the newspaper database.
type Database struct{ DB *sql.DB }

// Lots reads lotsQuery.
func (d Database) Lots(ctx context.Context, source, newspaperGame string, now time.Time) ([]Lot, error) {
	rows, err := d.DB.QueryContext(ctx, lotsQuery, source, newspaperGame, now, now.Add(-StaleAfter))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var lots []Lot
	for rows.Next() {
		var lot Lot
		err = rows.Scan(&lot.ID, &lot.URL, &lot.Grader, &lot.VerdictGrade, &lot.HouseGrade, &lot.Label, &lot.CurrentBid, &lot.StartingBid,
			&lot.Bids, &lot.EndsAt, &lot.StartsAt, &lot.PremiumPct, &lot.ProductID, &lot.Printing, &lot.Currency)
		if err != nil {
			return nil, err
		}
		lots = append(lots, lot)
	}
	return lots, rows.Err()
}

// LastSeen reads seenQuery.
func (d Database) LastSeen(ctx context.Context, source, newspaperGame string, now time.Time) (time.Time, error) {
	var seen sql.NullTime
	err := d.DB.QueryRowContext(ctx, seenQuery, source, newspaperGame, now).Scan(&seen)
	return seen.Time, err
}

// LoadFrom builds one house's live, matched lots of the game, gameName as
// gameMap spells it, into a seller. read is when the lots crawl last saw one
// of the house's open lots, zero for none open; skipped counts the lots left
// out, by reason.
func LoadFrom(ctx context.Context, src Source, b *matcher.Backend, game matcher.Game, gameName string, house House, now time.Time) (seller mtgban.Seller, read time.Time, skipped map[string]int, err error) {
	return loadWith(ctx, src, salesvelocity.CardMatcher(b), game, gameName, house, now)
}

// loadWith is LoadFrom resolving a verdict's product and printing with match,
// as the Graded page's sales do.
func loadWith(ctx context.Context, src Source, match func(int64, string) string, game matcher.Game, gameName string, house House, now time.Time) (seller mtgban.Seller, read time.Time, skipped map[string]int, err error) {
	newspaperGame, named := salesvelocity.AuctionGame(gameName)
	if !named {
		return nil, time.Time{}, nil, fmt.Errorf("no newspaper name for %q", gameName)
	}
	lots, err := src.Lots(ctx, house.Source, newspaperGame, now)
	if err != nil {
		return nil, time.Time{}, nil, fmt.Errorf("reading %s lots: %w", house.Source, err)
	}
	// Read after the lots, so a crawl that runs between the two reads is no
	// older here than the lots it wrote.
	read, err = src.LastSeen(ctx, house.Source, newspaperGame, now)
	if err != nil {
		return nil, time.Time{}, nil, fmt.Errorf("reading when %s was last seen: %w", house.Source, err)
	}

	skipped = map[string]int{}
	inventory := mtgban.InventoryRecord{}
	for _, lot := range lots {
		reason := addLot(inventory, match, lot, now)
		if reason != "" {
			skipped[reason]++
		}
	}
	info := mtgban.ScraperInfo{
		Name:               house.Name,
		Shorthand:          house.Shorthand,
		GradedMode:         true,
		AuctionMode:        true,
		Game:               game,
		InventoryTimestamp: &read,
	}
	return mtgban.NewSellerFromInventory(inventory, info), read, skipped, nil
}

// addLot files lot as one entry of inventory, answering the reason it was left
// out, "" for none. Each lot is its own entry (its id is the instance), so two
// slabs of the same card and grade stay two.
func addLot(inventory mtgban.InventoryRecord, match func(int64, string) string, lot Lot, now time.Time) string {
	switch {
	case !lot.EndsAt.After(now):
		return skipEnds
	case lot.StartsAt.Valid && lot.StartsAt.Time.After(now):
		return skipNotStart
	case lot.Currency != "USD":
		return skipCurrency
	case lot.Bids < 0 || (lot.PremiumPct.Valid && lot.PremiumPct.Float64 < 0):
		// Refused here, the entry's one producer, so its readers take the
		// values as written
		return skipNegative
	}
	// PSA/DNA is a signed item's authentication, not a card grade: SlabGrader
	// does not list it, so it is skipped and never published as PSA.
	grader, listed := salesvelocity.SlabGrader(lot.Grader)
	if !listed {
		return skipGrader
	}
	label, known := mtgban.SlabLabel(lot.Label)
	if !known {
		return skipLabel
	}
	// The verdict's grade first, the house's field where the verdict has none:
	// on a grade_mismatch the verdict holds the title's grade, which is what
	// the slab's label reads, and the house's field the converted one.
	grade := lot.VerdictGrade
	if !grade.Valid {
		grade = lot.HouseGrade
	}
	if !grade.Valid || grade.Float64 <= 0 {
		return skipGrade
	}
	// The price is the current bid, or the opening one with no bids. A lot
	// that has bids but states no current bid would be shown at a price below
	// what it has reached, so it is skipped, not shown at its starting bid.
	price := lot.CurrentBid.Float64
	if lot.Bids == 0 && (!lot.CurrentBid.Valid || price <= 0) {
		price = lot.StartingBid.Float64
	}
	if price <= 0 {
		return skipPrice
	}
	cardID := match(lot.ProductID, lot.Printing)
	if cardID == "" {
		return skipCard
	}

	slab := mtgban.Slab{Grader: grader, Score: grade.Float64, Label: label}
	condition, folds := slab.Fold()
	if !folds {
		condition = mtgban.NM
	}
	extra := map[string]float64{
		ExtraBids:   float64(lot.Bids),
		ExtraEndsAt: float64(lot.EndsAt.Unix()),
	}
	if lot.PremiumPct.Valid {
		extra[ExtraPremiumPct] = lot.PremiumPct.Float64
	}
	err := inventory.Add(cardID, &mtgban.InventoryEntry{
		Quantity:    1,
		Conditions:  condition,
		Price:       price,
		URL:         lot.URL,
		OriginalID:  lot.ID,
		InstanceID:  lot.ID,
		ExtraValues: extra,
		Slab:        &slab,
	})
	if err != nil {
		return skipEntry
	}
	return ""
}
