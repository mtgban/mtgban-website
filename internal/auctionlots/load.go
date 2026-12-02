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

// The reasons a lot is left out of the seller, as Load's skipped map keys.
const (
	SkipGrader   = "grader"   // a grader outside mtgban.Graders, PSA/DNA among them
	SkipLabel    = "label"    // a grade label the site does not know
	SkipGrade    = "grade"    // no grade
	SkipCard     = "card"     // the verdict's product and printing resolve to no card
	SkipPrice    = "price"    // no bid and no starting bid
	SkipEnds     = "ends"     // ended already, or no end time
	SkipNotStart = "notstart" // not open for bids yet
	SkipCurrency = "currency" // not priced in dollars
	SkipEntry    = "entry"    // refused by the inventory
)

// LotsQuery is the lots of house $1 in game $2 (the newspaper's name for it)
// that are open for bids at $3 and have a verdict that is current: a lot
// retitled after its verdict waits for the next matching run, instead of being
// shown under its old match. The grader is the matcher's, which already folds
// in the house's where that names a grader (Fanatics writes "Other Approved"
// on some slabs); the label is the house's where it states one, the verdict's
// otherwise. Both grades come along, the verdict's first: where the title and
// the house's grade field disagree (a CGC label on the old scale, "9.5 Gem
// Mint", that the house's field converted to 10) the matcher settles it in the
// verdict, which stores the title's grade on grade_mismatch, so the verdict is
// the slab's grade and the house's field only a fallback (see addLot). A lot
// with no end time is not live. Columns are Lot's, in order.
const LotsQuery = `
	SELECT l.lot_id, coalesce(l.url, ''), coalesce(nullif(m.grader, ''), nullif(l.grader, ''), ''),
	       m.grade, l.grade, coalesce(nullif(l.grade_label, ''), m.grade_label, ''),
	       l.current_bid, l.starting_bid, coalesce(l.bid_count, 0), l.ends_at, l.starts_at,
	       l.buyer_premium_pct, m.tcgplayer_product_id, m.printing, l.currency
	  FROM auctionlotmodel l
	  JOIN auctionmatchmodel m ON m.kind = 'lot' AND m.source = l.source AND m.item_id = l.lot_id
	 WHERE l.source = $1 AND l.game = $2 AND l.status = 'live' AND l.ends_at > $3
	   AND (l.starts_at IS NULL OR l.starts_at <= $3)
	   AND m.status = 'matched' AND m.matched_at >= l.updated_at
	   AND m.tcgplayer_product_id IS NOT NULL AND m.printing IS NOT NULL`

// SeenQuery is the newest time the lots crawl saw house $1 in game $2, of any
// lot, live or ended: a house between auctions still has a crawl running.
const SeenQuery = `SELECT max(last_seen_at) FROM auctionlotmodel WHERE source = $1 AND game = $2`

// Lot is one row of LotsQuery.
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
	// Lots is LotsQuery's rows, for the newspaper's name of a game and a
	// house's source.
	Lots(ctx context.Context, source, newspaperGame string, now time.Time) ([]Lot, error)
	// LastSeen is SeenQuery's answer, the zero time for a house never seen.
	LastSeen(ctx context.Context, source, newspaperGame string) (time.Time, error)
}

// Database is a Source read from the newspaper database.
type Database struct{ DB *sql.DB }

// Lots reads LotsQuery.
func (d Database) Lots(ctx context.Context, source, newspaperGame string, now time.Time) ([]Lot, error) {
	rows, err := d.DB.QueryContext(ctx, LotsQuery, source, newspaperGame, now)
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

// LastSeen reads SeenQuery.
func (d Database) LastSeen(ctx context.Context, source, newspaperGame string) (time.Time, error) {
	var seen sql.NullTime
	err := d.DB.QueryRowContext(ctx, SeenQuery, source, newspaperGame).Scan(&seen)
	return seen.Time, err
}

// Load reads the game's live, freshly matched lots of one house from db and
// answers them as a seller. game is the site's game and gameName its name as
// gameMap spells it, from which the newspaper's name for the game is looked
// up. read is the newest time the lots crawl saw the house, zero for a house
// it never saw; skipped counts the lots left out, by reason.
func Load(ctx context.Context, db *sql.DB, b *matcher.Backend, game matcher.Game, gameName string, house House, now time.Time) (seller mtgban.Seller, read time.Time, skipped map[string]int, err error) {
	return LoadFrom(ctx, Database{db}, b, game, gameName, house, now)
}

// LoadFrom is Load reading from src.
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
	read, err = src.LastSeen(ctx, house.Source, newspaperGame)
	if err != nil {
		return nil, time.Time{}, nil, fmt.Errorf("reading when %s was last seen: %w", house.Source, err)
	}
	lots, err := src.Lots(ctx, house.Source, newspaperGame, now)
	if err != nil {
		return nil, time.Time{}, nil, fmt.Errorf("reading %s lots: %w", house.Source, err)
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
	case lot.EndsAt.IsZero() || !lot.EndsAt.After(now):
		// A lot with no end time is not live: shown, it would end in 0s or never.
		return SkipEnds
	case lot.StartsAt.Valid && lot.StartsAt.Time.After(now):
		return SkipNotStart
	case lot.Currency != "USD":
		return SkipCurrency
	}
	// PSA/DNA is a signed item's authentication, not a card grade: SlabGrader
	// does not list it, so it is skipped and never published as PSA.
	grader, listed := salesvelocity.SlabGrader(lot.Grader)
	if !listed {
		return SkipGrader
	}
	label, known := salesvelocity.SlabLabel(lot.Label)
	if !known {
		return SkipLabel
	}
	// The verdict's grade first, the house's field where the verdict has none:
	// on a grade_mismatch the verdict holds the title's grade, which is what
	// the slab's label reads, and the house's field the converted one.
	grade := lot.VerdictGrade
	if !grade.Valid {
		grade = lot.HouseGrade
	}
	if !grade.Valid || grade.Float64 <= 0 {
		return SkipGrade
	}
	// The price is the current bid, or the opening one with no bids. A lot
	// that has bids but states no current bid would be shown at a price below
	// what it has reached, so it is skipped, not shown at its starting bid.
	price := lot.CurrentBid.Float64
	if lot.Bids == 0 && (!lot.CurrentBid.Valid || price <= 0) {
		price = lot.StartingBid.Float64
	}
	if price <= 0 {
		return SkipPrice
	}
	cardID := match(lot.ProductID, lot.Printing)
	if cardID == "" {
		return SkipCard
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
		return SkipEntry
	}
	return ""
}
