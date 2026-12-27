package ebaylistings

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"weak"

	"github.com/mtgban/go-mtgban/ebaymatch"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
)

// Skip reasons counted by Load, besides the four ebaymatch.NoMatch* values. A
// row neither verdict matched is not read, so not counted.
const (
	SkipProduct = "product" // not in the site's catalog
	SkipLabel   = "label"
	SkipLink    = "link"
	SkipImage   = "image"
	SkipPrice   = "price" // no price above zero
	SkipGrade   = "grade" // no grade above zero
)

// The hosts a listing's link and image may be on, each the domain itself or a
// name under it.
const (
	linkDomain  = "ebay.com"
	imageDomain = "ebayimg.com"
)

// rowsQuery is game $1's live dollar listings seen since $2, each with its
// listing verdict, its eBay product's last record change and the product's
// verdict, where there are any. Only a row one of whose verdicts is a match is
// read: ebaymatch.Effective keeps no other. Of the raw payload only the country
// the item is in is read.
var rowsQuery = `
	SELECT l.item_id, l.url, coalesce(l.affiliate_url, ''), coalesce(l.image_url, ''),
	       l.price, l.shipping_cost, l.best_offer, l.last_seen_at, l.title_changed_at,
	       l.title, l.listed_at, coalesce(l.raw #>> '{itemLocation,country}', ''),
	       p.record_changed_at,
	       ` + ebaymatch.VerdictColumns("lm") + `,
	       ` + ebaymatch.VerdictColumns("pm") + `
	  FROM ebaylistingmodel l
	  LEFT JOIN ebaymatchmodel lm ON lm.kind = 'listing' AND lm.item_id = l.item_id
	  LEFT JOIN ebayproductmodel p ON p.epid = l.epid
	  LEFT JOIN ebaymatchmodel pm ON pm.kind = 'product' AND pm.item_id = l.epid
	 WHERE l.game = $1 AND l.status = 'live' AND l.currency = 'USD' AND l.last_seen_at >= $2
	   AND (lm.status = 'matched' OR pm.status = 'matched')`

// cycleQuery is when the crawl last finished a clean cycle of game $1, NULL
// for never; lastSeenQuery is when it last saw any listing of the game.
const (
	cycleQuery    = `SELECT max(cycle_finished_at) FROM ebaycrawlstatemodel WHERE game = $1`
	lastSeenQuery = `SELECT max(last_seen_at) FROM ebaylistingmodel WHERE game = $1`
)

// Source answers the reads a snapshot is built from; tests stand in for it.
type Source interface {
	// Rows is rowsQuery's rows for the newspaper's name of a game.
	Rows(ctx context.Context, newspaperGame string, since time.Time) ([]Row, error)
	// Crawl is when the crawl last finished a clean cycle of the game and when
	// it last saw a listing of it, each invalid for never.
	Crawl(ctx context.Context, newspaperGame string) (cycleFinished sql.NullTime, lastSeen sql.NullTime, err error)
}

// Database is a Source read from the newspaper database.
type Database struct{ DB *sql.DB }

// Row is one row of rowsQuery.
type Row struct {
	ItemID, URL, AffiliateURL, ImageURL string
	Price                               float64
	Shipping                            sql.NullFloat64
	BestOffer                           bool
	SeenAt, TitleChangedAt              time.Time
	Title                               string
	ListedAt                            time.Time
	Country                             string // ISO 3166 code, "" for none stated
	RecordChangedAt                     sql.NullTime
	Listing, Product                    *ebaymatch.Verdict // nil when there is none
}

// Rows reads rowsQuery. A verdict the join found nothing for reads as nil.
func (d Database) Rows(ctx context.Context, newspaperGame string, since time.Time) ([]Row, error) {
	rows, err := d.DB.QueryContext(ctx, rowsQuery, newspaperGame, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r Row
		var listing, product ebaymatch.Verdict
		// Each verdict's columns are scanned through ebaymatch.Scan, whose
		// finish reports found false when every column is NULL: no row joined.
		lmTargets, finLM := ebaymatch.Scan(&listing)
		pmTargets, finPM := ebaymatch.Scan(&product)
		targets := []any{&r.ItemID, &r.URL, &r.AffiliateURL, &r.ImageURL, &r.Price, &r.Shipping, &r.BestOffer,
			&r.SeenAt, &r.TitleChangedAt, &r.Title, &r.ListedAt, &r.Country, &r.RecordChangedAt}
		targets = append(append(targets, lmTargets...), pmTargets...)
		if err = rows.Scan(targets...); err != nil {
			return nil, err
		}
		found, err := finLM()
		if err != nil {
			return nil, err
		}
		if found {
			r.Listing = &listing
		}
		found, err = finPM()
		if err != nil {
			return nil, err
		}
		if found {
			r.Product = &product
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Crawl reads cycleQuery and lastSeenQuery.
func (d Database) Crawl(ctx context.Context, newspaperGame string) (cycleFinished sql.NullTime, lastSeen sql.NullTime, err error) {
	if err = d.DB.QueryRowContext(ctx, cycleQuery, newspaperGame).Scan(&cycleFinished); err != nil {
		return sql.NullTime{}, sql.NullTime{}, err
	}
	if err = d.DB.QueryRowContext(ctx, lastSeenQuery, newspaperGame).Scan(&lastSeen); err != nil {
		return sql.NullTime{}, sql.NullTime{}, err
	}
	return cycleFinished, lastSeen, nil
}

// Load builds game's snapshot from the listings of newspaperGame seen within
// maxAge of now, each shown under the card and slab its verdicts agree on.
// graders are the graders the Graded page lists. read is the rows read; skipped
// counts those left out, by reason.
func Load(ctx context.Context, src Source, b *matcher.Backend, game, newspaperGame string, graders []string,
	maxAge time.Duration, now time.Time) (snap *Snapshot, read int, skipped map[string]int, err error) {
	rows, err := src.Rows(ctx, newspaperGame, now.Add(-maxAge))
	if err != nil {
		return nil, 0, nil, fmt.Errorf("reading %s eBay listings: %w", newspaperGame, err)
	}
	match := salesvelocity.CardMatcher(b)
	snap = &Snapshot{Game: game, Cards: map[string]map[Slab]*Group{}, Loaded: now, Backend: weak.Make(b)}
	skipped = map[string]int{}
	for _, r := range rows {
		cardID, slab, listing, why := keep(r, match, graders)
		if why != "" {
			skipped[why]++
			continue
		}
		slabs := snap.Cards[cardID]
		if slabs == nil {
			slabs = map[Slab]*Group{}
			snap.Cards[cardID] = slabs
		}
		g := slabs[slab]
		if g == nil {
			g = &Group{}
			slabs[slab] = g
		}
		g.Listings = append(g.Listings, listing)
		g.Total++
	}
	for _, slabs := range snap.Cards {
		for _, g := range slabs {
			slices.SortFunc(g.Listings, func(a, b Listing) int {
				return cmp.Or(cmp.Compare(a.Price+a.Shipping, b.Price+b.Shipping), strings.Compare(a.ItemID, b.ItemID))
			})
			g.Listings = slices.Clip(g.Listings[:min(len(g.Listings), PerSlab)])
			for _, l := range g.Listings {
				if l.SeenAt.After(snap.Newest) {
					snap.Newest = l.SeenAt
				}
			}
		}
	}
	return snap, len(rows), skipped, nil
}

// keep answers the card, slab and listing r is shown as, or the reason it is
// left out.
func keep(r Row, match func(int64, string) string, graders []string) (cardID string, slab Slab, listing Listing, why string) {
	// A verdict made before what it read last changed is dropped; the matcher
	// reads the row again on its next run.
	if r.Listing != nil && r.Listing.MatchedAt.Before(r.TitleChangedAt) {
		r.Listing = nil
	}
	if r.Product != nil && r.RecordChangedAt.Valid && r.Product.MatchedAt.Before(r.RecordChangedAt.Time) {
		r.Product = nil
	}
	m, why, ok := ebaymatch.Effective(r.Listing, r.Product)
	if !ok {
		return "", Slab{}, Listing{}, why
	}
	// An empty printing never reaches the catalog, which would read it as a foil
	if m.Printing == "" {
		return "", Slab{}, Listing{}, SkipProduct
	}
	cardID = match(m.ProductID, m.Printing)
	if cardID == "" {
		return "", Slab{}, Listing{}, SkipProduct
	}
	// Written so a NaN fails too
	if !(m.Grade > 0) {
		return "", Slab{}, Listing{}, SkipGrade
	}
	label, known := mtgban.SlabLabel(m.GradeLabel)
	if !known {
		return "", Slab{}, Listing{}, SkipLabel
	}
	if !(r.Price > 0) {
		return "", Slab{}, Listing{}, SkipPrice
	}
	link := r.URL
	if r.AffiliateURL != "" {
		link = r.AffiliateURL
	}
	if !onDomain(link, linkDomain) {
		return "", Slab{}, Listing{}, SkipLink
	}
	if !onDomain(r.ImageURL, imageDomain) {
		return "", Slab{}, Listing{}, SkipImage
	}
	listing = Listing{
		ItemID: r.ItemID, Price: r.Price, ShippingKnown: r.Shipping.Valid,
		BestOffer: r.BestOffer, ImageURL: r.ImageURL, URL: link, SeenAt: r.SeenAt,
		Title: strings.TrimSpace(r.Title), ListedAt: r.ListedAt, Country: r.Country,
	}
	// Unknown shipping stays 0, so it orders as free
	if r.Shipping.Valid {
		listing.Shipping = r.Shipping.Float64
	}
	// The grader as the Graded page spells it, any case, as a live lot's is;
	// one it does not list is filed with no grader, its slab on the listing.
	at := slices.IndexFunc(graders, func(g string) bool { return strings.EqualFold(g, m.Grader) })
	if at < 0 {
		listing.Slab = strings.TrimSpace(m.Grader + " " + strconv.FormatFloat(m.Grade, 'f', -1, 64) + " " + label)
		return cardID, Slab{}, listing, ""
	}
	return cardID, Slab{Grader: graders[at], Grade: m.Grade, Label: label}, listing, ""
}

// onDomain is whether raw is an https address, with no user info, on domain or
// a name under it; the host is compared in any case and without its port, and
// must be plain ASCII letters, digits and hyphens in labels none of them empty.
func onDomain(raw, domain string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for i := range len(host) {
		c := host[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' {
			return false
		}
	}
	if slices.Contains(strings.Split(host, "."), "") {
		return false
	}
	return host == domain || strings.HasSuffix(host, "."+domain)
}
