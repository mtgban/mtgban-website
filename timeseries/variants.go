package timeseries

import (
	"cmp"
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/lib/pq"
)

// Provider ids in the providers lookup table (providers.json, seeded by db_migration/02_seed_providers.sql).
// These are stable and referenced by config.json's per-dataset "provider" field.
const (
	ProviderCKRetail     int16 = 1
	ProviderCKBuylist    int16 = 2
	ProviderTCGLow       int16 = 3
	ProviderTCGMarket    int16 = 4
	ProviderTCGMid       int16 = 5
	ProviderTCGHigh      int16 = 6
	ProviderTCGDirectLow int16 = 7
	ProviderMKMLow       int16 = 8
	ProviderMKMTrend     int16 = 9
	ProviderSCGBuylist   int16 = 10
	ProviderABUBuylist   int16 = 11
	ProviderCSIBuylist   int16 = 12
	ProviderSealedEV     int16 = 13
	ProviderHABuylist    int16 = 14
	ProviderMKMMarket    int16 = 15
)

// TCGCSVProviders are the provider ids the tcgcsv ingest writes.
var TCGCSVProviders = []int16{ProviderTCGLow, ProviderTCGMarket, ProviderTCGMid, ProviderTCGHigh, ProviderTCGDirectLow}

// TCGCSVIngestOnlyProviders are the TCGCSVProviders no site's stash writes,
// so a day under any of them is a day the ingest wrote (LatestIngestDate).
var TCGCSVIngestOnlyProviders = []int16{ProviderTCGMid, ProviderTCGHigh, ProviderTCGDirectLow}

// providersJSON is the providers table as seeded; tests hold the SQL seed and the constants to it.
//
//go:embed providers.json
var providersJSON []byte

// Provider is one seeded provider: its row in the providers table and its history API store key.
type Provider struct {
	ID         int16  `json:"id"`
	Shorthand  string `json:"shorthand"`
	PublicName string `json:"public_name"`
	Kind       string `json:"kind"`
	Currency   string `json:"currency"`
	HistoryKey string `json:"history_key"`
}

// providers is providers.json, parsed once, ascending by id.
var providers = mustParseProviders(providersJSON)

// mustParseProviders parses the embedded list, panicking on a broken file.
func mustParseProviders(blob []byte) []Provider {
	var out []Provider
	if err := json.Unmarshal(blob, &out); err != nil {
		panic("timeseries: providers.json: " + err.Error())
	}
	slices.SortFunc(out, func(a, b Provider) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// Providers is every seeded provider, ascending by id, in a slice the caller may change.
func Providers() []Provider {
	return slices.Clone(providers)
}

// ProviderIDs is every seeded provider id, ascending.
func ProviderIDs() []int16 {
	ids := make([]int16, 0, len(providers))
	for _, p := range providers {
		ids = append(ids, p.ID)
	}
	return ids
}

// MagicVariant is a Magic printing's alias, the lookup columns beside its
// mtgban_id key: taken from the card, never parsed from the id.
type MagicVariant struct {
	MtgjsonUUID string
	IsFoil      bool
	IsEtched    bool
	IsAlt       bool
	Language    string
}

func (v MagicVariant) normalized() MagicVariant {
	v.MtgjsonUUID = NormalizeUUID(v.MtgjsonUUID)
	v.Language = *NormalizeLanguage(&v.Language)
	return v
}

// TCGVariant is the identity of a non-Magic (TCGplayer-keyed) product printing.
// SubType is stored as "" (never NULL) so partial-index NULL-distinctness can't
// admit duplicates (plan 17.2).
type TCGVariant struct {
	CategoryID int
	ProductID  int
	SubType    string
}

// variantIndex is one warm pass's view of the variants table. It is built
// whole, published once and never written again, so a read is a pointer load
// and a map lookup with no lock: ~20ns against ~90ns through an RWMutex when
// eight readers contend, on the path that stamps a ban_id onto every rendered
// card.
type variantIndex struct {
	// magic is keyed by mtgban_id; a row without one is only in byBanID.
	magic map[string]int64
	tcg   map[TCGVariant]int64
	// tcgByProduct maps a TCGplayer product id to its canonical ban_id (the
	// "Normal" sub-type, else the smallest ban_id), so a rendered non-Magic card
	// resolves its ban_id from memory by product id alone — the read-path analogue
	// of magic's uuid-keyed lookup, with no per-card DB round-trip. Mirrors
	// LookupTCGBanID's precedence.
	tcgByProduct map[int]int64
	// tcgSubTypesByProduct maps a TCGplayer product id to every sub-type it is
	// priced under and that sub-type's ban_id. One product covers all of a card's
	// finishes (Lorcana's "Normal" / "Cold Foil" / "Holofoil", Riftbound's
	// "Normal" / "Foil"), so a caller that knows which finish it is rendering
	// needs the whole set to pick its own row instead of the canonical one.
	tcgSubTypesByProduct map[int]map[string]int64
	// byBanID is the reverse of the maps above: what a ban_id is.
	//
	// It is worth its memory because a miss is not a millisecond, it is a
	// round-trip: ~50MB on a Magic deployment (VariantInfo is 80 bytes plus a
	// uuid, times ~390k rows) against ~60ms per lookup when the app and the
	// archive are in different regions, on the hottest path the site has.
	byBanID map[int64]VariantInfo
}

// variantCache maps a normalized variant identity to its ban_id. It is shared by
// the 12h stash cron (via the admin button too), the daily tcgcsv ingest and
// every page that stamps a ban_id onto a rendered card. The warm pass publishes
// a whole variantIndex; a variant minted since then goes in the small overlay
// behind the mutex, which only a miss on the index consults, and the next warm
// drops from the overlay the variants it read back from the table. Misses mint
// the variant with INSERT ... ON CONFLICT DO NOTHING so cross-process races
// resolve to one row.
type variantCache struct {
	warm atomic.Pointer[variantIndex]

	mu          sync.RWMutex
	mintedMagic map[string]int64
	mintedTCG   map[TCGVariant]int64
}

func (vc *variantCache) magicBanID(id string) (int64, bool) {
	if idx := vc.warm.Load(); idx != nil {
		if banID, ok := idx.magic[id]; ok {
			return banID, true
		}
	}
	vc.mu.RLock()
	banID, ok := vc.mintedMagic[id]
	vc.mu.RUnlock()
	return banID, ok
}

func (vc *variantCache) setMagicBanID(id string, banID int64) {
	vc.mu.Lock()
	if vc.mintedMagic == nil {
		vc.mintedMagic = map[string]int64{}
	}
	vc.mintedMagic[id] = banID
	vc.mu.Unlock()
}

func (vc *variantCache) tcgBanID(v TCGVariant) (int64, bool) {
	if idx := vc.warm.Load(); idx != nil {
		if id, ok := idx.tcg[v]; ok {
			return id, true
		}
	}
	vc.mu.RLock()
	id, ok := vc.mintedTCG[v]
	vc.mu.RUnlock()
	return id, ok
}

func (vc *variantCache) setTCGBanID(v TCGVariant, id int64) {
	vc.mu.Lock()
	if vc.mintedTCG == nil {
		vc.mintedTCG = map[TCGVariant]int64{}
	}
	vc.mintedTCG[v] = id
	vc.mu.Unlock()
}

func (vc *variantCache) productBanID(productID int) (int64, bool) {
	idx := vc.warm.Load()
	if idx == nil {
		return 0, false
	}
	id, ok := idx.tcgByProduct[productID]
	return id, ok
}

func (vc *variantCache) productSubTypes(productID int) (map[string]int64, bool) {
	idx := vc.warm.Load()
	if idx == nil {
		return nil, false
	}
	m, ok := idx.tcgSubTypesByProduct[productID]
	return m, ok
}

func (vc *variantCache) variant(banID int64) (VariantInfo, bool) {
	idx := vc.warm.Load()
	if idx == nil {
		return VariantInfo{}, false
	}
	v, ok := idx.byBanID[banID]
	return v, ok
}

// publish swaps in a warm pass's index, so a reader sees either the previous
// warm or this one, never a half-built one, and drops from the overlay what
// the index now holds. A mint the warm did not read - filed after its SELECT
// began, or outside its scope - stays, so the overlay is bounded by those.
func (vc *variantCache) publish(idx *variantIndex) {
	vc.mu.Lock()
	vc.warm.Store(idx)
	for v := range vc.mintedMagic {
		if _, ok := idx.magic[v]; ok {
			delete(vc.mintedMagic, v)
		}
	}
	for v := range vc.mintedTCG {
		if _, ok := idx.tcg[v]; ok {
			delete(vc.mintedTCG, v)
		}
	}
	vc.mu.Unlock()
}

// VariantScope names the slice of the variants table a process actually uses.
// Every deployment shares one table, so warming it whole is not the harmless
// default it looks like: it hands a Lorcana site Magic's uuids and nine other
// games' products, ~120MB of maps it can only miss on. The zero value does load
// everything, for a caller that cannot name its game.
type VariantScope struct {
	// Magic includes every mtgjson-keyed variant.
	Magic bool
	// TCGCategoryIDs includes the non-Magic variants filed under those
	// TCGplayer categories: the site's own game, plus every category the
	// process ingests (an ingest resolves a ban_id per price row, and a row
	// outside the cache costs a round-trip).
	TCGCategoryIDs []int
}

// VariantCounts reports what a warm loaded, per identity kind. The package does
// no logging of its own, so this is how a caller sees whether its scope
// resolved to the rows it expected — a category id that matches nothing loads
// zero and degrades to a per-card round-trip rather than failing.
type VariantCounts struct {
	Magic int
	TCG   int
}

const warmVariantSelect = `SELECT ban_id, mtgban_id, mtgjson_uuid, is_foil, is_etched, is_alt, language,
		       tcgp_category_id, tcgp_product_id, tcgp_sub_type
		FROM variants`

// buildWarmVariantQuery renders the scope as a WHERE clause. Both predicates
// match a partial unique index (variants_mtg_uk on mtgjson_uuid IS NOT NULL,
// variants_tcg_uk leading with tcgp_category_id), so a single-game scope reads
// its own rows rather than the table.
func buildWarmVariantQuery(scope VariantScope) (string, []any) {
	var conds []string
	var args []any
	if scope.Magic {
		conds = append(conds, "mtgjson_uuid IS NOT NULL")
	}
	if len(scope.TCGCategoryIDs) > 0 {
		placeholders := make([]string, len(scope.TCGCategoryIDs))
		for i, id := range scope.TCGCategoryIDs {
			placeholders[i] = fmt.Sprintf("$%d", i+1)
			args = append(args, id)
		}
		conds = append(conds, "tcgp_category_id IN ("+strings.Join(placeholders, ",")+")")
	}
	if len(conds) == 0 {
		return warmVariantSelect, nil
	}
	return warmVariantSelect + "\n\t\t WHERE " + strings.Join(conds, " OR "), args
}

// WarmVariantCache bulk-loads the scoped variants into the in-memory cache in
// one query, so a stash of ~150k printings resolves without ~150k round-trips.
// Only genuinely new printings then miss and mint. Safe to call repeatedly.
func (c *Client) WarmVariantCache(ctx context.Context, scope VariantScope) (VariantCounts, error) {
	query, args := buildWarmVariantQuery(scope)
	rows, err := c.db.QueryContext(ctx, query, args...)
	if err != nil {
		return VariantCounts{}, err
	}
	defer rows.Close()

	// Best canonical ban_id per product id, resolved after the scan since rows
	// arrive unordered: prefer the "Normal" sub-type, else the smallest ban_id
	// (matching LookupTCGBanID's ORDER BY).
	type tcgBest struct {
		banID  int64
		normal bool
	}
	magic := map[string]int64{}
	tcg := map[TCGVariant]int64{}
	byProduct := map[int]tcgBest{}
	subTypesByProduct := map[int]map[string]int64{}
	byBanID := map[int64]VariantInfo{}

	var counts VariantCounts
	for rows.Next() {
		var banID int64
		var banUUID, uuid sql.NullString
		var isFoil, isEtched, isAlt bool
		var language string
		var catID, prodID sql.NullInt64
		var subType sql.NullString
		if err := rows.Scan(&banID, &banUUID, &uuid, &isFoil, &isEtched, &isAlt, &language,
			&catID, &prodID, &subType); err != nil {
			return VariantCounts{}, err
		}
		byBanID[banID] = VariantInfo{
			BanID: banID, BanUUID: banUUID.String, MtgjsonUUID: uuid.String,
			IsFoil: isFoil, IsEtched: isEtched, IsAlt: isAlt, Language: language,
			TCGCategoryID: int(catID.Int64), TCGProductID: int(prodID.Int64),
			TCGSubType: subType.String,
		}
		if uuid.Valid {
			if banUUID.Valid {
				magic[banUUID.String] = banID
			}
			counts.Magic++
		} else if prodID.Valid {
			tcg[TCGVariant{
				CategoryID: int(catID.Int64), ProductID: int(prodID.Int64),
				SubType: subType.String,
			}] = banID
			counts.TCG++

			pid := int(prodID.Int64)
			isNormal := subType.String == "Normal"
			if cur, ok := byProduct[pid]; !ok ||
				(isNormal && !cur.normal) ||
				(isNormal == cur.normal && banID < cur.banID) {
				byProduct[pid] = tcgBest{banID: banID, normal: isNormal}
			}
			if subTypesByProduct[pid] == nil {
				subTypesByProduct[pid] = map[string]int64{}
			}
			// A duplicate sub-type can only come from a second category filing
			// the same product id; keep the smaller ban_id, as above.
			if cur, ok := subTypesByProduct[pid][subType.String]; !ok || banID < cur {
				subTypesByProduct[pid][subType.String] = banID
			}
		}
	}
	if err := rows.Err(); err != nil {
		return VariantCounts{}, err
	}
	canonical := make(map[int]int64, len(byProduct))
	for pid, best := range byProduct {
		canonical[pid] = best.banID
	}
	c.variants.publish(&variantIndex{
		magic: magic, tcg: tcg, tcgByProduct: canonical,
		tcgSubTypesByProduct: subTypesByProduct, byBanID: byBanID,
	})
	return counts, nil
}

// CachedTCGBanID returns the canonical ban_id for a non-Magic TCGplayer product
// if it is already in the in-memory cache, without touching the DB. It is the
// non-Magic counterpart of CachedMagicBanID: the read-side lookup that stamps a
// ban_id onto a rendered card by product id alone (no per-card round-trip). A miss
// (new product, or an unwarmed cache) returns ok=false and the caller falls back
// to the game-native id.
func (c *Client) CachedTCGBanID(productID int) (int64, bool) {
	return c.variants.productBanID(productID)
}

// CachedTCGSubTypeBanIDs returns every sub-type a product is priced under and
// that sub-type's ban_id, from the in-memory cache. A card's finish is not in
// the variants row itself — it is the sub-type — so this is what lets a caller
// chart the foil printing instead of the product's canonical (usually "Normal")
// one. The returned map is shared and must not be modified. A miss (new product,
// unwarmed cache) returns ok=false.
func (c *Client) CachedTCGSubTypeBanIDs(productID int) (map[string]int64, bool) {
	return c.variants.productSubTypes(productID)
}

// LookupTCGSubTypeBanIDs is CachedTCGSubTypeBanIDs against the DB, for the
// single-card paths where a round-trip is affordable and a cold cache (or a
// product ingested since warm-up) should still chart the right finish.
func (c *Client) LookupTCGSubTypeBanIDs(ctx context.Context, productID int) (map[string]int64, error) {
	rows, err := c.db.QueryContext(ctx, `
		SELECT ban_id, tcgp_sub_type FROM variants
		 WHERE tcgp_product_id=$1 ORDER BY ban_id ASC`, productID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	subTypes := map[string]int64{}
	for rows.Next() {
		var banID int64
		var subType sql.NullString
		if err := rows.Scan(&banID, &subType); err != nil {
			return nil, err
		}
		// Ascending ban_id, so the first row of a sub-type duplicated across
		// categories wins, matching the warm cache.
		if _, ok := subTypes[subType.String]; !ok {
			subTypes[subType.String] = banID
		}
	}
	return subTypes, rows.Err()
}

// ErrVariantRespelled is returned when a printing's alias row already holds
// another mtgban_id: the matcher spells the printing differently now.
type ErrVariantRespelled struct {
	BanUUID string
	Stored  string
	Alias   MagicVariant
}

func (e *ErrVariantRespelled) Error() string {
	return fmt.Sprintf("magic variant %+v is filed as %q, asked for as %q", e.Alias, e.Stored, e.BanUUID)
}

// ErrEmptyMagicID is ResolveMagicBanID's answer to an empty id, which would
// otherwise be filed as a key.
var ErrEmptyMagicID = errors.New("timeseries: empty mtgban_id")

// ResolveMagicBanID returns the ban_id filed under banUUID, minting it with
// the alias columns if new. A row holding the alias but no id adopts this one;
// one holding another id returns *ErrVariantRespelled.
func (c *Client) ResolveMagicBanID(ctx context.Context, banUUID string, alias MagicVariant) (int64, error) {
	if banUUID == "" {
		return 0, ErrEmptyMagicID
	}
	if banID, ok := c.variants.magicBanID(banUUID); ok {
		return banID, nil
	}
	alias = alias.normalized()
	banID, err := c.fileMagicVariant(ctx, banUUID, alias)
	if err != nil {
		var respelled *ErrVariantRespelled
		if errors.As(err, &respelled) {
			return 0, err
		}
		return 0, fmt.Errorf("resolve magic ban_id %q %+v: %w", banUUID, alias, err)
	}
	c.variants.setMagicBanID(banUUID, banID)
	return banID, nil
}

// fileMagicVariant is ResolveMagicBanID's trip to the table. Each statement
// commits on its own, so a read sees a row another process just filed.
func (c *Client) fileMagicVariant(ctx context.Context, banUUID string, a MagicVariant) (int64, error) {
	// No conflict target, so a clash on either unique index is a no-op.
	var banID int64
	err := c.db.QueryRowContext(ctx, `
		INSERT INTO variants (mtgban_id, mtgjson_uuid, is_foil, is_etched, is_alt, language)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT DO NOTHING
		RETURNING ban_id`,
		banUUID, a.MtgjsonUUID, a.IsFoil, a.IsEtched, a.IsAlt, a.Language,
	).Scan(&banID)
	if err != sql.ErrNoRows {
		return banID, err
	}
	if banID, ok, err := c.magicBanIDByID(ctx, banUUID); ok || err != nil {
		return banID, err
	}

	// The alias is taken, by a row with no id or with another one.
	var stored sql.NullString
	err = c.db.QueryRowContext(ctx, `
		SELECT ban_id, mtgban_id FROM variants
		 WHERE mtgjson_uuid=$1 AND is_foil=$2 AND is_etched=$3 AND is_alt=$4 AND language=$5`,
		a.MtgjsonUUID, a.IsFoil, a.IsEtched, a.IsAlt, a.Language,
	).Scan(&banID, &stored)
	if err != nil {
		return 0, err
	}
	if stored.Valid {
		if stored.String == banUUID {
			return banID, nil
		}
		return 0, &ErrVariantRespelled{BanUUID: banUUID, Stored: stored.String, Alias: a}
	}
	res, err := c.db.ExecContext(ctx,
		`UPDATE variants SET mtgban_id=$1 WHERE ban_id=$2 AND mtgban_id IS NULL`, banUUID, banID)
	if err != nil {
		return 0, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 1 {
		return banID, err
	}
	// Another process adopted the row first, maybe under another id.
	err = c.db.QueryRowContext(ctx, `
		SELECT ban_id, mtgban_id FROM variants
		 WHERE mtgjson_uuid=$1 AND is_foil=$2 AND is_etched=$3 AND is_alt=$4 AND language=$5`,
		a.MtgjsonUUID, a.IsFoil, a.IsEtched, a.IsAlt, a.Language,
	).Scan(&banID, &stored)
	if err != nil {
		// sql.ErrNoRows: the row was deleted between statements.
		return 0, err
	}
	if stored.String == banUUID {
		return banID, nil
	}
	return 0, &ErrVariantRespelled{BanUUID: banUUID, Stored: stored.String, Alias: a}
}

func (c *Client) magicBanIDByID(ctx context.Context, banUUID string) (int64, bool, error) {
	var banID int64
	err := c.db.QueryRowContext(ctx,
		`SELECT ban_id FROM variants WHERE mtgban_id=$1`, banUUID).Scan(&banID)
	if err == sql.ErrNoRows {
		return 0, false, nil
	}
	return banID, err == nil, err
}

// VariantInfo is a variants row resolved by ban_id: either a Magic printing
// (MtgjsonUUID set) or a non-Magic TCGplayer product (TCGProductID set). It is
// the bridge from a ban_id back to a chartable/displayable identity.
type VariantInfo struct {
	BanID         int64
	BanUUID       string // mtgban_id; "" for non-Magic, or a row not yet adopted
	MtgjsonUUID   string // "" for non-Magic
	IsFoil        bool
	IsEtched      bool
	IsAlt         bool
	Language      string
	TCGCategoryID int    // 0 for Magic
	TCGProductID  int    // 0 for Magic
	TCGSubType    string // "" for Magic
}

// IsMagic reports whether the variant is a Magic printing (has an mtgjson uuid).
func (v VariantInfo) IsMagic() bool { return v.MtgjsonUUID != "" }

// LookupVariant returns the identity for a ban_id, ok=false if no such variant.
// Used to chart/display a ban: id and to route Magic vs non-Magic handling.
func (c *Client) LookupVariant(ctx context.Context, banID int64) (VariantInfo, bool, error) {
	// The warm pass read this exact row; ask it before crossing the network.
	// A miss - a variant minted since the warm, or a client that never warmed -
	// falls through to the query, as does a Magic row the warm read with no
	// mtgban_id, which an adopt may have filed since. That costs a ban: chart
	// one primary-key read for a Magic row still without one.
	v, ok := c.variants.variant(banID)
	if ok && (!v.IsMagic() || v.BanUUID != "") {
		return v, true, nil
	}

	v = VariantInfo{BanID: banID}
	var banUUID, uuid, subType sql.NullString
	var catID, prodID sql.NullInt64
	err := c.db.QueryRowContext(ctx, `
		SELECT mtgban_id, mtgjson_uuid, is_foil, is_etched, is_alt, language,
		       tcgp_category_id, tcgp_product_id, tcgp_sub_type
		FROM variants WHERE ban_id=$1`, banID).Scan(
		&banUUID, &uuid, &v.IsFoil, &v.IsEtched, &v.IsAlt, &v.Language,
		&catID, &prodID, &subType)
	if err == sql.ErrNoRows {
		return VariantInfo{}, false, nil
	}
	if err != nil {
		return VariantInfo{}, false, err
	}
	v.BanUUID = banUUID.String
	v.MtgjsonUUID = uuid.String
	v.TCGCategoryID = int(catID.Int64)
	v.TCGProductID = int(prodID.Int64)
	v.TCGSubType = subType.String
	return v, true, nil
}

// LookupMagicBanIDByUUID resolves a bare mtgjson uuid to the canonical Magic
// ban_id (preferring the base printing: language empty, non-foil, non-etched,
// non-alt; else the smallest match). It lets a uuid that is in our price history
// but retired from the current matcher datastore still chart. ok=false if the
// uuid has no variant.
func (c *Client) LookupMagicBanIDByUUID(ctx context.Context, uuid string) (int64, bool, error) {
	uuid = NormalizeUUID(uuid)
	var banID int64
	err := c.db.QueryRowContext(ctx, `
		SELECT ban_id FROM variants
		 WHERE mtgjson_uuid=$1
		 ORDER BY (language='' AND is_alt=false AND is_foil=false AND is_etched=false) DESC, ban_id ASC
		 LIMIT 1`, uuid).Scan(&banID)
	if err == sql.ErrNoRows {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return banID, true, nil
}

// LookupTCGBanID resolves a bare TCGplayer product id to a canonical non-Magic
// variant, preferring sub-type "Normal" (the base printing) and otherwise the
// smallest ban_id. ok=false when the product has no ingested variant. For a
// precise sub-type, chart the ban: id directly instead.
func (c *Client) LookupTCGBanID(ctx context.Context, productID int) (VariantInfo, bool, error) {
	v := VariantInfo{TCGProductID: productID}
	var catID sql.NullInt64
	var subType sql.NullString
	err := c.db.QueryRowContext(ctx, `
		SELECT ban_id, tcgp_category_id, tcgp_sub_type FROM variants
		 WHERE tcgp_product_id=$1
		 ORDER BY (tcgp_sub_type='Normal') DESC, ban_id ASC LIMIT 1`, productID).Scan(
		&v.BanID, &catID, &subType)
	if err == sql.ErrNoRows {
		return VariantInfo{}, false, nil
	}
	if err != nil {
		return VariantInfo{}, false, err
	}
	v.TCGCategoryID = int(catID.Int64)
	v.TCGSubType = subType.String
	return v, true, nil
}

// CachedMagicBanID returns the ban_id filed under banUUID if it is already in
// the in-memory cache, without touching the DB or minting. It is the read-side
// lookup for stamping a ban_id onto rendered cards (no per-card round-trip);
// warm the cache once with WarmVariantCache. A miss (new printing, or an
// unwarmed cache) returns ok=false and the caller falls back to the uuid path.
func (c *Client) CachedMagicBanID(banUUID string) (int64, bool) {
	return c.variants.magicBanID(banUUID)
}

// A non-Magic ban_id is computed from the variant rather than drawn from the
// identity sequence, so the snapshot and the ingest can both name a printing's
// id before its row exists:
//
//	category << 40 | product << 8 | sub-type code
//
// The category keeps a game's ids in one block, which is what #578's
// RANGE(ban_id) partitions want, and the identity sequence (Magic, and every
// non-Magic variant filed before this) is ~2M, far below category 1's block at
// 2^40. Keeping category under 2^13 keeps every id under 2^53, so one survives
// a trip through JavaScript as a number.
const (
	tcgBanIDCategoryShift = 40
	tcgBanIDProductShift  = 8
	tcgBanIDMaxCategory   = 1<<13 - 1
	tcgBanIDMaxProduct    = 1<<(tcgBanIDCategoryShift-tcgBanIDProductShift) - 1
)

// tcgSubTypeCodes numbers the TCGplayer sub-types for TCGBanID: the sixteen
// matcher.Finishes names, which are every sub-type the variants table held
// when this was written. The codes are part of every derived id, so append a
// new name with the next free code and never renumber one.
var tcgSubTypeCodes = map[string]int64{
	"":                               0,
	"Normal":                         1,
	"Foil":                           2,
	"Rainbow Foil":                   3,
	"Cold Foil":                      4,
	"Holofoil":                       5,
	"Reverse Holofoil":               6,
	"1st Edition":                    7,
	"Unlimited":                      8,
	"Limited":                        9,
	"1st Edition Holofoil":           10,
	"Unlimited Holofoil":             11,
	"1st Edition Normal":             12,
	"1st Edition Rainbow Foil":       13,
	"1st Edition Cold Foil":          14,
	"Unlimited Edition Normal":       15,
	"Unlimited Edition Rainbow Foil": 16,
}

// TCGBanID is the ban_id a new non-Magic variant is filed under. ok is false
// for a sub-type tcgSubTypeCodes has no code for, or a category or product
// past its field; EnsureTCGVariants falls back to the identity sequence then.
//
// A variant filed before ids were derived keeps the sequence id it was given,
// since every price row and every ban: link already points at it, so this
// says what a new row will be called, not what an existing one is. Look an
// existing one up.
func TCGBanID(v TCGVariant) (int64, bool) {
	code, ok := tcgSubTypeCodes[v.SubType]
	if !ok || v.CategoryID < 1 || v.CategoryID > tcgBanIDMaxCategory ||
		v.ProductID < 1 || v.ProductID > tcgBanIDMaxProduct {
		return 0, false
	}
	return int64(v.CategoryID)<<tcgBanIDCategoryShift |
		int64(v.ProductID)<<tcgBanIDProductShift | code, true
}

// ResolveTCGBanID returns the ban_id for a non-Magic variant, filing the
// variant under its TCGBanID if it is new.
func (c *Client) ResolveTCGBanID(ctx context.Context, v TCGVariant) (int64, error) {
	if cached, ok := c.variants.tcgBanID(v); ok {
		return cached, nil
	}
	ids, err := c.EnsureTCGVariants(ctx, []TCGVariant{v})
	if err != nil {
		return 0, err
	}
	banID, ok := ids[v]
	if !ok {
		return 0, fmt.Errorf("resolve tcg ban_id %+v: no row after insert", v)
	}
	return banID, nil
}

// EnsureTCGVariants files every variant not already in the table and returns
// the ban_id of each, cached or not. A new one gets its TCGBanID, or the next
// identity value where it has none.
//
// The ids come back from a read by identity after the insert, never from the
// derivation, so a variant filed under a sequence id before ids were derived
// answers with that one. A variant whose derived id some other row holds is
// left out of the result rather than handed that row's id. A read-only
// client files nothing and answers the variants already there.
func (c *Client) EnsureTCGVariants(ctx context.Context, vs []TCGVariant) (map[TCGVariant]int64, error) {
	out := make(map[TCGVariant]int64, len(vs))
	var cats, prods []int64
	var subTypes []string
	var derived []sql.NullInt64
	for _, v := range vs {
		if banID, ok := c.variants.tcgBanID(v); ok {
			out[v] = banID
			continue
		}
		banID, ok := TCGBanID(v)
		cats = append(cats, int64(v.CategoryID))
		prods = append(prods, int64(v.ProductID))
		subTypes = append(subTypes, v.SubType)
		derived = append(derived, sql.NullInt64{Int64: banID, Valid: ok})
	}
	if len(cats) == 0 {
		return out, nil
	}

	// Two statements, not one with a CTE: the read has to see rows another
	// process filed concurrently, which a SELECT sharing the INSERT's snapshot
	// would not. A NULL derived id takes the identity default instead.
	//
	// ON CONFLICT names no target so a clash on either the identity key or
	// the ban_id is a no-op; the read below sorts out which.
	if !c.readOnly {
		_, err := c.db.ExecContext(ctx, `
			INSERT INTO variants (ban_id, tcgp_category_id, tcgp_product_id, tcgp_sub_type)
			OVERRIDING SYSTEM VALUE
			SELECT coalesce(d, nextval(pg_get_serial_sequence('variants', 'ban_id'))), c, p, s
			  FROM unnest($1::bigint[], $2::int[], $3::int[], $4::text[]) AS t(d, c, p, s)
			ON CONFLICT DO NOTHING`,
			pq.Array(derived), pq.Array(cats), pq.Array(prods), pq.Array(subTypes))
		if err != nil {
			return nil, fmt.Errorf("file tcg variants: %w", err)
		}
	}
	rows, err := c.db.QueryContext(ctx, `
		SELECT v.ban_id, v.tcgp_category_id, v.tcgp_product_id, v.tcgp_sub_type
		  FROM unnest($1::int[], $2::int[], $3::text[]) AS t(c, p, s)
		  JOIN variants v ON v.tcgp_category_id = t.c AND v.tcgp_product_id = t.p
		                 AND v.tcgp_sub_type = t.s`,
		pq.Array(cats), pq.Array(prods), pq.Array(subTypes))
	if err != nil {
		return nil, fmt.Errorf("read tcg variants: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var banID int64
		var v TCGVariant
		if err := rows.Scan(&banID, &v.CategoryID, &v.ProductID, &v.SubType); err != nil {
			return nil, err
		}
		c.variants.setTCGBanID(v, banID)
		out[v] = banID
	}
	return out, rows.Err()
}

//go:embed schema_variants_mtgban_id.sql
var variantsBanUUIDSchemaSQL string

// EnsureVariantsSchema adds variants.mtgban_id and its unique index if they
// are missing. It asks the catalog first, since the DDL locks the table even
// when it skips; no-op on a read-only client.
func (c *Client) EnsureVariantsSchema(ctx context.Context) error {
	if c.readOnly {
		return nil
	}
	var haveCol, haveIdx bool
	if err := c.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM information_schema.columns
		                WHERE table_schema='public' AND table_name='variants' AND column_name='mtgban_id'),
		       to_regclass('public.variants_mtgban_id_uk') IS NOT NULL`).Scan(&haveCol, &haveIdx); err != nil {
		return fmt.Errorf("timeseries: check variants.mtgban_id: %w", err)
	}
	if haveCol && haveIdx {
		return nil
	}
	if err := c.execDDL(ctx, variantsBanUUIDSchemaSQL); err != nil {
		return fmt.Errorf("timeseries: ensure variants.mtgban_id: %w", err)
	}
	return nil
}
