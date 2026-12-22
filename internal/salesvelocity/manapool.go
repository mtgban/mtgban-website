package salesvelocity

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"hash/fnv"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
)

// ManaPoolProductsQuery is the products with a sale stamped after a time,
// naive UTC as the newspaper writes it. A card's key is MTGJSON's uuid.
const ManaPoolProductsQuery = `
	SELECT product_key, kind, coalesce(tcgplayer_product_id, 0), url
	  FROM manapoolproductmodel
	 WHERE product_key IN (SELECT product_key FROM manapoolrecentsalemodel WHERE pulled_at > $1)`

// ManaPoolSalesQuery is the sales stamped after a time, but for those Mana
// Pool has since taken out of its feed.
const ManaPoolSalesQuery = `
	SELECT product_key, language, finish, condition, sale_date, price_cents, quantity, ordinal, pulled_at
	  FROM manapoolrecentsalemodel r
	 WHERE pulled_at > $1
	   AND NOT EXISTS (
	       SELECT 1 FROM manapoolsalemodel s
	        WHERE s.gone_at IS NOT NULL
	          AND s.product_key = r.product_key AND s.language = r.language AND s.finish = r.finish
	          AND s.condition = r.condition AND s.sale_date = r.sale_date AND s.price_cents = r.price_cents
	          AND s.quantity = r.quantity AND s.ordinal = r.ordinal)`

// manaPoolConditions are Mana Pool's names for the grades, in Grades' order.
// A sealed product has none.
var manaPoolConditions = [len(Grades)]string{"NM", "LP", "MP", "HP", "DMG", ""}

// ManaPoolCondition is Mana Pool's name for grade, "" for Unopened.
func ManaPoolCondition(grade string) string {
	i := slices.Index(Grades[:], grade)
	if i < 0 {
		return ""
	}
	return manaPoolConditions[i]
}

// manaPoolProduct is one row of ManaPoolProductsQuery, less its key.
type manaPoolProduct struct {
	Sealed      bool
	TCGplayerID int
	URL         string
}

// manaPoolRow is one row of ManaPoolSalesQuery.
type manaPoolRow struct {
	Product, Language, Finish string
	Condition                 string
	Day                       time.Time
	Cents, Qty, Ordinal       int64
	Pulled                    time.Time
}

// LoadManaPool is Load for Mana Pool's sales, which are all Magic's.
func (s *RecentStore) LoadManaPool(ctx context.Context, db *sql.DB, b *matcher.Backend, now time.Time) (result, problem string) {
	return s.load(b, now, "Mana Pool sales", func(since time.Time, rb *recentBuilder) error {
		return scanManaPool(ctx, db, b, since, rb)
	})
}

// scanManaPool reads the sales stamped after since into rb one row at a time.
func scanManaPool(ctx context.Context, q salesQuerier, b *matcher.Backend, since time.Time, rb *recentBuilder) error {
	products, err := readManaPoolProducts(ctx, q, since)
	if err != nil {
		return err
	}
	rows, err := q.QueryContext(ctx, ManaPoolSalesQuery, naive(since))
	if err != nil {
		return err
	}
	defer rows.Close()

	mb := newManaPoolBuilder(rb, b, products)
	for rows.Next() {
		var row manaPoolRow
		err := rows.Scan(&row.Product, &row.Language, &row.Finish, &row.Condition, &row.Day, &row.Cents, &row.Qty, &row.Ordinal, &row.Pulled)
		if err != nil {
			return err
		}
		row.Day = asUTC(row.Day)
		row.Pulled = asUTC(row.Pulled)
		mb.add(row)
	}
	return rows.Err()
}

// readManaPoolProducts is the products with a sale stamped after since, by key.
func readManaPoolProducts(ctx context.Context, q salesQuerier, since time.Time) (map[string]manaPoolProduct, error) {
	rows, err := q.QueryContext(ctx, ManaPoolProductsQuery, naive(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	products := map[string]manaPoolProduct{}
	for rows.Next() {
		var key, kind string
		var p manaPoolProduct
		err := rows.Scan(&key, &kind, &p.TCGplayerID, &p.URL)
		if err != nil {
			return nil, err
		}
		p.Sealed = kind == "sealed"
		products[key] = p
	}
	return products, rows.Err()
}

// manaPoolBuilder files Mana Pool's rows in a recentBuilder.
type manaPoolBuilder struct {
	*recentBuilder
	b        *matcher.Backend
	products map[string]manaPoolProduct
	sealed   map[int][]string

	// What the last row resolved to: a product's rows come together.
	last    [3]string
	cardID  string
	foreign bool
}

func newManaPoolBuilder(rb *recentBuilder, b *matcher.Backend, products map[string]manaPoolProduct) *manaPoolBuilder {
	return &manaPoolBuilder{
		recentBuilder: rb,
		b:             b,
		products:      products,
		sealed:        b.BuildSealedProductMap("tcgplayerProductId"),
	}
}

// add files row under its card and grade.
func (mb *manaPoolBuilder) add(row manaPoolRow) {
	mb.read(row.Pulled)
	product := mb.products[row.Product]
	grade := slices.Index(manaPoolConditions[:], row.Condition)
	if grade < 0 || product.Sealed != (row.Condition == "") {
		mb.drop(row.Condition)
		return
	}
	order, ok := row.order()
	if !ok {
		mb.st.undated++
		return
	}
	if key := [3]string{row.Product, row.Language, row.Finish}; key != mb.last {
		mb.last = key
		mb.cardID, mb.foreign = mb.match(product, row)
	}
	if mb.foreign {
		mb.st.foreign++
		return
	}
	if mb.cardID == "" {
		mb.st.unmatched++
		return
	}
	mb.file(mb.cardID, grade, order).Page = product.URL
}

// match is the card id of what row sold, "" for none. foreign says that the
// datastore has the card, but not in the sale's language.
func (mb *manaPoolBuilder) match(product manaPoolProduct, row manaPoolRow) (cardID string, foreign bool) {
	if product.Sealed {
		uuids := mb.sealed[product.TCGplayerID]
		if product.TCGplayerID == 0 || len(uuids) != 1 {
			return "", false
		}
		return uuids[0], false
	}

	foil, etched := row.Finish == "FO", row.Finish == "EF"
	cardID, err := mb.b.MatchID(row.Product, foil, etched)
	if err != nil && product.TCGplayerID != 0 {
		// A two-sided token is a product of Mana Pool's own.
		cardID, err = mb.b.MatchID(strconv.Itoa(product.TCGplayerID), foil, etched)
	}
	if err != nil {
		return "", false
	}
	co, err := mb.b.GetUUID(cardID)
	if err != nil || co.Foil != foil || co.Etched != etched {
		return "", false
	}
	// A foil sale does not say which of a token's two treatments it was.
	if foil && strings.Contains(co.Identifiers["tokenPairFoilTreatments"], ",") {
		return "", false
	}
	// The table names English by the empty tag, and Portuguese without the
	// "(Brazil)" the datastore adds, so the printing's language holds it.
	language, found := matcher.LanguageCode2LanguageTag[strings.ToLower(row.Language)]
	if !found {
		return "", true
	}
	if strings.Contains(co.Language, cmp.Or(language, "English")) {
		return cardID, false
	}
	copyID, err := mb.b.MatchIDLanguage(cardID, language)
	if err != nil {
		return "", true
	}
	copied, err := mb.b.GetUUID(copyID)
	if err != nil || copied.Foil != foil || copied.Etched != etched {
		return "", true
	}
	return copyID, false
}

// order is row as an Order at the start of its day, which is all Mana Pool
// says of when, false when the day does not fit. Its ordinal, which tells
// equal sales of a day apart, goes in the ID.
func (row manaPoolRow) order() (Order, bool) {
	h := fnv.New32a()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%d", row.Product, row.Language, row.Finish, row.Ordinal)
	return clampOrder(ManaPool, row.Day, row.Cents, row.Qty, h.Sum32())
}
