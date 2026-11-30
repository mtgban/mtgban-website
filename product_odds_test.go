package main

import (
	"io"
	"log"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/sealed"
	"github.com/mtgban/mtgban-website/internal/currency"
)

func TestOddsLabel(t *testing.T) {
	tests := []struct {
		expected   float64
		guaranteed int
		random     bool
		want       string
	}{
		{0.25, 0, false, ""}, // fixed contents: no odds to state
		{1, 1, false, ""},    // a fixed deck's card: no label either
		{0, 0, true, ""},     // the product never yields the card
		{-1, 0, true, ""},    // a count below zero is no count
		{0.5, 0, true, "1 in 2"},
		{0.0833, 0, true, "1 in 12"},
		{0.014, 0, true, "1 in 71"},
		{0.12, 0, true, "1 in 8.3"}, // one decimal below 10, so 0.6 is not "1 in 2"
		{0.1, 0, true, "1 in 10"},
		{0.0995, 0, true, "1 in 10"}, // not "1 in 10.0"
		{0.7, 0, true, "1 in 1.4"},
		{0.949, 0, true, "1 in 1.1"},
		{0.6, 0, true, "1 in 1.7"},
		{0.4, 0, true, "1 in 2.5"},
		{0.95, 0, true, "~0.95 each"}, // never "1 in 1": from 0.95 the count is the label
		{0.96, 0, true, "~0.96 each"},
		{0.999, 0, true, "~1 each"},
		{1, 0, true, "~1 each"},
		{2.5, 0, true, "~2.5 each"},
		{36, 0, true, "~36 each"},
		{1, 1, true, "1"},      // a bundle's promo: held, not drawn
		{1.0127, 1, true, "1"}, // held once; a booster's chance is too small to show
		{1.04, 1, true, "1"},
		{1.06, 1, true, "1+"},
		{2, 2, true, "2"},
		{2.09, 2, true, "2+"},
		{6.67, 6, true, "6+"}, // a bundle's lands, and more in its boosters
	}
	for _, tc := range tests {
		if got := oddsLabel(tc.expected, tc.guaranteed, tc.random); got != tc.want {
			t.Errorf("oddsLabel(%v, %d, %v) = %q, want %q", tc.expected, tc.guaranteed, tc.random, got, tc.want)
		}
	}
}

func TestExpectedCopies(t *testing.T) {
	tests := []struct {
		expected float64
		want     string
	}{
		{0.0833, "0.083 copies expected"},
		{0.003, "0.003 copies expected"},          // not "0", which two decimals would say
		{0.000076, "under 0.001 copies expected"}, // never exponent form
		{0.6, "0.6 copies expected"},
		{0.9995, "1 copy expected"}, // singular by the shown count, not the float
		{1, "1 copy expected"},
		{1.004, "1 copy expected"},
		{2.5, "2.5 copies expected"},
		{36, "36 copies expected"},
	}
	for _, tc := range tests {
		if got := expectedCopies(tc.expected); got != tc.want {
			t.Errorf("expectedCopies(%v) = %q, want %q", tc.expected, got, tc.want)
		}
	}
}

// randomSourceCard finds a card one of whose source products is random and
// yields it, with that product, so the label has something to say.
func randomSourceCard(t *testing.T) (*matcher.CardObject, *matcher.CardObject) {
	t.Helper()
	b := backend()
	for _, uuid := range b.GetUUIDs() {
		co, err := b.GetUUID(uuid)
		if err != nil || co.Sealed {
			continue
		}
		for _, productUUID := range cardobject2sources(co) {
			product, err := b.GetUUID(productUUID)
			if err != nil || !sealed.IsRandom(b, product.SetCode, product.UUID) {
				continue
			}
			entries, err := sealed.ProductCounts(b, product.SetCode, product.UUID)
			if err != nil {
				continue
			}
			for _, entry := range entries {
				if entry.UUID == co.UUID && entry.Total() > 0 {
					return co, product
				}
			}
		}
	}
	t.Skip("no card with a random source product that yields it")
	return nil, nil
}

// fixedSourceCard finds a card whose source product is not random.
func fixedSourceCard(t *testing.T) (*matcher.CardObject, *matcher.CardObject) {
	t.Helper()
	b := backend()
	for _, uuid := range b.GetUUIDs() {
		co, err := b.GetUUID(uuid)
		if err != nil || co.Sealed {
			continue
		}
		for _, productUUID := range cardobject2sources(co) {
			product, err := b.GetUUID(productUUID)
			if err != nil || sealed.IsRandom(b, product.SetCode, product.UUID) {
				continue
			}
			return co, product
		}
	}
	t.Skip("no card with a fixed source product")
	return nil, nil
}

var oddsLabelShape = regexp.MustCompile(`^(1 in [0-9.]+|~[0-9.]+ each|[0-9]+\+?)$`)

// summedCounts is the uncached path: a card's expected copies in a product,
// summed over the product's entries, the copies held whole, and whether the
// product is random.
func summedCounts(t *testing.T, co, product *matcher.CardObject) (float64, int, bool) {
	t.Helper()
	entries, err := sealed.ProductCounts(backend(), product.SetCode, product.UUID)
	if err != nil {
		t.Fatal(err)
	}
	var expected float64
	var guaranteed int
	for _, entry := range entries {
		if entry.UUID == co.UUID {
			expected += entry.Total()
			if entry.ExpectedCount == 1 {
				guaranteed += entry.Copies
			}
		}
	}
	return expected, guaranteed, sealed.IsRandom(backend(), product.SetCode, product.UUID)
}

func TestProductOddsLabelsARandomProduct(t *testing.T) {
	skipWithoutDatastore(t)
	co, product := randomSourceCard(t)

	got, title := currentDatastore().odds.label(product.UUID, co.UUID)
	if !oddsLabelShape.MatchString(got) {
		t.Fatalf("label(%s, %s) = %q, want a 1 in N, ~X each or N label", product.Name, co.Name, got)
	}

	expected, guaranteed, _ := summedCounts(t, co, product)
	if want := oddsLabel(expected, guaranteed, true); got != want {
		t.Errorf("label = %q, want %q from the summed counts", got, want)
	}
	if want := expectedCopies(expected); title != want {
		t.Errorf("title = %q, want %q", title, want)
	}
}

// guaranteedSourceCard finds a card a random product always holds, as a
// bundle holds its promo beside the boosters.
func guaranteedSourceCard(t *testing.T) (*matcher.CardObject, *matcher.CardObject) {
	t.Helper()
	b := backend()
	for _, uuid := range b.GetUUIDs() {
		co, err := b.GetUUID(uuid)
		if err != nil || co.Sealed {
			continue
		}
		for _, productUUID := range cardobject2sources(co) {
			product, err := b.GetUUID(productUUID)
			if err != nil {
				continue
			}
			_, guaranteed, random := summedCounts(t, co, product)
			if random && guaranteed > 0 {
				return co, product
			}
		}
	}
	t.Skip("no card a random product always holds")
	return nil, nil
}

func TestProductOddsGuaranteedCardShowsItsCount(t *testing.T) {
	skipWithoutDatastore(t)
	co, product := guaranteedSourceCard(t)

	expected, guaranteed, _ := summedCounts(t, co, product)
	got, title := currentDatastore().odds.label(product.UUID, co.UUID)
	want := strconv.Itoa(guaranteed)
	if expected-float64(guaranteed) >= moreFrom {
		want += "+"
	}
	if got != want {
		t.Errorf("label(%s, %s) = %q, want %q", product.Name, co.Name, got, want)
	}
	if want := expectedCopies(expected); title != want {
		t.Errorf("title = %q, want %q", title, want)
	}
}

func TestProductOddsNilLabelsNothing(t *testing.T) {
	skipWithoutDatastore(t)
	co, product := randomSourceCard(t)

	// The datastore before the first load has no odds; uuid2card then
	// builds the plain list.
	var odds *productOdds
	if got, title := odds.label(product.UUID, co.UUID); got != "" || title != "" {
		t.Errorf("nil odds labelled %s in %s (%q, %q), want no label", co.Name, product.Name, got, title)
	}
}

func TestProductOddsFixedProductHasNoLabel(t *testing.T) {
	skipWithoutDatastore(t)
	co, product := fixedSourceCard(t)

	if got, title := currentDatastore().odds.label(product.UUID, co.UUID); got != "" || title != "" {
		t.Errorf("label on the fixed product %s = (%q, %q), want no label", product.Name, got, title)
	}
}

func TestProductOddsUnknownProductIsEmpty(t *testing.T) {
	skipWithoutDatastore(t)
	co, _ := randomSourceCard(t)

	if got, _ := currentDatastore().odds.label("not-a-product", co.UUID); got != "" {
		t.Errorf("label on an unknown product = %q, want no label", got)
	}
}

// TestNewDatastoreCountsEverySourceProduct: the load counts every product
// a card lists as its source, but those ProductCounts rejects.
func TestNewDatastoreCountsEverySourceProduct(t *testing.T) {
	skipWithoutDatastore(t)
	ds := currentDatastore()
	b := ds.backend
	for productUUID := range ds.sources.byProduct {
		product, err := b.GetUUID(productUUID)
		if err != nil {
			continue
		}
		_, err = sealed.ProductCounts(b, product.SetCode, product.UUID)
		_, found := ds.odds.yield[productUUID]
		if found != (err == nil) {
			t.Errorf("%s: counted %v, ProductCounts error %v", product.Name, found, err)
		}
	}
}

// sealedUUIDs returns n products the backend knows.
func sealedUUIDs(t *testing.T, n int) []string {
	t.Helper()
	uuids := backend().GetSealedUUIDs()
	if len(uuids) < n {
		t.Skipf("only %d sealed products loaded, need %d", len(uuids), n)
	}
	return uuids[:n]
}

// productTrack is the count mark productsHTML gives each product link.
const productTrack = ` data-track="ui.sidebar.products" data-track-value="click"`

// oldProductsHTML is the markup uuid2card built before productsHTML, plus
// the count mark, so the refactor stays pinned byte for byte.
func oldProductsHTML(b *matcher.Backend, sourceSealed []string) (string, int) {
	var products string
	var numProducts int
	if len(sourceSealed) > 0 {
		products += "<h4>"
		for _, sealed := range sourceSealed {
			sealedCo, err := b.GetUUID(sealed)
			if err != nil {
				continue
			}
			products += "<a href=/sealed?q=" + sealed + productTrack + ">" + sealedCo.Name + "</a>"
			numProducts++
		}
		products += "</h4>"
		if len(sourceSealed) > 5 {
			products = strings.Replace(products, "h4>", "h6>", -1)
		} else if len(sourceSealed) > 3 {
			products = strings.Replace(products, "h4>", "h5>", -1)
		}
	}
	return products, numProducts
}

func TestProductsHTMLWithoutOddsIsUnchanged(t *testing.T) {
	skipWithoutDatastore(t)
	for _, n := range []int{0, 1, 3, 4, 5, 6} {
		uuids := sealedUUIDs(t, n)
		wantHTML, wantCount := oldProductsHTML(backend(), uuids)
		gotHTML, gotCount := productsHTML(backend(), uuids, nil, "")
		if gotHTML != wantHTML || gotCount != wantCount {
			t.Errorf("%d products: got (%q, %d), want (%q, %d)", n, gotHTML, gotCount, wantHTML, wantCount)
		}
	}
}

func TestProductsHTMLLabelsOnlyWhereOddsAnswer(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := sealedUUIDs(t, 2)
	odds := &productOdds{yield: map[string]*productYield{
		uuids[0]: {counts: map[string]float64{"card": 1.0 / 12}, random: true},
		uuids[1]: {counts: map[string]float64{}, random: true},
	}}
	first, _ := backend().GetUUID(uuids[0])
	second, _ := backend().GetUUID(uuids[1])

	got, count := productsHTML(backend(), uuids, odds, "card")
	if count != 2 {
		t.Errorf("count = %d, want 2", count)
	}
	want := "<h4><a href=/sealed?q=" + uuids[0] + productTrack + ">" + first.Name +
		` <span class="product-odds" title="0.083 copies expected">1 in 12</span></a>` +
		"<a href=/sealed?q=" + uuids[1] + productTrack + ">" + second.Name + "</a></h4>"
	if got != want {
		t.Errorf("productsHTML =\n%s\nwant\n%s", got, want)
	}
}

func TestProductsHTMLSkipsUnknownProduct(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := sealedUUIDs(t, 1)
	odds := &productOdds{yield: map[string]*productYield{
		uuids[0]: {counts: map[string]float64{"card": 0.5}, random: true},
	}}

	got, count := productsHTML(backend(), append([]string{"not-a-product"}, uuids...), odds, "card")
	if count != 1 {
		t.Errorf("count = %d, want 1 (the unknown product is skipped)", count)
	}
	if !strings.Contains(got, ">1 in 2</span>") {
		t.Errorf("markup lost the known product's label: %s", got)
	}
	if strings.Contains(got, "not-a-product") {
		t.Errorf("markup names the unknown product: %s", got)
	}
}

func TestSearchMetadataLabelsProducts(t *testing.T) {
	skipWithoutDatastore(t)
	co, product := randomSourceCard(t)

	ds := currentDatastore()
	metadata, _ := searchMetadata(ds, currentPrices(), nil, currency.Display{}, []string{co.UUID}, false)
	card, ok := metadata[co.UUID]
	if !ok {
		t.Fatal("searchMetadata returned no card")
	}
	if !strings.Contains(card.Products, `<span class="product-odds" title="`) {
		t.Errorf("Products carries no odds label:\n%s", card.Products)
	}
	if !strings.Contains(card.Products, ">"+product.Name+" <span") {
		t.Errorf("Products does not label %s:\n%s", product.Name, card.Products)
	}
	if card.NumProducts < 1 {
		t.Errorf("NumProducts = %d, want at least the labelled product", card.NumProducts)
	}
}

// TestUUID2CardBuildsProductsOnce: uuid2card labels the list itself when
// handed the odds, so searchMetadata has nothing to rebuild.
func TestUUID2CardBuildsProductsOnce(t *testing.T) {
	skipWithoutDatastore(t)
	co, product := randomSourceCard(t)
	ds := currentDatastore()

	plain := uuid2card(backend(), currentPrices(), co.UUID, false, nil)
	if strings.Contains(plain.Products, "product-odds") {
		t.Errorf("uuid2card without odds labelled the products: %s", plain.Products)
	}
	labelled := uuid2card(backend(), currentPrices(), co.UUID, false, ds.odds)
	if !strings.Contains(labelled.Products, ">"+product.Name+` <span class="product-odds"`) {
		t.Errorf("uuid2card with odds did not label %s: %s", product.Name, labelled.Products)
	}
	if labelled.NumProducts != plain.NumProducts {
		t.Errorf("NumProducts %d with odds, %d without", labelled.NumProducts, plain.NumProducts)
	}
	metadata, _ := searchMetadata(ds, currentPrices(), nil, currency.Display{}, []string{co.UUID}, false)
	if metadata[co.UUID].Products != labelled.Products {
		t.Errorf("searchMetadata's Products differ from uuid2card's with the same odds:\n%s\n%s",
			metadata[co.UUID].Products, labelled.Products)
	}
}

func TestSearchMetadataLeavesSealedProductsAlone(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := sealedUUIDs(t, 1)

	metadata, _ := searchMetadata(currentDatastore(), currentPrices(), nil, currency.Display{}, uuids, false)
	card := metadata[uuids[0]]
	plain := uuid2card(backend(), currentPrices(), uuids[0], false, nil)
	if card.Products != plain.Products || card.NumProducts != plain.NumProducts {
		t.Errorf("a sealed result's products changed: got (%q, %d), want (%q, %d)",
			card.Products, card.NumProducts, plain.Products, plain.NumProducts)
	}
	if strings.Contains(card.Products, "product-odds") {
		t.Errorf("a sealed result carries odds labels: %s", card.Products)
	}
}

// productWithVariableCards finds a product whose variable reading answers
// with cards rather than with the packs it wraps - a Fat Pack might hold its
// boosters, and the odds are of the cards inside those, not of the boosters -
// and whose cards are not all equally likely, so that an order means something.
func productWithVariableCards(t *testing.T) *matcher.CardObject {
	t.Helper()
	for _, code := range backend().GetAllSets() {
		set, err := backend().GetSet(code)
		if err != nil {
			continue
		}
		for _, product := range set.SealedProduct {
			if !sealed.HasDecklist(backend(), code, product.UUID) ||
				!sealed.IsRandom(backend(), code, product.UUID) {
				continue
			}
			co, err := backend().GetUUID(product.UUID)
			if err != nil {
				continue
			}
			config := parseSearchOptionsNG(backend(), currentPrices(), `variable:"`+co.Name+`"`, nil, nil, nil)
			found, err := searchAndFilter(currentDatastore(), currentPrices(), config)
			if err != nil || !containsSingles(backend(), found) {
				continue
			}
			odds := dropOdds(backend(), config)
			distinct := map[float64]bool{}
			for _, uuid := range found {
				if rate, ok := odds[uuid]; ok {
					distinct[rate] = true
				}
			}
			if len(distinct) > 1 {
				return co
			}
		}
	}
	return nil
}

// Only the variable reading asks how likely each card is: the fixed list is
// certain, and everything a product can hold mixes the two.
func TestDropOddsAnswerTheVariableReadingOnly(t *testing.T) {
	skipWithoutDatastore(t)
	co := productWithVariableCards(t)
	if co == nil {
		t.Skip("this datastore has no product whose variable reading holds cards")
	}

	for _, mode := range []string{ContentsAll, ContentsFixed} {
		config := parseSearchOptionsNG(backend(), currentPrices(), mode+`:"`+co.Name+`"`, nil, nil, nil)
		if odds := dropOdds(backend(), config); odds != nil {
			t.Errorf("the %s reading carries odds for %d cards", mode, len(odds))
		}
	}
	if dropOdds(backend(), SearchConfig{}) != nil {
		t.Error("an ordinary search carries odds")
	}

	config := parseSearchOptionsNG(backend(), currentPrices(), `variable:"`+co.Name+`"`, nil, nil, nil)
	odds := dropOdds(backend(), config)
	if len(odds) == 0 {
		t.Fatalf("%s opens into nothing", co.Name)
	}
	for uuid, rate := range odds {
		if rate <= 0 {
			t.Errorf("%s comes out of %s at %v", uuid, co.Name, rate)
		}
	}

	// And the cards the reading finds are the ones it answers for. Not
	// every one: a Countdown Kit upgrades cards to foil at a chance the data
	// cannot express, and those foils have no odds to show.
	found, err := searchAndFilter(currentDatastore(), currentPrices(), config)
	if err != nil {
		t.Fatal(err)
	}
	var known int
	for _, uuid := range found {
		if _, ok := odds[uuid]; ok {
			known++
		}
	}
	if known == 0 {
		t.Errorf("none of the %d cards %s might hold has odds", len(found), co.Name)
	}
}

// An average count prints as a bare number with the decimals it needs and no
// more, and never a percentage - the same card counted from more than one
// slot can pass 1, past what a chance could mean.
func TestFormatExpectedCount(t *testing.T) {
	for _, tt := range []struct {
		count float64
		want  string
	}{
		{1, "1"},
		{0.2, "0.2"},
		{0.125, "0.12"},
		{0.0007, "0"},
		{1.5, "1.5"},
	} {
		if got := formatExpectedCount(tt.count); got != tt.want {
			t.Errorf("%v prints as %q, want %q", tt.count, got, tt.want)
		}
	}
}

// On the page, each card the product might hold carries its expected count
// of copies as an index row, and the sort puts the fewest-expected card
// first - a variable search is for finding the card expected in the fewest
// copies, not the commons already obvious from their sheer number under
// every other sort.
func TestVariableReadingShowsAndSortsByDropRate(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}
	co := productWithVariableCards(t)
	if co == nil {
		t.Skip("this datastore has no product whose variable reading holds cards")
	}
	query := `variable:"` + co.Name + `"`
	odds := dropOdds(backend(), parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil))

	page := httptest.NewRecorder()
	testSite.Search(page, httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(query)+"&sort=odds", nil))
	body := page.Body.String()

	if !strings.Contains(body, "Avg Copies") {
		t.Fatal("no average-count row on the page")
	}
	if !strings.Contains(body, `sort=odds`) || !strings.Contains(body, `data-lucide="copy"`) {
		t.Error("no button to sort by drop rate")
	}

	// The cards in page order, each once.
	var seen []string
	last := map[string]bool{}
	for _, m := range regexp.MustCompile(`data-card-id="([^"]+)"`).FindAllStringSubmatch(body, -1) {
		if !last[m[1]] {
			last[m[1]] = true
			seen = append(seen, m[1])
		}
	}
	if len(seen) < 2 {
		t.Skipf("%s shows %d cards, not enough to order", co.Name, len(seen))
	}

	// A card odds never covered is not a card with none, so it belongs
	// after every card the rate is actually known for, not among them at
	// whatever a missing entry's zero value happens to compare as.
	var covered int
	for _, id := range seen {
		if _, has := odds[id]; !has {
			break
		}
		covered++
	}
	if covered < 2 {
		t.Fatalf("only %d of %d shown cards carry a rate, not enough to order", covered, len(seen))
	}
	for _, id := range seen[covered:] {
		if _, has := odds[id]; has {
			t.Errorf("%s carries a rate but is shown after cards that don't", id)
			break
		}
	}
	for i := 1; i < covered; i++ {
		if odds[seen[i-1]] > odds[seen[i]] {
			t.Errorf("%s (%v) is shown before %s (%v)", seen[i-1], odds[seen[i-1]], seen[i], odds[seen[i]])
			break
		}
	}
	// And the rate the first card shows is its own.
	first := strings.Index(body, `data-card-id="`+seen[0]+`"`)
	second := strings.Index(body, `data-card-id="`+seen[1]+`"`)
	if !strings.Contains(body[first:second], formatExpectedCount(odds[seen[0]])) {
		t.Errorf("the first card shows no %s", formatExpectedCount(odds[seen[0]]))
	}
}

// The button sits beside the three readings, on the variable one alone.
func TestDropRateButtonRendersOnTheVariableReading(t *testing.T) {
	views := &ContentsViews{
		Product:  "Secret Lair Drop Special Guest Junji Ito English",
		Mode:     ContentsVariable,
		All:      `contents:"Secret Lair Drop Special Guest Junji Ito English"`,
		Fixed:    `decklist:"Secret Lair Drop Special Guest Junji Ito English"`,
		Variable: `variable:"Secret Lair Drop Special Guest Junji Ito English"`,
	}
	for _, mobile := range []bool{false, true} {
		out := renderPage(t, "search.html", mobile, PageVars{
			UserNav:  &NavElem{},
			IsMobile: mobile,
			SearchVars: SearchVars{
				SearchRan:   true,
				SearchSort:  "odds",
				AllKeys:     []string{"a"},
				SearchQuery: views.Variable,
				TotalUnique: 4,
				Contents:    views,
			},
		})
		if !strings.Contains(out, `data-lucide="copy"`) {
			t.Errorf("mobile=%v: no drop rate button", mobile)
		}
		if !strings.Contains(out, `sort=odds`) {
			t.Errorf("mobile=%v: the button does not sort by odds", mobile)
		}

		views.Mode = ContentsFixed
		out = renderPage(t, "search.html", mobile, PageVars{
			UserNav:  &NavElem{},
			IsMobile: mobile,
			SearchVars: SearchVars{
				SearchRan:   true,
				AllKeys:     []string{"a"},
				SearchQuery: views.Fixed,
				TotalUnique: 4,
				Contents:    views,
			},
		})
		if strings.Contains(out, `data-lucide="copy"`) {
			t.Errorf("mobile=%v: the fixed reading offers a drop rate sort", mobile)
		}
		views.Mode = ContentsVariable
	}
}

// A card is bought back, never sold, at the rate it might come out of a
// pack at - the fixed and floating offers under Sellers all price a copy
// already in hand - so the row belongs with what someone would buy it back
// for, not with those.
func TestDropRateShowsOnlyOnTheBuyersSide(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}
	co := productWithVariableCards(t)
	if co == nil {
		t.Skip("this datastore has no product whose variable reading holds cards")
	}
	query := `variable:"` + co.Name + `"`
	odds := dropOdds(backend(), parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil))

	page := httptest.NewRecorder()
	testSite.Search(page, httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(query), nil))
	body := page.Body.String()

	// data-card-id repeats within a card's own block (chart and favorite
	// buttons carry it too); data-chart-id only opens the header, so it is
	// what actually bounds one card's markup from the next.
	blocks := strings.Split(body, `data-chart-id="`)
	var checked int
	for _, block := range blocks[1:] {
		id := strings.SplitN(block, `"`, 2)[0]
		rate, has := odds[id]
		if !has {
			continue
		}
		sellers := strings.Index(block, ">Sellers<")
		buyers := strings.Index(block, ">Buyers<")
		if sellers < 0 || buyers < 0 {
			t.Errorf("%s has no Sellers/Buyers split", id)
			continue
		}
		if strings.Contains(block[sellers:buyers], "Avg Copies") {
			t.Errorf("%s's sellers side shows a drop rate too", id)
		}
		if !strings.Contains(block[buyers:], formatExpectedCount(rate)) {
			t.Errorf("%s's buyers side does not show %s", id, formatExpectedCount(rate))
		}
		checked++
		if checked >= 5 {
			break
		}
	}
	if checked == 0 {
		t.Fatal("no card with odds was found on the page")
	}
}

// A synthetic row has no scraper to compare a card's hotlist store against or
// to send an admin's fix to. An empty Shorthand would equal a card's own
// empty HotlistStore, putting Card Kingdom's 3-month star on a row that is
// not Card Kingdom's - the buyers side alone calls buylist_badge at all, so
// it is the only side that could show it.
func TestDropRateDoesNotBorrowACKBadgeOrAFixLink(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}
	co := productWithVariableCards(t)
	if co == nil {
		t.Skip("this datastore has no product whose variable reading holds cards")
	}
	query := `variable:"` + co.Name + `"`
	odds := dropOdds(backend(), parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil))

	page := httptest.NewRecorder()
	testSite.Search(page, httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(query), nil))
	body := page.Body.String()

	blocks := strings.Split(body, `data-chart-id="`)
	var checked int
	for _, block := range blocks[1:] {
		id := strings.SplitN(block, `"`, 2)[0]
		if _, has := odds[id]; !has {
			continue
		}
		buyers := strings.Index(block, ">Buyers<")
		if buyers < 0 {
			continue
		}
		dr := strings.Index(block[buyers:], "Avg Copies")
		if dr < 0 {
			t.Errorf("%s has no Avg Copies row on the buyers side", id)
			continue
		}
		rowStart := buyers + dr
		rowEnd := rowStart + 500
		if rowEnd > len(block) {
			rowEnd = len(block)
		}
		row := block[rowStart:rowEnd]
		if strings.Contains(row, "emoji") {
			t.Errorf("%s's Avg Copies row wears the hotlist badge", id)
		}
		if strings.Contains(row, "fixstore=AvgCopies") {
			t.Errorf("%s's Avg Copies row offers a fix link", id)
		}
		checked++
		if checked >= 5 {
			break
		}
	}
	if checked == 0 {
		t.Fatal("no card with odds was found on the page")
	}
}

// The row's visibility is not tied to the sort: every sort mode shows the
// same number of Avg Copies rows, and the pill only reorders them.
func TestDropRateVisibilityDoesNotDependOnSort(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Search")
	}
	co := productWithVariableCards(t)
	if co == nil {
		t.Skip("this datastore has no product whose variable reading holds cards")
	}
	query := `variable:"` + co.Name + `"`

	var counts []int
	for _, sort := range []string{"", "chrono", "alpha", "number", "odds"} {
		u := "/search?q=" + url.QueryEscape(query)
		if sort != "" {
			u += "&sort=" + sort
		}
		page := httptest.NewRecorder()
		testSite.Search(page, httptest.NewRequest(http.MethodGet, u, nil))
		counts = append(counts, strings.Count(page.Body.String(), "Avg Copies"))
	}
	for i := 1; i < len(counts); i++ {
		if counts[i] != counts[0] {
			t.Errorf("sort changed the number of Avg Copies rows: %v", counts)
			break
		}
	}
	if counts[0] == 0 {
		t.Fatal("no Avg Copies rows on the page at all")
	}
}

// A product holding several copies of another reads each card's average as
// the held product's, times the copies held: a box of 36 packs holds 36 times
// whatever one pack holds, not one pack's worth.
func TestDropOddsCountEveryCopyHeld(t *testing.T) {
	skipWithoutDatastore(t)
	for _, code := range backend().GetAllSets() {
		set, err := backend().GetSet(code)
		if err != nil {
			continue
		}
		for _, product := range set.SealedProduct {
			held := product.Contents["sealed"]
			if len(held) != 1 || held[0].Count < 2 || len(product.Contents) != 1 {
				continue
			}
			inner := dropOdds(backend(), SearchConfig{ContentsMode: ContentsVariable, ContentsProduct: held[0].UUID})
			if len(inner) == 0 {
				continue
			}
			outer := dropOdds(backend(), SearchConfig{ContentsMode: ContentsVariable, ContentsProduct: product.UUID})
			for uuid, count := range inner {
				want := count * float64(held[0].Count)
				if math.Abs(outer[uuid]-want) > 1e-9*want {
					t.Fatalf("%s averages %v copies of %s, want %v: %d times the %v in %s",
						product.Name, outer[uuid], uuid, want, held[0].Count, count, held[0].Name)
				}
			}
			return
		}
	}
	t.Fatal("no product holding several copies of one other")
}
