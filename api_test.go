package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/apisig"
	"github.com/mtgban/mtgban-website/banprice"
	"github.com/mtgban/mtgban-website/internal/docparse"
	"github.com/mtgban/mtgban-website/ratelimit"
	"github.com/mtgban/simplecloud"
)

// TestCSVCondQtyIndexing checks that a repeated id with different conditions
// produces one row per (id, condition) in the TCG and MKM exports, with the
// right condition and quantity.
func TestCSVCondQtyIndexing(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := backend().GetUUIDs()

	// Inject empty TCG sellers so the inventory lookups in UUID2TCGCSV succeed
	// (prices come out 0, which is fine — we only assert condition/quantity).
	var sellers []mtgban.Seller
	for _, sh := range []string{"TCGPlayer", "TCGTrends", "TCGDirect", "TCGItemLow", "TCGSealed"} {
		sellers = append(sellers, mtgban.NewSellerFromInventory(
			mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: sh}))
	}
	withPrices(t, sellers, currentPrices().vendors)

	// Two distinct non-foil, non-sealed cards so condition codes map cleanly to
	// labels (no " Foil" suffix) and Rarity is present.
	var a, b string
	for _, u := range uuids {
		co, err := backend().GetUUID(u)
		if err != nil || co.Sealed || co.Foil || co.Etched || co.Rarity == "" {
			continue
		}
		if a == "" {
			a = u
		} else if u != a {
			b = u
			break
		}
	}
	if a == "" || b == "" {
		t.Skip("could not find two suitable cards")
	}

	// id A appears twice with different conditions, B once.
	ids := []string{a, a, b}
	conds := []string{"NM", "SP", "MP"}
	qtys := []string{"1", "2", "3"}

	for _, tc := range []struct {
		export          func(*matcher.Backend, *prices, *csv.Writer, []string, []string, []string) error
		condCol, qtyCol int
		labels          map[mtgban.Condition]string
	}{
		{tcgDecklistCSV, 7, 13, tcgConditionMap},
		{UUID2MKMCSV, 6, 1, mkmConditionMap},
	} {
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		err := tc.export(backend(), currentPrices(), w, ids, qtys, conds)
		if err != nil {
			t.Fatal(err)
		}
		w.Flush()

		records, err := csv.NewReader(&buf).ReadAll()
		if err != nil {
			t.Fatalf("parse csv: %v", err)
		}
		if len(records) != 4 { // header + 3 data rows
			t.Fatalf("got %d records (incl header), want 4: %v", len(records), records)
		}

		got := map[[2]string]bool{}
		for _, r := range records[1:] {
			got[[2]string{r[tc.condCol], r[tc.qtyCol]}] = true
		}
		for i, cond := range conds {
			want := [2]string{tc.labels[mtgban.Condition(cond)], qtys[i]}
			if !got[want] {
				t.Errorf("%s: missing row condition=%q qty=%q; got rows %v", records[0][0], want[0], want[1], got)
			}
		}
	}
}

// decklistCSVFixture is a backend and prices both marketplace exports can write from.
func decklistCSVFixture(t *testing.T) (*matcher.Backend, *prices) {
	t.Helper()
	b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{
		{"Fixture Card Alpha", "1"}, {"Fixture, Card \"Beta\"", "2"},
	})
	b.UUIDs["FIXTUREA-1"].Edition, b.UUIDs["FIXTUREA-1"].Rarity, b.UUIDs["FIXTUREA-1"].Language = "Fixture Edition Alpha", "rare", "English"
	b.UUIDs["FIXTUREA-2"].Foil = true
	b.UUIDs["FIXTUREA-box"] = &matcher.CardObject{
		Card:   matcher.Card{UUID: "FIXTUREA-box", Name: "Fixture Box Alpha", SetCode: "FIXTUREA"},
		Sealed: true,
	}
	inventory := func(entries map[string][]mtgban.InventoryEntry) mtgban.InventoryRecord {
		out := mtgban.InventoryRecord{}
		for id, list := range entries {
			for i := range list {
				out.Add(id, &list[i])
			}
		}
		return out
	}
	seller := func(shorthand string, entries map[string][]mtgban.InventoryEntry) mtgban.Seller {
		return mtgban.NewSellerFromInventory(inventory(entries), mtgban.ScraperInfo{Shorthand: shorthand})
	}
	s := fixtureSite(t, b, []mtgban.Seller{
		seller("TCGPlayer", map[string][]mtgban.InventoryEntry{
			"FIXTUREA-1": {{Conditions: "NM", Price: 1.5, InstanceID: "111"}, {Conditions: "SP", Price: 1.25, InstanceID: "112"}},
			"FIXTUREA-2": {{Conditions: "SP", Price: 7, InstanceID: "222"}},
		}),
		seller("TCGTrends", map[string][]mtgban.InventoryEntry{
			"FIXTUREA-1": {{Conditions: "NM", Price: 1.6}, {Conditions: "SP", Price: 1.3}},
		}),
		seller("TCGDirect", map[string][]mtgban.InventoryEntry{"FIXTUREA-1": {{Conditions: "NM", Price: 1.45}}}),
		seller("TCGItemLow", map[string][]mtgban.InventoryEntry{
			"FIXTUREA-1": {{Conditions: "NM", Price: 0.75}, {Conditions: "SP", Price: 0.5}},
			"FIXTUREA-2": {{Conditions: "SP", Price: 6}},
		}),
		seller("TCGDirectLow", map[string][]mtgban.InventoryEntry{"FIXTUREA-1": {{Conditions: "NM", Price: 1.4}}}),
		seller("TCGLow", map[string][]mtgban.InventoryEntry{"FIXTUREA-1": {{Conditions: "NM", Price: 1.1, OriginalID: "9001"}}}),
		seller("TCGSealed", map[string][]mtgban.InventoryEntry{
			"FIXTUREA-box": {{Conditions: "NM", Price: 99.99, InstanceID: "333"}},
		}),
		seller("MKMTrend", map[string][]mtgban.InventoryEntry{
			"FIXTUREA-1":   {{Conditions: "NM", Price: 0.9, OriginalID: "5001"}},
			"FIXTUREA-box": {{Conditions: "NM", Price: 80, OriginalID: "5003"}},
		}),
		seller("MKMLow", map[string][]mtgban.InventoryEntry{"FIXTUREA-2": {{Conditions: "NM", Price: 3.3, OriginalID: "5002"}}}),
	}, nil)
	return b, s.prices()
}

// What each marketplace export writes, unchanged by the flush at its end.
func TestDecklistCSVBytes(t *testing.T) {
	b, p := decklistCSVFixture(t)
	ids := []string{"FIXTUREA-1", "FIXTUREA-2", "nope", "FIXTUREA-1", "FIXTUREA-1", "FIXTUREA-box"}
	qtys := []string{"1", "2", "1", "3", "x", "1"}
	conds := []string{"NM", "SP", "NM", "NM", "SP", "NM"}
	// Captured from the exports before they flushed and checked at their end.
	for _, c := range []struct {
		name   string
		export decklistExport
		want   string
	}{
		{"tcgplayer", tcgDecklistCSV, "TCGplayer Id,Product Line,Set Name,Product Name,Title,Number,Rarity,Condition,TCG Market Price,TCG Direct Low,TCG Low Price With Shipping,TCG Low Price,Total Quantity,Add to Quantity,My Store Price,TCG Marketplace Price,My Store Reserve Quantity,Photo URL\n" +
			"111,,,,,,,Near Mint,1.60,1.45,1.50,0.75,,4,,1.60,,\n" +
			"222,,,,,,,Lightly Played Foil,0.00,0.00,7.00,6.00,,2,,7.00,,\n" +
			"112,,,,,,,Lightly Played,1.30,0.00,1.25,0.50,,1,,1.30,,\n" +
			"333,,,,,,,Unopened,0.00,0.00,99.99,0.00,,1,,99.99,,\n"},
		{"cardmarket", UUID2MKMCSV, "cardmarketId,quantity,name,set,setCode,cn,condition,language,isFoil,isPlayset,isSigned,price,comment,nameDE,nameES,nameFR,nameIT,rarity,listedAt\n" +
			"5001,4,Fixture Card Alpha,Fixture Edition Alpha,FIXTUREA,1,NM,English,,,,0.90,,,,,,Rare,\n" +
			"5002,2,\"Fixture, Card \"\"Beta\"\"\",,FIXTUREA,2,EX,,Y,,,3.30,,,,,,,\n" +
			"5001,1,Fixture Card Alpha,Fixture Edition Alpha,FIXTUREA,1,EX,English,,,,0.90,,,,,,Rare,\n" +
			"5003,1,Fixture Box Alpha,,FIXTUREA,,NM,,,,,80.00,,,,,,,\n"},
	} {
		var buf bytes.Buffer
		if err := c.export(b, p, csv.NewWriter(&buf), ids, qtys, conds); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		// No flush here: the client gets only what the export itself flushed.
		if buf.String() != c.want {
			t.Errorf("%s: got\n%q\nwant\n%q", c.name, buf.String(), c.want)
		}

		// A list with no card now reaches the client as its header row.
		buf.Reset()
		if err := c.export(b, p, csv.NewWriter(&buf), nil, nil, nil); err != nil {
			t.Fatalf("%s of nothing: %v", c.name, err)
		}
		if header, _, _ := strings.Cut(c.want, "\n"); buf.String() != header+"\n" {
			t.Errorf("%s of nothing wrote %q, want the header", c.name, buf.String())
		}
	}
}

// decklistExport is the shape of tcgDecklistCSV and UUID2MKMCSV.
type decklistExport func(*matcher.Backend, *prices, *csv.Writer, []string, []string, []string) error

// tcgDecklistCSV is the TCGplayer export as a decklist calls it, with no
// loaded prices.
func tcgDecklistCSV(b *matcher.Backend, p *prices, w *csv.Writer, ids, qtys, conds []string) error {
	return UUID2TCGCSV(b, p, w, ids, qtys, conds, nil)
}

// A sealed product is one sku, so every condition a file gives it is its row.
func TestTCGCSVSealedConditions(t *testing.T) {
	b, p := decklistCSVFixture(t)
	ids := []string{"FIXTUREA-box", "FIXTUREA-box", "FIXTUREA-1"}
	conds := []string{"SP", "NM", "SP"}
	var buf bytes.Buffer
	err := UUID2TCGCSV(b, p, csv.NewWriter(&buf), ids, nil, conds, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, got, _ := strings.Cut(buf.String(), "\n")
	want := "333,,,,,,,Unopened,0.00,0.00,99.99,0.00,,2,,99.99,,\n" +
		"112,,,,,,,Lightly Played,1.30,0.00,1.25,0.50,,1,,1.30,,\n"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if !slices.Equal(conds, []string{"SP", "NM", "SP"}) {
		t.Errorf("the caller's conditions are now %v", conds)
	}
	// A condition past the ids is ignored
	err = UUID2TCGCSV(b, p, csv.NewWriter(&buf), ids[:1], nil, conds, nil)
	if err != nil {
		t.Fatal(err)
	}

	// The prices export's sku column
	sku := uuid2TCGSKU(p, "FIXTUREA-box", true, "SP")
	if sku != "333" {
		t.Errorf("an SP box has sku %q, want 333", sku)
	}
}

// The Condition column names the printing as TCGplayer does, so a
// non-Magic holofoil or edition row matches its sku.
func TestTCGCSVConditionNamesThePrinting(t *testing.T) {
	for _, c := range []struct {
		finish               string
		foil, etched, sealed bool
		cond                 mtgban.Condition
		want                 string
	}{
		{"nonfoil", false, false, false, mtgban.NM, "Near Mint"},
		{"foil", true, false, false, mtgban.NM, "Near Mint Foil"},
		{"etched", false, true, false, mtgban.SP, "Lightly Played Foil"},
		{"reverseholofoil", true, false, false, mtgban.NM, "Near Mint Reverse Holofoil"},
		{"1steditionholofoil", true, false, false, mtgban.NM, "Near Mint 1st Edition Holofoil"},
		{"1stedition", false, false, false, mtgban.SP, "Lightly Played 1st Edition"},
		{"coldfoil", true, false, false, mtgban.NM, "Near Mint Cold Foil"},
		{"nonfoil", false, false, true, mtgban.NM, "Unopened"},
	} {
		co := &matcher.CardObject{}
		co.Finish, co.Foil, co.Etched, co.Sealed = c.finish, c.foil, c.etched, c.sealed
		if got := tcgCSVCondition(co, c.cond); got != c.want {
			t.Errorf("%s %s (sealed %v) = %q, want %q", c.cond, c.finish, c.sealed, got, c.want)
		}
	}
}

// The TCGplayer export lists a row at the first price loaded for its card
// and condition, in both price columns, and at the market price where none
// finite and above zero was, leaving My Store Price blank.
func TestTCGCSVWritesTheLoadedPrice(t *testing.T) {
	b, p := decklistCSVFixture(t)
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	ids := []string{"FIXTUREA-1", "FIXTUREA-1", "FIXTUREA-1", "FIXTUREA-1", "FIXTUREA-1", "FIXTUREA-2", "FIXTUREA-2", "FIXTUREA-2"}
	conds := []string{"NM", "NM", "NM", "SP", "SP", "SP", "SP", "SP"}
	err := UUID2TCGCSV(b, p, w, ids, nil, conds, []float64{0, 2.5, 3, -5, 0, math.Inf(1), -5, 4})
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 4 {
		t.Fatalf("got %d records, want a header and 3 rows", len(records))
	}
	for i, want := range [][2]string{{"2.50", "2.50"}, {"", "1.30"}, {"4.00", "4.00"}} {
		row := records[i+1]
		if row[14] != want[0] || row[15] != want[1] {
			t.Errorf("%s: My Store Price %q, TCG Marketplace Price %q, want %q", row[7], row[14], row[15], want)
		}
	}
}

// Uploaded again, the TCGplayer export loads the price it wrote.
func TestTCGCSVRoundTripsItsPrice(t *testing.T) {
	b, p := decklistCSVFixture(t)
	var buf bytes.Buffer
	ids := []string{"FIXTUREA-1", "FIXTUREA-1", "FIXTUREA-2"}
	conds := []string{"NM", "SP", "SP"}
	err := UUID2TCGCSV(b, p, csv.NewWriter(&buf), ids, nil, conds, []float64{2.5, 0, 4})
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}

	parser := &docparse.Parser{TCGSkuToUUID: func(sku string) string { return sku }}
	indexMap, err := parser.ParseHeader(records[0])
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []float64{2.5, 1.3, 4} {
		entry, err := parser.ParseRow(indexMap, records[i+1])
		if err != nil {
			t.Fatal(err)
		}
		if entry.OriginalPrice != want {
			t.Errorf("row %d loads %v, want %v", i+1, entry.OriginalPrice, want)
		}
	}
}

// A row loaded at its file's market price, which the page posts back with
// an "m", is exported at that price like any other loaded one.
func TestTCGCSVWritesTheFilesMarketPrice(t *testing.T) {
	b, p := decklistCSVFixture(t)
	ids := []string{"FIXTUREA-1", "FIXTUREA-1"}
	uploadedData, err := loadHashes(ids, nil, []string{"NM", "SP"}, []string{"9.99m", "9.99"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	err = writeTCGplayerCSV(rec, b, p, uploadedData, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 {
		t.Fatalf("got %d records, want a header and 2 rows", len(records))
	}
	for _, row := range records[1:] {
		if row[14] != "9.99" || row[15] != "9.99" {
			t.Errorf("%s: My Store Price %q, TCG Marketplace Price %q, want 9.99 in both", row[7], row[14], row[15])
		}
	}
}

// A write the client never got is an error, down to the last row.
func TestDecklistCSVReportsAFailedWrite(t *testing.T) {
	b, p := decklistCSVFixture(t)
	for name, export := range map[string]decklistExport{"tcgplayer": tcgDecklistCSV, "cardmarket": UUID2MKMCSV} {
		for _, ids := range [][]string{nil, {"FIXTUREA-1"}, {"FIXTUREA-1", "FIXTUREA-2"}} {
			err := export(b, p, csv.NewWriter(failingResponse{httptest.NewRecorder()}), ids, nil, nil)
			if err == nil {
				t.Errorf("%s of %d ids: a failed write returned nil", name, len(ids))
			}
		}
	}
}

// The CK and SCG exports write a row per id the vendor buys, from its first
// buylist entry; CK also skips a card with no CK title. A quantity of "0",
// or quantities not matching the ids, reads as 1.
func TestUUID2BuylistCSV(t *testing.T) {
	ck := mtgban.BuylistRecord{
		"a": {{CustomFields: map[string]string{"CKTitle": "A", "CKEdition": "Set", "CKFoil": "true"}}},
		"b": {{CustomFields: map[string]string{"CKEdition": "Set"}}},
	}
	scg := mtgban.BuylistRecord{
		"a": {{InstanceID: "1", CustomFields: map[string]string{
			"SCGName": "A", "SCGEdition": "Set", "SCGLanguage": "en", "SCGFinish": "foil"}}},
		"b": {{InstanceID: "2"}},
	}
	vendors := []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(ck, mtgban.ScraperInfo{Shorthand: "CK"}),
		mtgban.NewVendorFromBuylist(scg, mtgban.ScraperInfo{Shorthand: "SCG"}),
	}
	withPrices(t, currentPrices().sellers, vendors)

	ids := []string{"a", "b", "c", "a"}
	for _, tc := range []struct {
		export func(*prices, *csv.Writer, []string, []string) error
		qtys   []string
		want   string
	}{
		{UUID2CKCSV, []string{"3", "2", "1", "0"}, "Title,Edition,Foil,Quantity\nA,Set,true,3\nA,Set,true,1\n"},
		{UUID2CKCSV, []string{"3"}, "Title,Edition,Foil,Quantity\nA,Set,true,1\nA,Set,true,1\n"},
		{UUID2SCGCSV, []string{"3", "2", "1", "0"}, "quantity,productid,name,set_name,language,finish\n3,1,A,Set,en,foil\n2,2,,,,\n1,1,A,Set,en,foil\n"},
		{UUID2SCGCSV, nil, "quantity,productid,name,set_name,language,finish\n1,1,A,Set,en,foil\n1,2,,,,\n1,1,A,Set,en,foil\n"},
	} {
		var buf bytes.Buffer
		err := tc.export(currentPrices(), csv.NewWriter(&buf), ids, tc.qtys)
		if err != nil {
			t.Fatal(err)
		}
		if buf.String() != tc.want {
			t.Errorf("qtys %q: got\n%s\nwant\n%s", tc.qtys, buf.String(), tc.want)
		}
	}
}

// A card's lines at two prices share the copies cap, as they share its row.
func TestTCGCSVCapsACardsLinesTogether(t *testing.T) {
	b, p := decklistCSVFixture(t)
	ids := []string{"FIXTUREA-1", "FIXTUREA-1"}
	uploadedData, err := loadHashes(ids, []string{"4", "4"}, []string{"NM", "NM"}, []string{"10", "4"}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	err = writeTCGplayerCSV(rec, b, p, uploadedData, 1, 4)
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[1][13] != "4" {
		t.Errorf("got %v, want one row of 4 copies", records[1:])
	}
}

// Opened copies are capped apart from the card's loose line, two products'
// together, as the Optimizer lists them: 4 loose and 4 opened under a cap of 4.
func TestTCGCSVCapsOpenedCopiesApart(t *testing.T) {
	b, p := decklistCSVFixture(t)
	ids := []string{"FIXTUREA-1", "FIXTUREA-1", "FIXTUREA-1"}
	uploadedData, err := loadHashes(ids, []string{"4", "4", "4"}, []string{"NM", "NM", "NM"}, []string{"10", "0", "0"}, nil, []string{"", "box", "deck"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	err = writeTCGplayerCSV(rec, b, p, uploadedData, 1, 4)
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	copies := 0
	for _, row := range records[1:] {
		n, _ := strconv.Atoi(row[13])
		copies += n
	}
	if copies != 8 {
		t.Errorf("got %v, want 8 copies", records[1:])
	}
}

// plainCard is a card with a plain name that a search path can carry.
func plainCard(t *testing.T) (id, name string) {
	t.Helper()
	plain := regexp.MustCompile(`^[A-Za-z ]+$`)
	for _, u := range backend().GetUUIDs() {
		co, err := backend().GetUUID(u)
		if err == nil && !co.Sealed && plain.MatchString(co.Name) {
			return u, co.Name
		}
	}
	t.Skip("matcher data not loaded")
	return "", ""
}

// searchStores prices one card at Card Kingdom and at Star City Games and
// returns its name.
func searchStores(t *testing.T) string {
	t.Helper()
	id, name := plainCard(t)

	priced := func(price float64) mtgban.InventoryRecord {
		inventory := mtgban.InventoryRecord{}
		inventory.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: price, Quantity: 1})
		return inventory
	}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(priced(1), mtgban.ScraperInfo{Shorthand: "CK", Name: "Card Kingdom"}),
		mtgban.NewSellerFromInventory(priced(2), mtgban.ScraperInfo{Shorthand: "SCG", Name: "Star City Games"}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Shorthand: "CKBL", Name: "Card Kingdom Buylist"}),
	})
	return name
}

// TestSearchAPIv2 answers a search in v2's shape, with the prices the v2
// price API gives the same card keyed as v1's search keys it, narrowed by
// the search's own filters and kept to the key's stores.
func TestSearchAPIv2(t *testing.T) {
	id, name := plainCard(t)
	plain := regexp.MustCompile(`^[A-Za-z ]+$`)
	var box *matcher.CardObject
	for _, u := range backend().GetSealedUUIDs() {
		co, err := backend().GetUUID(u)
		if err == nil && plain.MatchString(co.Name) {
			box = co
			break
		}
	}
	if box == nil {
		t.Skip("no sealed product with a plain name")
	}
	sealed := mtgban.InventoryRecord{}
	sealed.Add(box.UUID, &mtgban.InventoryEntry{Price: 99, Quantity: 1})
	ck := mtgban.InventoryRecord{}
	ck.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: 1, Quantity: 2})
	ck.Add(id, &mtgban.InventoryEntry{Conditions: "SP", Price: 0.8, Quantity: 1})
	scg := mtgban.InventoryRecord{}
	scg.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: 2, Quantity: 1})
	ckbl := mtgban.BuylistRecord{}
	ckbl.Add(id, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 0.5, Quantity: 3})
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(ck, mtgban.ScraperInfo{Shorthand: "CK", Name: "Card Kingdom"}),
		mtgban.NewSellerFromInventory(scg, mtgban.ScraperInfo{Shorthand: "SCG", Name: "Star City Games"}),
		mtgban.NewSellerFromInventory(sealed, mtgban.ScraperInfo{Shorthand: "CKSealed", Name: "Card Kingdom Sealed", SealedMode: true}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(ckbl, mtgban.ScraperInfo{Shorthand: "CKBL", Name: "Card Kingdom Buylist"}),
	})
	signingEnabled(t, false)
	withAPIUserSecret(t, "plan@example.com", "plan-secret")

	mux := http.NewServeMux()
	mux.Handle("/api/v2/search/", enforceAPISigning(http.HandlerFunc(testSite.SearchAPI)))
	mux.Handle("/api/v2/", enforceAPISigning(http.HandlerFunc(testSite.PriceAPIv2)))
	requests := 0
	// getAs asks with a key sold modes, get with one sold every mode.
	getAs := func(modes, scope, target string) PriceAPIOutputV2 {
		t.Helper()
		key := apisig.Mint([]byte("plan-secret"), signatureLink(), apisig.Claims{
			API:     scope,
			Fields:  url.Values{"APImode": {modes}, "UserEmail": {"plan@example.com"}},
			Expires: time.Now().Add(time.Hour).Unix(),
		})
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		req := httptest.NewRequest(http.MethodGet, target+sep+"sig="+url.QueryEscape(key), nil)
		// The API limiter is shared and keyed on the address.
		requests++
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", 100+requests)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out PriceAPIOutputV2
		err := json.Unmarshal(rec.Body.Bytes(), &out)
		if err != nil {
			t.Fatalf("%s: %v\n%s", target, err, rec.Body.String())
		}
		return out
	}
	get := func(scope, target string) PriceAPIOutputV2 {
		t.Helper()
		return getAs("all", scope, target)
	}
	search := func(scope, mode, query string) PriceAPIOutputV2 {
		return get(scope, "/api/v2/search/"+mode+"/"+url.PathEscape(query)+".json")
	}

	for _, mode := range []string{"retail", "buylist"} {
		found := search("ALL_ACCESS", mode, name)
		priced := get("ALL_ACCESS", "/api/v2/"+mode+"/"+id+".json?id=scryfall")
		if found.Error != "" || found.Meta.Version != APIVersionV2 {
			t.Fatalf("%s: error %q, meta %+v", mode, found.Error, found.Meta)
		}
		got, want := wireOf(t, found.Retail)+wireOf(t, found.Buylist), wireOf(t, priced.Retail)+wireOf(t, priced.Buylist)
		if got != want || len(found.Retail)+len(found.Buylist) == 0 {
			t.Errorf("%s search = %s, want the price API's %s", mode, got, want)
		}
	}

	co, err := backend().GetUUID(id)
	if err != nil {
		t.Fatal(err)
	}
	key, finish := co.Identifiers["scryfallId"], v2Finish(co)
	nm := search("ALL_ACCESS", "retail", name+" cond:NM").Retail[key][finish]
	if len(nm["CK"]) != 1 || nm["CK"][0].Condition != "NM" || nm["SCG"] == nil {
		t.Errorf("cond:NM = %+v, want CK's NM alone and SCG", nm)
	}
	scoped := search("CK", "retail", name).Retail[key][finish]
	if scoped["CK"] == nil || scoped["SCG"] != nil {
		t.Errorf("a key scoped to CK reached %v", slices.Collect(maps.Keys(scoped)))
	}

	// Sealed defaults to MTGJSON ids as v1's search does, but keeps an id
	// the request asks for, where v1 forces MTGJSON
	for mode, want := range map[string]string{"": box.UUID, "name": box.Name} {
		got := get("ALL_ACCESS", "/api/v2/search/retail/sealed/"+url.PathEscape(box.Name)+".json?id="+mode).Retail
		if got[want]["sealed"]["CKSealed"] == nil {
			t.Errorf("sealed search id=%q keys %v, want %q", mode, slices.Collect(maps.Keys(got)), want)
		}
	}

	// A key sold no sealed mode reads no sealed prices, as on the price API
	noSealed := getAs("retail,buylist", "ALL_ACCESS", "/api/v2/search/retail/sealed/"+url.PathEscape(box.Name)+".json")
	if len(noSealed.Retail) > 0 || len(noSealed.Buylist) > 0 {
		t.Errorf("a key without sealed read %d sealed products", len(noSealed.Retail)+len(noSealed.Buylist))
	}

	for _, id := range []string{"tcgplayer", "mtgban"} {
		unknown := get("ALL_ACCESS", "/api/v2/search/retail/"+url.PathEscape(name)+".json?id="+id)
		if !strings.Contains(unknown.Error, `unknown id "`+id+`"`) || unknown.Retail != nil {
			t.Errorf("id=%s: error %q, %d cards", id, unknown.Error, len(unknown.Retail))
		}
	}
}

// A key reaches the stores its plan was sold, on search as on the price
// API: the gateway forwards every plan's search here, signed with its scope.
func TestSearchAPIKeepsToTheKeysStores(t *testing.T) {
	name := searchStores(t)
	signingEnabled(t, false)
	withAPIUserSecret(t, "plan@example.com", "plan-secret")

	handler := enforceAPISigning(http.HandlerFunc(testSite.SearchAPI))
	requests := 0
	// A key scoped to scope, or none at all when scope is empty.
	search := func(scope, cookie string) string {
		target := "/api/mtgban/search/retail/" + url.PathEscape(name) + ".json"
		if scope != "" {
			key := apisig.Mint([]byte("plan-secret"), signatureLink(), apisig.Claims{
				API:     scope,
				Fields:  url.Values{"APImode": {"all"}, "UserEmail": {"plan@example.com"}},
				Expires: time.Now().Add(time.Hour).Unix(),
			})
			target += "?sig=" + url.QueryEscape(key)
		}
		req := httptest.NewRequest(http.MethodGet, target, nil)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: cookie})
		}
		// The API limiter is shared and keyed on the address.
		requests++
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", 40+requests)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Body.String()
	}

	for _, scope := range []string{"CK", "ALL_ACCESS"} {
		body := search(scope, "")
		if !strings.Contains(body, "Card Kingdom") {
			t.Fatalf("%s: a store in scope is missing: %s", scope, body)
		}
		if strings.Contains(body, "Star City Games") != (scope == "ALL_ACCESS") {
			t.Errorf("%s: Star City Games shown %v", scope, strings.Contains(body, "Star City Games"))
		}
	}

	// The middleware checked the key, not a cookie sent beside it.
	forged := base64.StdEncoding.EncodeToString([]byte("API=ALL_ACCESS&Expires=99999999999"))
	body := search("CK", forged)
	if !strings.Contains(body, "Card Kingdom") || strings.Contains(body, "Star City Games") {
		t.Errorf("a forged cookie widened a key scoped to CK: %s", body)
	}

	// A reader's own signature is not a key, even where its tier grants the
	// API page, which signs as API=true: once it verifies, it keeps the
	// site's store policy.
	site := signedAs(t, url.Values{"UserEmail": {"sub@example.com"}, "API": {"true"}}, time.Now().Add(time.Hour))
	if !strings.Contains(search("", site), "Star City Games") {
		t.Error("a checked site signature lost a store it is shown on the site")
	}

	// A key's signature can sit in the cookie too, put there by a page it
	// opened, and its scope holds there as well.
	keyCookie := signedAs(t, url.Values{"UserEmail": {"key@example.com"}, "APImode": {"all"}, "API": {"CK"}}, time.Now().Add(time.Hour))
	body = search("", keyCookie)
	if !strings.Contains(body, "Card Kingdom") || strings.Contains(body, "Star City Games") {
		t.Errorf("a key's scope was dropped when it came in the cookie: %s", body)
	}

	// The site's own export is not a key, and keeps every store it shows.
	sig := signedAs(t, url.Values{"SearchDownloadCSV": {"true"}}, time.Now().Add(time.Hour))
	req := httptest.NewRequest(http.MethodGet, "/search/export/retail/"+url.PathEscape(name)+".csv", nil)
	req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
	rec := httptest.NewRecorder()
	testSite.SearchExport(rec, req)
	if !strings.Contains(rec.Body.String(), "Star City Games") {
		t.Errorf("the search page's export lost a store: %s", rec.Body.String())
	}
}

// A store only the price API serves follows a key's scope on search as on
// the price endpoints, and stays off the site's search page and export.
func TestSearchAPIKeysReachAPIOnlyStores(t *testing.T) {
	name := searchStores(t)
	signingEnabled(t, true)
	withAPIUserSecret(t, "plan@example.com", "plan-secret")
	withConfigCopy(t)
	Config().Stores.APIOnlyStores = []string{"SCG"}
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}

	handler := enforceAPISigning(http.HandlerFunc(testSite.SearchAPI))
	requests := 0
	search := func(prefix, scope string) string {
		t.Helper()
		key := apisig.Mint([]byte("plan-secret"), signatureLink(), apisig.Claims{
			API:     scope,
			Fields:  url.Values{"APImode": {"all"}, "UserEmail": {"plan@example.com"}},
			Expires: time.Now().Add(time.Hour).Unix(),
		})
		req := httptest.NewRequest(http.MethodGet, prefix+"retail/"+url.PathEscape(name)+".json?sig="+url.QueryEscape(key), nil)
		// The API limiter is shared and keyed on the address.
		requests++
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", 160+requests)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	// v1 keys a store by its name, v2 by its shorthand.
	for prefix, label := range map[string][2]string{
		"/api/mtgban/search/": {"Card Kingdom", "Star City Games"},
		"/api/v2/search/":     {`"CK"`, `"SCG"`},
	} {
		for scope, want := range map[string]bool{"ALL_ACCESS": true, "CK,SCG": true, "CK": false} {
			body := search(prefix, scope)
			if !strings.Contains(body, label[0]) {
				t.Fatalf("%s %s: a store in scope is missing: %s", prefix, scope, body)
			}
			if strings.Contains(body, label[1]) != want {
				t.Errorf("%s %s: the API-only store shown %v, want %v", prefix, scope, !want, want)
			}
		}
	}

	// The same key signed into the site sees the site's stores there.
	cookie := signedAs(t, url.Values{"UserEmail": {"key@example.com"}, "API": {"ALL_ACCESS"}, "SearchDownloadCSV": {"true"}}, time.Now().Add(time.Hour))
	for _, page := range []struct {
		target string
		serve  func(http.ResponseWriter, *http.Request)
	}{
		{"/search/export/retail/" + url.PathEscape(name) + ".csv", testSite.SearchExport},
		{"/search?q=" + url.QueryEscape(name), testSite.Search},
	} {
		req := httptest.NewRequest(http.MethodGet, page.target, nil)
		req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: cookie})
		rec := httptest.NewRecorder()
		page.serve(rec, req)
		body := rec.Body.String()
		if !strings.Contains(body, "Card Kingdom") {
			t.Fatalf("%s: a store the site shows is missing: %s", page.target, body)
		}
		if strings.Contains(body, "Star City Games") {
			t.Errorf("%s: the site showed the API-only store", page.target)
		}
	}
}

// A key's scope meets the search block lists on search as on the price API:
// an explicit list is the whole policy, ALL_ACCESS and BASE_ACCESS take the
// config's lists and not the signature's. The site keeps reading both.
func TestSearchAPIKeyScopeMeetsBlockListsAsPrices(t *testing.T) {
	name := searchStores(t)
	id, _ := plainCard(t)
	co, err := backend().GetUUID(id)
	if err != nil {
		t.Fatal(err)
	}
	signingEnabled(t, true)
	withAPIUserSecret(t, "plan@example.com", "plan-secret")
	withConfigCopy(t)
	Config().Stores.SearchRetailBlockList = []string{"SCG"}
	Config().Stores.APIDemoStores = []string{"CK", "SCG"}
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Search"] == nil {
		LogPages["Search"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Search") })
	}

	mux := http.NewServeMux()
	mux.Handle("/api/mtgban/search/", enforceAPISigning(http.HandlerFunc(testSite.SearchAPI)))
	mux.Handle("/api/v2/search/", enforceAPISigning(http.HandlerFunc(testSite.SearchAPI)))
	mux.Handle("/api/v2/", enforceAPISigning(http.HandlerFunc(testSite.PriceAPIv2)))
	requests := 0
	get := func(target string, fields url.Values, scope string) []byte {
		t.Helper()
		if scope != "" {
			fields.Set("APImode", "all")
			fields.Set("UserEmail", "plan@example.com")
			key := apisig.Mint([]byte("plan-secret"), signatureLink(), apisig.Claims{
				API:     scope,
				Fields:  fields,
				Expires: time.Now().Add(time.Hour).Unix(),
			})
			sep := "?"
			if strings.Contains(target, "?") {
				sep = "&"
			}
			target += sep + "sig=" + url.QueryEscape(key)
		}
		req := httptest.NewRequest(http.MethodGet, target, nil)
		// The API limiter is shared and keyed on the address.
		requests++
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", 200+requests)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Body.Bytes()
	}
	// v2Stores lists the stores a v2 answer prices the card at.
	v2Stores := func(body []byte) []string {
		t.Helper()
		var out PriceAPIOutputV2
		err := json.Unmarshal(body, &out)
		if err != nil {
			t.Fatalf("%v\n%s", err, body)
		}
		var stores []string
		for _, byStore := range out.Retail[co.Identifiers["scryfallId"]] {
			stores = append(stores, slices.Collect(maps.Keys(byStore))...)
		}
		slices.Sort(stores)
		return slices.Compact(stores)
	}

	for _, tc := range []struct {
		scope, disabled string
		want            []string
	}{
		{"CK,SCG", "", []string{"CK", "SCG"}},
		{"CK,SCG", "CK", []string{"CK", "SCG"}},
		{"ALL_ACCESS", "", []string{"CK"}},
		{"ALL_ACCESS", "NONE", []string{"CK"}},
		{"ALL_ACCESS", "CK", []string{"CK"}},
		{"BASE_ACCESS", "CK", []string{"CK"}},
	} {
		fields := func() url.Values {
			v := url.Values{}
			if tc.disabled != "" {
				v.Set("SearchDisabled", tc.disabled)
			}
			return v
		}
		label := tc.scope + " SearchDisabled=" + tc.disabled
		priced := v2Stores(get("/api/v2/retail/"+id+".json?id=scryfall", fields(), tc.scope))
		if !slices.Equal(priced, tc.want) {
			t.Fatalf("%s: the price API gave %v, want %v", label, priced, tc.want)
		}
		found := v2Stores(get("/api/v2/search/retail/"+url.PathEscape(name)+".json", fields(), tc.scope))
		if !slices.Equal(found, priced) {
			t.Errorf("%s: v2 search gave %v, the price API %v", label, found, priced)
		}
		body := string(get("/api/mtgban/search/retail/"+url.PathEscape(name)+".json", fields(), tc.scope))
		v1 := map[string]bool{"CK": strings.Contains(body, "Card Kingdom"), "SCG": strings.Contains(body, "Star City Games")}
		for store, shown := range v1 {
			if shown != slices.Contains(priced, store) {
				t.Errorf("%s: v1 search showed %s %v, the price API %v", label, store, shown, !shown)
			}
		}
	}

	// The demo sees its own stores, block lists or not.
	demo := string(get("/api/mtgban/search/retail/"+url.PathEscape(name)+".json", nil, ""))
	if !strings.Contains(demo, "Star City Games") {
		t.Errorf("the demo lost a demo store: %s", demo)
	}

	// The site's page and export keep the signature's block lists, or the
	// config's where it names none, for a key signed into the site too.
	for _, tc := range []struct {
		values  url.Values
		showSCG bool
	}{
		{url.Values{"API": {"CK,SCG"}}, false},
		{url.Values{"API": {"ALL_ACCESS"}, "SearchDisabled": {"NONE"}}, true},
	} {
		tc.values.Set("UserEmail", "key@example.com")
		tc.values.Set("SearchDownloadCSV", "true")
		cookie := signedAs(t, tc.values, time.Now().Add(time.Hour))
		for _, page := range []struct {
			target string
			serve  func(http.ResponseWriter, *http.Request)
		}{
			{"/search/export/retail/" + url.PathEscape(name) + ".csv", testSite.SearchExport},
			{"/search?q=" + url.QueryEscape(name), testSite.Search},
		} {
			req := httptest.NewRequest(http.MethodGet, page.target, nil)
			req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: cookie})
			rec := httptest.NewRecorder()
			page.serve(rec, req)
			body := rec.Body.String()
			if !strings.Contains(body, "Card Kingdom") {
				t.Fatalf("%s %v: a store the site shows is missing: %s", page.target, tc.values, body)
			}
			if strings.Contains(body, "Star City Games") != tc.showSCG {
				t.Errorf("%s %v: Star City Games shown %v, want %v", page.target, tc.values, !tc.showSCG, tc.showSCG)
			}
		}
	}

	// ALL_ACCESS and BASE_ACCESS keep a list per side: SCG buylisting under
	// the same shorthand loses only the side whose block list names it, on
	// the price API and on search alike.
	buys := mtgban.BuylistRecord{}
	buys.Add(id, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 1})
	withPrices(t, slices.Clone(currentPrices().sellers), append(slices.Clone(currentPrices().vendors),
		mtgban.NewVendorFromBuylist(buys, mtgban.ScraperInfo{Shorthand: "CK", Name: "Card Kingdom"}),
		mtgban.NewVendorFromBuylist(buys, mtgban.ScraperInfo{Shorthand: "SCG", Name: "Star City Games"})))
	v2BuylistStores := func(body []byte) []string {
		t.Helper()
		var out PriceAPIOutputV2
		err := json.Unmarshal(body, &out)
		if err != nil {
			t.Fatalf("%v\n%s", err, body)
		}
		var stores []string
		for _, byStore := range out.Buylist[co.Identifiers["scryfallId"]] {
			stores = append(stores, slices.Collect(maps.Keys(byStore))...)
		}
		slices.Sort(stores)
		return slices.Compact(stores)
	}
	for _, blocked := range []struct {
		side            string
		retail, buylist []string
	}{
		{"retail", []string{"SCG"}, nil},
		{"buylist", nil, []string{"SCG"}},
	} {
		Config().Stores.SearchRetailBlockList = blocked.retail
		Config().Stores.SearchBuylistBlockList = blocked.buylist
		for _, scope := range []string{"ALL_ACCESS", "BASE_ACCESS"} {
			var listed banprice.Stores
			err := json.Unmarshal(get("/api/v2/stores.json", url.Values{}, scope), &listed)
			if err != nil {
				t.Fatal(err)
			}
			isSCG := func(store banprice.Store) bool { return store.Shorthand == "SCG" }
			if slices.ContainsFunc(listed.Sellers, isSCG) == (blocked.side == "retail") ||
				slices.ContainsFunc(listed.Vendors, isSCG) == (blocked.side == "buylist") {
				t.Errorf("%s with SCG blocked on %s: stores.json listed %+v", scope, blocked.side, listed)
			}
			for _, side := range []struct {
				name   string
				stores func([]byte) []string
			}{{"retail", v2Stores}, {"buylist", v2BuylistStores}} {
				label := scope + " with SCG blocked on " + blocked.side + ", " + side.name
				wantSCG := side.name != blocked.side
				priced := side.stores(get("/api/v2/"+side.name+"/"+id+".json?id=scryfall", url.Values{}, scope))
				if !slices.Contains(priced, "CK") {
					t.Fatalf("%s: the price API gave %v, want CK", label, priced)
				}
				if slices.Contains(priced, "SCG") != wantSCG {
					t.Errorf("%s: the price API gave %v, want SCG %v", label, priced, wantSCG)
				}
				found := side.stores(get("/api/v2/search/"+side.name+"/"+url.PathEscape(name)+".json", url.Values{}, scope))
				if !slices.Equal(found, priced) {
					t.Errorf("%s: v2 search gave %v, the price API %v", label, found, priced)
				}
				body := string(get("/api/mtgban/search/"+side.name+"/"+url.PathEscape(name)+".json", url.Values{}, scope))
				if !strings.Contains(body, "Card Kingdom") || strings.Contains(body, "Star City Games") != wantSCG {
					t.Errorf("%s: v1 search gave %s, want SCG %v", label, body, wantSCG)
				}
			}
		}
	}
}

// TestSearchCSVKeepsThePageOrder exports in the order the page sorts by,
// a price sort included, rather than falling back to release order. It
// reads the sort as the page does: the query's own sort:, else the sort
// parameter, else the reader's saved default.
func TestSearchCSVKeepsThePageOrder(t *testing.T) {
	uuids, err := backend().SearchEquals("Counterspell")
	if err != nil || len(uuids) < 3 {
		t.Skip("matcher data not loaded")
	}
	sortData := resolveSortingData(backend(), uuids)
	sort.Slice(uuids, func(i, j int) bool { return cmpSets(sortData[uuids[i]], sortData[uuids[j]]) })

	// Priced up in release order, so the retail sort runs against it.
	price := map[string]float64{}
	inventory := mtgban.InventoryRecord{}
	for i, id := range uuids {
		price[id] = float64(i + 1)
		inventory.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: price[id], Quantity: 1})
	}
	withPrices(t, []mtgban.Seller{mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Shorthand: "TCGMarket", Name: "TCG Market"})}, []mtgban.Vendor{})

	sig := signedAs(t, url.Values{"SearchDownloadCSV": {"true"}}, time.Now().Add(time.Hour))
	exported := func(query, sortMode, saved string) []string {
		req := httptest.NewRequest(http.MethodGet, "/search/export/retail/"+url.PathEscape(query)+".csv?id=mtgjson&sort="+sortMode, nil)
		req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
		if saved != "" {
			req.AddCookie(&http.Cookie{Name: "SearchDefaultSort", Value: saved})
		}
		rec := httptest.NewRecorder()
		testSite.SearchExport(rec, req)
		var ids []string
		for _, line := range strings.Split(rec.Body.String(), "\n")[1:] {
			id, _, found := strings.Cut(line, ",")
			if found {
				ids = append(ids, id)
			}
		}
		return ids
	}

	released := exported("Counterspell", "", "")
	for _, c := range []struct {
		name               string
		query, sort, saved string
	}{
		{"the sort parameter", "Counterspell", "retail", ""},
		{"the query's own sort", "Counterspell sort:retail", "", ""},
		{"the query's sort over the parameter", "Counterspell sort:retail", "chrono", ""},
		{"the saved default", "Counterspell", "", "retail"},
	} {
		got := exported(c.query, c.sort, c.saved)
		if len(got) < 3 {
			t.Fatalf("%s: exported %d printings, want several", c.name, len(got))
		}
		if !sort.SliceIsSorted(got, func(i, j int) bool { return price[got[i]] > price[got[j]] }) {
			t.Errorf("%s: the export is not dearest first: %v", c.name, got)
		}
		if slices.Equal(got, released) {
			t.Errorf("%s: the export came out in release order", c.name)
		}
	}
	got := exported("Counterspell", "chrono", "retail")
	if !slices.Equal(got, released) {
		t.Errorf("the sort parameter did not win over the saved default: %v", got)
	}
}

// The download lists the cards the page lists: a query that hides cards
// with no offers (skip:empty) leaves them out of the file too.
func TestSearchCSVListsWhatThePageLists(t *testing.T) {
	uuids, err := backend().SearchEquals("Counterspell")
	if err != nil || len(uuids) < 4 {
		t.Skip("matcher data not loaded")
	}
	signingEnabled(t, false)
	inventory := mtgban.InventoryRecord{}
	priced := uuids[:len(uuids)/2]
	for _, id := range priced {
		inventory.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: 1, Quantity: 1})
	}
	withPrices(t, []mtgban.Seller{mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Shorthand: "TCGMarket", Name: "TCG Market"})}, []mtgban.Vendor{})

	sig := signedAs(t, url.Values{"SearchDownloadCSV": {"true"}}, time.Now().Add(time.Hour))
	exported := func(query string) []string {
		req := httptest.NewRequest(http.MethodGet, "/search/export/retail/"+url.PathEscape(query)+".csv?id=mtgjson", nil)
		req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
		rec := httptest.NewRecorder()
		testSite.SearchExport(rec, req)
		var ids []string
		for _, line := range strings.Split(rec.Body.String(), "\n")[1:] {
			id, _, found := strings.Cut(line, ",")
			if found {
				ids = append(ids, id)
			}
		}
		return ids
	}
	if got := exported("Counterspell"); len(got) != len(uuids) {
		t.Errorf("Counterspell: %d rows, want every one of %d printings", len(got), len(uuids))
	}
	if got := exported("Counterspell skip:empty"); len(got) != len(priced) {
		t.Errorf("Counterspell skip:empty: %d rows, want the %d with offers", len(got), len(priced))
	}
}

// A query with a "/" in it, a split card's name or a backpack's, exports
// whole: the page's link escapes it and the route reads it back in one piece.
func TestSearchExportKeepsASlashInTheQuery(t *testing.T) {
	uuids, err := backend().SearchEquals("Fire // Ice")
	if err != nil || len(uuids) < 2 {
		t.Skip("matcher data not loaded")
	}
	co, err := backend().GetUUID(uuids[0])
	if err != nil {
		t.Fatal(err)
	}
	inSet := 0
	inventory := mtgban.InventoryRecord{}
	for _, id := range uuids {
		inventory.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: 1, Quantity: 1})
		other, _ := backend().GetUUID(id)
		if other.SetCode == co.SetCode {
			inSet++
		}
	}
	if inSet == len(uuids) {
		t.Skip("every Fire // Ice printing is in one set")
	}
	signingEnabled(t, false)
	withPrices(t, []mtgban.Seller{mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Shorthand: "TCGMarket", Name: "TCG Market"})}, []mtgban.Vendor{})

	// The set comes first, so a query cut at its last "/" reads " Ice" and
	// exports every printing.
	query := "s:" + co.SetCode + " Fire // Ice"
	page := renderSearch(t, "search.html", PageVars{
		SearchVars: SearchVars{SearchRan: true, AllKeys: uuids[:1], SearchQuery: query, CanDownloadCSV: true},
		CardHashes: []string{uuids[0]},
	})
	link := regexp.MustCompile(`href="(/search/export/retail/[^"]+)"`).FindStringSubmatch(page)
	if link == nil {
		t.Fatal("the page has no retail export link")
	}
	href := html.UnescapeString(link[1])

	mux := http.NewServeMux()
	mux.Handle("/search/export/", enforceSigning(testSite, http.HandlerFunc(testSite.SearchExport)))
	req := httptest.NewRequest(http.MethodGet, href, nil)
	req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: signedAs(t, url.Values{"SearchDownloadCSV": {"true"}}, time.Now().Add(time.Hour))})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s = %d, want 200", href, rec.Code)
	}
	if rows := strings.Count(rec.Body.String(), "\n") - 1; rows != inSet {
		t.Errorf("%s exported %d rows, want the %d printings in %s", href, rows, inSet, co.SetCode)
	}
}

// The site's export serves CSV only; JSON search is the API's, under /api/v2/.
func TestSiteExportServesNoJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	testSite.SearchExport(rec, httptest.NewRequest(http.MethodGet, "/search/export/retail/Shock.json", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("a JSON export = %d, want 404", rec.Code)
	}
}

// A key sold no sealed mode reads no sealed product off a search, whatever
// the path: a sealed UUID reaches the CK Sealed prices from /retail/ too.
func TestSearchAPIKeepsSealedToTheSealedMode(t *testing.T) {
	b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Card Alpha", "1"}})
	box := "FIXTUREA-box"
	b.UUIDs[box] = &matcher.CardObject{
		Card:   matcher.Card{UUID: box, Name: "Fixture Booster Box", SetCode: "FIXTUREA"},
		Sealed: true,
	}
	sealed := mtgban.InventoryRecord{}
	sealed.Add(box, &mtgban.InventoryEntry{Price: 99, Quantity: 1})
	s := fixtureSite(t, b, []mtgban.Seller{
		mtgban.NewSellerFromInventory(sealed, mtgban.ScraperInfo{Shorthand: "CKSealed", Name: "Card Kingdom Sealed", SealedMode: true}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Shorthand: "CKBL", Name: "Card Kingdom Buylist"}),
	})
	signingEnabled(t, false)
	withAPIUserSecret(t, "plan@example.com", "plan-secret")
	// A limiter of its own, so no other test's requests or -count can trip it
	prevLimiter := APIRateLimiter
	t.Cleanup(func() { APIRateLimiter = prevLimiter })
	APIRateLimiter = ratelimit.NewLimiter(1000, 1000)

	mux := http.NewServeMux()
	mux.Handle("/api/mtgban/search/", enforceAPISigning(http.HandlerFunc(s.SearchAPI)))
	mux.Handle("/api/v2/search/", enforceAPISigning(http.HandlerFunc(s.SearchAPI)))
	get := func(modes, target string) string {
		t.Helper()
		key := apisig.Mint([]byte("plan-secret"), signatureLink(), apisig.Claims{
			API: "ALL_ACCESS",
			Fields: url.Values{
				"APImode":           {modes},
				"SearchDownloadCSV": {"true"},
				"UserEmail":         {"plan@example.com"},
			},
			Expires: time.Now().Add(time.Hour).Unix(),
		})
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		req := httptest.NewRequest(http.MethodGet, target+sep+"sig="+url.QueryEscape(key), nil)
		req.RemoteAddr = "192.0.2.240:1234"
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Body.String()
	}

	for _, target := range []string{
		"/api/v2/search/retail/" + box + ".json?id=ban",
		"/api/mtgban/search/retail/" + box + ".json?id=mtgjson",
		"/api/mtgban/search/retail/" + box + ".csv",
	} {
		// Only a sealed row names the product; the body echoes no query
		if body := get("retail,buylist,sealed", target); !strings.Contains(body, box) {
			t.Errorf("%s: a key sold sealed read no price\n%s", target, body)
		}
		if body := get("retail,buylist", target); strings.Contains(body, box) {
			t.Errorf("%s: a key without sealed read the sealed price\n%s", target, body)
		}
	}
}

// A number alone is the TCGplayer product id it names on the price API, whose
// callers ask by id, while the export reads it as the page does: the
// collector number the cards carrying it share.
func TestSearchAPIReadsANumberAsAnID(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()
	var tcgID, uuid string
	for _, u := range ds.backend.GetUUIDs() {
		co, err := ds.backend.GetUUID(u)
		if err != nil || slices.Contains(filteredEditions, co.SetCode) {
			continue
		}
		id := co.Identifiers["tcgplayerProductId"]
		numbered := ds.numbers.loose[id]
		if id != "" && len(numbered) > 1 && !slices.Contains(numbered, u) &&
			ds.backend.ConvertID(matcher.IDSpaceTCGplayer, id) == u {
			tcgID, uuid = id, u
			break
		}
	}
	if tcgID == "" {
		t.Fatal("no TCGplayer id that is also a collector number")
	}
	inventory := mtgban.InventoryRecord{}
	for _, id := range append([]string{uuid}, ds.numbers.loose[tcgID]...) {
		inventory.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: 1, Quantity: 1})
	}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Shorthand: "TCGMarket", Name: "TCG Market"}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Shorthand: "CKBL", Name: "Card Kingdom Buylist"}),
	})
	signingEnabled(t, false)
	withAPIUserSecret(t, "plan@example.com", "plan-secret")

	key := apisig.Mint([]byte("plan-secret"), signatureLink(), apisig.Claims{
		API:     "ALL_ACCESS",
		Fields:  url.Values{"APImode": {"all"}, "UserEmail": {"plan@example.com"}},
		Expires: time.Now().Add(time.Hour).Unix(),
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v2/search/retail/"+tcgID+".json?id=mtgjson&sig="+url.QueryEscape(key), nil)
	// The API limiter is shared and keyed on the address.
	req.RemoteAddr = "192.0.2.90:1234"
	rec := httptest.NewRecorder()
	enforceAPISigning(http.HandlerFunc(testSite.SearchAPI)).ServeHTTP(rec, req)
	var out PriceAPIOutputV2
	err := json.Unmarshal(rec.Body.Bytes(), &out)
	if err != nil {
		t.Fatalf("%v\n%s", err, rec.Body.String())
	}
	if got := slices.Sorted(maps.Keys(out.Retail)); !slices.Equal(got, []string{uuid}) {
		t.Errorf("API %s reaches %v, want the TCGplayer id's %s", tcgID, got, uuid)
	}

	sig := signedAs(t, url.Values{"SearchDownloadCSV": {"true"}}, time.Now().Add(time.Hour))
	req = httptest.NewRequest(http.MethodGet, "/search/export/retail/"+tcgID+".csv?id=mtgjson", nil)
	req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
	rec = httptest.NewRecorder()
	testSite.SearchExport(rec, req)
	var rows []string
	for _, line := range strings.Split(rec.Body.String(), "\n")[1:] {
		id, _, found := strings.Cut(line, ",")
		if found {
			rows = append(rows, id)
		}
	}
	if len(rows) < 2 || slices.Contains(rows, uuid) {
		t.Errorf("export %s lists %v, want the cards numbered %s", tcgID, rows, tcgID)
	}
}

// A number after a name is the collector number on the price API as on the
// page: only a number searched alone stays the id it names.
func TestSearchAPIReadsANumberAfterAName(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()
	printings, err := searchAndFilter(ds, currentPrices(), parseSearchQuery(ds, currentPrices(), "command tower", nil, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	want, err := searchAndFilter(ds, currentPrices(), parseSearchQuery(ds, currentPrices(), "command tower cn:7029", nil, nil, nil))
	if err != nil || len(want) == 0 || len(want) == len(printings) {
		t.Fatalf("command tower cn:7029 finds %v of %d printings: %v", want, len(printings), err)
	}
	inventory := mtgban.InventoryRecord{}
	for _, id := range printings {
		inventory.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: 1, Quantity: 1})
	}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Shorthand: "TCGMarket", Name: "TCG Market"}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Shorthand: "CKBL", Name: "Card Kingdom Buylist"}),
	})
	signingEnabled(t, false)
	withAPIUserSecret(t, "plan@example.com", "plan-secret")

	key := apisig.Mint([]byte("plan-secret"), signatureLink(), apisig.Claims{
		API:     "ALL_ACCESS",
		Fields:  url.Values{"APImode": {"all"}, "UserEmail": {"plan@example.com"}},
		Expires: time.Now().Add(time.Hour).Unix(),
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v2/search/retail/"+url.PathEscape("command tower 7029")+".json?id=mtgjson&sig="+url.QueryEscape(key), nil)
	// The API limiter is shared and keyed on the address.
	req.RemoteAddr = "192.0.2.91:1234"
	rec := httptest.NewRecorder()
	enforceAPISigning(http.HandlerFunc(testSite.SearchAPI)).ServeHTTP(rec, req)
	var out PriceAPIOutputV2
	err = json.Unmarshal(rec.Body.Bytes(), &out)
	if err != nil {
		t.Fatalf("%v\n%s", err, rec.Body.String())
	}
	ids := map[string]bool{}
	for _, u := range want {
		co, err := ds.backend.GetUUID(u)
		if err != nil {
			t.Fatal(err)
		}
		ids[getIDFromMode(ds.backend, currentPrices(), "mtgjson", "", co)] = true
	}
	got := slices.Sorted(maps.Keys(out.Retail))
	if !slices.Equal(got, slices.Sorted(maps.Keys(ids))) {
		t.Errorf("API command tower 7029 reaches %v, want %v", got, slices.Sorted(maps.Keys(ids)))
	}
}

// A condition filter narrows an index the API files by condition, as it does a store;
// any other index carries no condition to filter.
func TestConditionFilterNarrowsAnIndexByCondition(t *testing.T) {
	withConfigCopy(t)
	Config().Stores.APIOnlyStores = []string{"BYCOND"}
	config := parseSearchOptionsWrapper("Forest cond:SP")
	if len(config.EntryFilters) == 0 {
		t.Fatal("cond:SP parsed to no entry filter")
	}
	entry := mtgban.InventoryEntry{Conditions: "NM", Price: 1}
	for shorthand, want := range map[string]bool{"BYCOND": false, "PLAIN": true} {
		info := mtgban.ScraperInfo{Shorthand: shorthand, MetadataOnly: true}
		if got := sellerEntryFound(currentPrices(), info, "id", entry, &config); got != want {
			t.Errorf("an NM entry of index %s under cond:SP: found = %v, want %v", shorthand, got, want)
		}
	}
}

// A search that finds more cards than MaxAPISearchResults answers with that
// many on the price API, v1 and v2, and in the search CSV export: each builds
// every card's offers, so the page's cap does not bound them.
func TestSearchAPIStopsAtItsCap(t *testing.T) {
	skipWithoutDatastore(t)
	inventory := mtgban.InventoryRecord{}
	buylist := mtgban.BuylistRecord{}
	for _, id := range backend().GetUUIDs() {
		inventory.Add(id, &mtgban.InventoryEntry{Conditions: "NM", Price: 1, Quantity: 1})
		buylist.Add(id, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 0.5, Quantity: 1})
	}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Shorthand: "CK", Name: "Card Kingdom"}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(buylist, mtgban.ScraperInfo{Shorthand: "CKBL", Name: "Card Kingdom Buylist"}),
	})
	signingEnabled(t, false)
	withAPIUserSecret(t, "plan@example.com", "plan-secret")

	query := url.PathEscape("t:creature")
	mux := http.NewServeMux()
	mux.Handle("/api/mtgban/search/", enforceAPISigning(http.HandlerFunc(testSite.SearchAPI)))
	mux.Handle("/api/v2/search/", enforceAPISigning(http.HandlerFunc(testSite.SearchAPI)))
	key := apisig.Mint([]byte("plan-secret"), signatureLink(), apisig.Claims{
		API:     "ALL_ACCESS",
		Fields:  url.Values{"APImode": {"all"}, "UserEmail": {"plan@example.com"}},
		Expires: time.Now().Add(time.Hour).Unix(),
	})
	api := func(n int, target string) []byte {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, target+"?sig="+url.QueryEscape(key), nil)
		// The API limiter is shared and keyed on the address.
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", 200+n)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s answered %d", target, rec.Code)
		}
		return rec.Body.Bytes()
	}

	var v1 PriceAPIOutput
	err := json.Unmarshal(api(1, "/api/mtgban/search/retail/"+query+".json"), &v1)
	if err != nil {
		t.Fatal(err)
	}
	// v1 files a card's finishes under one key
	printings := 0
	for _, stores := range v1.Retail {
		for _, price := range stores {
			for _, p := range []float64{price.Regular, price.Foil, price.Etched} {
				if p != 0 {
					printings++
				}
			}
		}
	}
	if printings != MaxAPISearchResults {
		t.Errorf("v1 answers %d printings, want %d", printings, MaxAPISearchResults)
	}

	var v2 PriceAPIOutputV2
	err = json.Unmarshal(api(2, "/api/v2/search/retail/"+query+".json"), &v2)
	if err != nil {
		t.Fatal(err)
	}
	printings = 0
	for _, finishes := range v2.Retail {
		printings += len(finishes)
	}
	if printings != MaxAPISearchResults {
		t.Errorf("v2 answers %d printings, want %d", printings, MaxAPISearchResults)
	}

	sig := signedAs(t, url.Values{"SearchDownloadCSV": {"true"}}, time.Now().Add(time.Hour))
	req := httptest.NewRequest(http.MethodGet, "/search/export/retail/"+query+".csv", nil)
	req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
	rec := httptest.NewRecorder()
	testSite.SearchExport(rec, req)
	rows := strings.Count(strings.TrimSpace(rec.Body.String()), "\n")
	if rows != MaxAPISearchResults {
		t.Errorf("the CSV export holds %d rows, want %d", rows, MaxAPISearchResults)
	}
	cut, err := strconv.Atoi(rec.Header().Get("X-MTGBAN-Cut"))
	if err != nil || cut < 1 {
		t.Errorf("the CSV export says it cut %q cards, want at least 1", rec.Header().Get("X-MTGBAN-Cut"))
	}

	req = httptest.NewRequest(http.MethodGet, "/search/export/retail/"+url.PathEscape("s:M10")+".csv", nil)
	req.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sig})
	rec = httptest.NewRecorder()
	testSite.SearchExport(rec, req)
	if rec.Header().Get("X-MTGBAN-Cut") != "" {
		t.Errorf("the CSV export of one set says it cut %s cards", rec.Header().Get("X-MTGBAN-Cut"))
	}
}

// The export counts what it leaves out from every card the search found:
// past the page's cap that is the total the search counted, and a
// decklist's repeats are not cards.
func TestExportCutCountsTheCardsLeftOut(t *testing.T) {
	keys := func(n int) []string { return make([]string, n) }
	for _, c := range []struct {
		name   string
		result searchResults
		want   int
	}{
		{"under the cap", searchResults{keys: keys(MaxAPISearchResults)}, 0},
		{"a page that fills the cap", searchResults{keys: keys(MaxSearchTotalResults)}, MaxSearchTotalResults - MaxAPISearchResults},
		{"a search past the page's cap", searchResults{keys: keys(MaxSearchTotalResults), total: 15000, message: TooManyMessage}, 15000 - MaxAPISearchResults},
		{"a decklist with repeats", searchResults{keys: keys(MaxAPISearchResults), total: MaxAPISearchResults + 40}, 0},
	} {
		got := exportCut(c.result)
		if got != c.want {
			t.Errorf("%s: cuts %d, want %d", c.name, got, c.want)
		}
	}
}

// apiLoadSig mints a signature carrying store as the page-signature "API"
// field, which is what LoadFromCloud itself checks.
func apiLoadSig(t *testing.T, store string) string {
	t.Helper()
	return signedAs(t, url.Values{"API": {store}}, time.Now().Add(time.Hour))
}

// withLocalDumpsBucket points DataBucket at a fresh temp directory, and
// resets Config.Game, the sellers, vendors and scraper index around it.
func withLocalDumpsBucket(t *testing.T, game matcher.Game) {
	t.Helper()
	t.Chdir(t.TempDir())

	prevGame := Config().Game
	prevBucket := DataBucket
	var noSellers []mtgban.Seller
	var noVendors []mtgban.Vendor
	withPrices(t, noSellers, noVendors)
	withScraperIndex(t, newScraperIndex())

	Config().Game = game
	DataBucket = &simplecloud.FileBucket{}

	t.Cleanup(func() {
		Config().Game = prevGame
		DataBucket = prevBucket
	})
}

func TestLoadFromCloudLoadsEveryDumpAStoreLists(t *testing.T) {
	signingEnabled(t, false)
	withLocalDumpsBucket(t, "magic")

	now := time.Now()
	writeSellerDump(t, filepath.Join("magic", "cardkingdom", "retail", "CK.json.xz"), inventoryOf("CK", 3, now))
	writeVendorDump(t, filepath.Join("magic", "cardkingdom", "buylist", "CK.json.xz"), buylistOf("CK", 3, now))

	req := httptest.NewRequest(http.MethodGet, "/api/load/cardkingdom?sig="+apiLoadSig(t, "cardkingdom"), nil)
	w := httptest.NewRecorder()
	testSite.LoadFromCloud(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if len(currentPrices().sellers) != 1 || currentPrices().sellers[0].Info().Shorthand != "CK" {
		t.Errorf("sellers after load: %+v", currentPrices().sellers)
	}
	if len(currentPrices().vendors) != 1 || currentPrices().vendors[0].Info().Shorthand != "CK" {
		t.Errorf("vendors after load: %+v", currentPrices().vendors)
	}
	store, ok := currentPrices().storeOf("CK")
	if !ok || store != "cardkingdom" {
		t.Errorf("currentPrices().storeOf(CK) = %q, %v, want cardkingdom, true", store, ok)
	}
}

func TestLoadFromCloud404sWhenTheStoreListsNothing(t *testing.T) {
	signingEnabled(t, false)
	withLocalDumpsBucket(t, "magic")

	req := httptest.NewRequest(http.MethodGet, "/api/load/nostore?sig="+apiLoadSig(t, "nostore"), nil)
	w := httptest.NewRecorder()
	testSite.LoadFromCloud(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, body = %s, want 404", w.Code, w.Body.String())
	}
}

func TestLoadFromCloud404sOnAMismatchedSignature(t *testing.T) {
	signingEnabled(t, false)
	withLocalDumpsBucket(t, "magic")

	// Signed for a different store than the one requested.
	req := httptest.NewRequest(http.MethodGet, "/api/load/cardkingdom?sig="+apiLoadSig(t, "abugames"), nil)
	w := httptest.NewRecorder()
	testSite.LoadFromCloud(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 for a signature minted for a different store", w.Code)
	}
}

// Pins that LoadFromCloud drops a shorthand missing from a fresh listing,
// end to end through updateScraperIndexStore.
func TestLoadFromCloudUpdatesTheIndexToWhatItJustListed(t *testing.T) {
	signingEnabled(t, false)
	withLocalDumpsBucket(t, "magic")

	withScraperIndex(t, buildScraperIndex(map[string]map[string][]string{
		"cardkingdom": {"retail": {"CKOLD"}},
	}))

	writeSellerDump(t, filepath.Join("magic", "cardkingdom", "retail", "CK.json.xz"), inventoryOf("CK", 1, time.Now()))

	req := httptest.NewRequest(http.MethodGet, "/api/load/cardkingdom?sig="+apiLoadSig(t, "cardkingdom"), nil)
	w := httptest.NewRecorder()
	testSite.LoadFromCloud(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	_, ok := currentPrices().storeOf("CKOLD")
	if ok {
		t.Error("CKOLD, no longer listed, is still indexed")
	}
	store, ok := currentPrices().storeOf("CK")
	if !ok || store != "cardkingdom" {
		t.Errorf("currentPrices().storeOf(CK) = %q, %v, want cardkingdom, true", store, ok)
	}
}

// A reload that finds a dropped store's old dump says it skipped it and keeps
// the store out: a 409 posting nothing when nothing else loaded, a 200 whose
// notice names the skip when the other side did.
func TestLoadFromCloudReportsADroppedDumpAsSkipped(t *testing.T) {
	now := time.Now()
	old := now.Add(-8 * 24 * time.Hour)
	for _, tc := range []struct {
		name    string
		buylist time.Time
		dropped []string
		status  int
		skipped string
		sellers int
		vendors int
	}{
		{"the other side loaded", now, []string{"retail"}, http.StatusOK, "1 skipped: retail/CK: ", 0, 1},
		{"nothing loaded", old, []string{"retail", "buylist"}, http.StatusConflict, "2 skipped: buylist/CK: ", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signingEnabled(t, false)
			withLocalDumpsBucket(t, "magic")
			posts := serverWebhook(t)
			prevDropped := droppedStoresPtr.Load()
			t.Cleanup(func() { droppedStoresPtr.Store(prevDropped) })

			record := map[string]droppedStore{}
			for _, kind := range tc.dropped {
				record["CK/"+kind] = droppedStore{info: mtgban.ScraperInfo{Shorthand: "CK"}, kind: kind, updated: old, entries: 3}
			}
			droppedStoresPtr.Store(&record)
			writeSellerDump(t, filepath.Join("magic", "cardkingdom", "retail", "CK.json.xz"), inventoryOf("CK", 3, old))
			writeVendorDump(t, filepath.Join("magic", "cardkingdom", "buylist", "CK.json.xz"), buylistOf("CK", 3, tc.buylist))

			req := httptest.NewRequest(http.MethodGet, "/api/load/cardkingdom?sig="+apiLoadSig(t, "cardkingdom"), nil)
			w := httptest.NewRecorder()
			testSite.LoadFromCloud(w, req)

			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.skipped+errDroppedDump.Error()) {
				t.Errorf("status = %d, body = %s, want %d naming %q", w.Code, w.Body.String(), tc.status, tc.skipped)
			}
			if len(currentPrices().sellers) != tc.sellers || len(currentPrices().vendors) != tc.vendors {
				t.Errorf("served %d sellers and %d vendors, want %d and %d", len(currentPrices().sellers), len(currentPrices().vendors), tc.sellers, tc.vendors)
			}

			var notice string
			for _, post := range postsSent(t, posts) {
				if strings.HasPrefix(post, "Server reloaded") {
					notice = post
				}
			}
			switch {
			case tc.status == http.StatusConflict && notice != "":
				t.Errorf("a reload that installed nothing posted %q", notice)
			case tc.status != http.StatusConflict && !strings.Contains(notice, tc.skipped):
				t.Errorf("reload notice = %q, want it naming %q", notice, tc.skipped)
			}
		})
	}
}

// A reload whose buylist is refused says so once: the reload's own @here
// notice, with nothing posted from the install it refused.
func TestLoadFromCloudPostsARefusalOnce(t *testing.T) {
	signingEnabled(t, false)
	withLocalDumpsBucket(t, "magic")
	posts := serverWebhook(t)

	now := time.Now()
	vendors := []mtgban.Vendor{buylistOf("CK", 300, now.Add(-time.Hour))}
	withPrices(t, currentPrices().sellers, vendors)
	writeSellerDump(t, filepath.Join("magic", "cardkingdom", "retail", "CK.json.xz"), inventoryOf("CK", 3, now))
	writeVendorDump(t, filepath.Join("magic", "cardkingdom", "buylist", "CK.json.xz"), buylistOf("CK", 3, now))

	req := httptest.NewRequest(http.MethodGet, "/api/load/cardkingdom?sig="+apiLoadSig(t, "cardkingdom"), nil)
	w := httptest.NewRecorder()
	testSite.LoadFromCloud(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, body = %s, want the refusal", w.Code, w.Body.String())
	}

	got := postsSent(t, posts)
	if len(got) != 1 || !strings.HasPrefix(got[0], "@here Server reloaded cardkingdom, 1 did not load: buylist/CK: new buylist is missing too many entries") {
		t.Errorf("posts = %q, want the one reload notice naming the refusal", got)
	}
}

// The reload after an override save has no caller to report to, so it posts
// its own refusal, once.
func TestOverrideReloadPostsARefusalOnce(t *testing.T) {
	withLocalDumpsBucket(t, "magic")
	posts := serverWebhook(t)

	now := time.Now()
	vendors := []mtgban.Vendor{buylistOf("CK", 300, now.Add(-time.Hour))}
	withPrices(t, currentPrices().sellers, vendors)
	writeVendorDump(t, filepath.Join("magic", "cardkingdom", "buylist", "CK.json.xz"), buylistOf("CK", 3, now))
	testSite.updateScraperIndexStore("cardkingdom", map[string][]string{"buylist": {"CK"}})

	testSite.reloadOverriddenScrapers(map[string]struct{}{"CK": {}})

	got := postsSent(t, posts)
	if len(got) != 1 || got[0] != "@here override reload cardkingdom/buylist/CK: new buylist is missing too many entries" {
		t.Errorf("posts = %q, want the one override notice naming the refusal", got)
	}
	if len(currentPrices().vendors[0].Buylist()) != 300 {
		t.Errorf("served buylist has %d entries, want the old 300", len(currentPrices().vendors[0].Buylist()))
	}
}

// postsSent collects what reached the webhook once nothing is left to post.
// Notices go out from goroutines of their own, in no set order, and the
// webhook holds each post before it answers.
func postsSent(t *testing.T, posts <-chan string) []string {
	t.Helper()
	waitForGoroutines(t, 0, "reloadOverriddenScrapers")
	waitForGoroutines(t, 0, "serverPost")
	var got []string
	for {
		select {
		case post := <-posts:
			got = append(got, post)
		default:
			return got
		}
	}
}

// A datastore ping while a reload runs is queued behind it, and the reply
// names the running reload's start.
func TestLoadDatastoreQueuesBehindTheRunningReload(t *testing.T) {
	t.Setenv("BAN_SECRET", "test-secret")
	savedPath := Config().DatastorePath
	t.Cleanup(func() { Config().DatastorePath = savedPath })
	// The queued load then fails fast instead of reading a real datastore.
	Config().DatastorePath = filepath.Join(t.TempDir(), "missing.json")

	s := newSite()
	release := make(chan struct{})
	started := make(chan struct{})
	s.reloads.Start("admin", "held", func() error {
		close(started)
		<-release
		return nil
	})
	<-started
	running := s.reloads.Status()

	body := `{"ts": 1}`
	mac := hmac.New(sha256.New, []byte("test-secret"))
	mac.Write([]byte(body))
	req := httptest.NewRequest(http.MethodPost, "/api/load/datastore", strings.NewReader(body))
	req.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	req.Header.Set("X-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	rec := httptest.NewRecorder()
	s.LoadDatastoreFromCloud(rec, req)

	want := fmt.Sprintf(`{"status": "ok", "state": "queued", "after": %q}`, running.StartedAt.UTC().Format(time.RFC3339))
	if rec.Code != http.StatusAccepted || rec.Body.String() != want {
		t.Errorf("reply %d %s, want %d %s", rec.Code, rec.Body.String(), http.StatusAccepted, want)
	}
	if !s.reloads.Status().Queued {
		t.Error("the ping was not queued")
	}

	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for state := s.reloads.Status(); state.Running || state.Source != "api"; state = s.reloads.Status() {
		if time.Now().After(deadline) {
			t.Fatalf("status = %+v, want the queued reload to have run", state)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
