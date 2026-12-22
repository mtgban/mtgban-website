package docparse

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
)

func TestPartitionEntries(t *testing.T) {
	errEntry := Entry{MismatchError: errors.New("not found")}
	s1 := Entry{CardID: "single1"}
	s2 := Entry{CardID: "single2"}
	sealed1 := Entry{CardID: "sealed1"}
	sealedIDs := []string{"sealed1", "sealed2"}

	tests := []struct {
		name         string
		entries      []Entry
		wantSingles  []Entry
		wantSealed   []Entry
		wantNotFound []Entry
	}{
		{
			name:        "mixed splits by membership",
			entries:     []Entry{s1, sealed1},
			wantSingles: []Entry{s1},
			wantSealed:  []Entry{sealed1},
		},
		{
			name:        "singles only",
			entries:     []Entry{s1, s2},
			wantSingles: []Entry{s1, s2},
		},
		{
			name:         "errors go to notFound with sealed",
			entries:      []Entry{sealed1, errEntry},
			wantSealed:   []Entry{sealed1},
			wantNotFound: []Entry{errEntry},
		},
		{
			name:         "errors go to notFound with singles",
			entries:      []Entry{s1, errEntry},
			wantSingles:  []Entry{s1},
			wantNotFound: []Entry{errEntry},
		},
		{
			name:         "only errors go to notFound",
			entries:      []Entry{errEntry},
			wantNotFound: []Entry{errEntry},
		},
		{
			name:         "mixed with errors",
			entries:      []Entry{s1, sealed1, errEntry},
			wantSingles:  []Entry{s1},
			wantSealed:   []Entry{sealed1},
			wantNotFound: []Entry{errEntry},
		},
	}

	// The entries differ only by id and by error, and which list each one
	// lands in is all that partitioning decides.
	sameEntry := func(a, b Entry) bool {
		return a.CardID == b.CardID && errors.Is(a.MismatchError, b.MismatchError)
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotSingles, gotSealed, gotNotFound := PartitionEntries(tc.entries, sealedIDs)
			if !slices.EqualFunc(gotSingles, tc.wantSingles, sameEntry) {
				t.Errorf("singles = %v, want %v", gotSingles, tc.wantSingles)
			}
			if !slices.EqualFunc(gotSealed, tc.wantSealed, sameEntry) {
				t.Errorf("sealed = %v, want %v", gotSealed, tc.wantSealed)
			}
			if !slices.EqualFunc(gotNotFound, tc.wantNotFound, sameEntry) {
				t.Errorf("notFound = %v, want %v", gotNotFound, tc.wantNotFound)
			}
		})
	}
}

func TestParseHeaderMtgbanExport(t *testing.T) {
	p := &Parser{}
	header := []string{"Key", "Name", "Edition", "Finish", "Number", "Rarity", "Conditions", "Price", "Quantity", "URL", "Seller", "Bundle", "Original Id", "Instance Id"}
	indexMap, err := p.ParseHeader(header)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	want := map[string]int{
		"id": 0, "cardName": 1, "edition": 2, "printing": 3,
		"variant": 4, "conditions": 6, "price": 7, "quantity": 8,
	}
	for field, idx := range want {
		if got, found := indexMap[field]; !found || got != idx {
			t.Errorf("%s = %d (found %v), want %d", field, got, found, idx)
		}
	}
}

// TCGplayer's export lists its market prices first. The seller's price is
// My Store Price, or Marketplace Price where that is blank or missing, and
// TCG Market Price where both are.
func TestParseTCGplayerExportPrice(t *testing.T) {
	p := &Parser{TCGSkuToUUID: func(sku string) string { return "uuid-" + sku }}
	current := "TCGplayer Id,Product Line,Set Name,Product Name,Title,Number,Rarity,Condition,TCG Market Price,TCG Direct Low,TCG Low Price With Shipping,TCG Low Price,Total Quantity,Add to Quantity,My Store Price,TCG Marketplace Price,My Store Reserve Quantity,Photo URL"
	old := "TCGplayer Id,Product Line,Set Name,Product Name,Title,Number,Rarity,Condition,TCG Market Price,TCG Direct Low,TCG Low Price With Shipping,TCG Low Price,Total Quantity,Add to Quantity,TCG Marketplace Price,Photo URL"
	for _, tc := range []struct {
		name, header, row string
		want              float64
	}{
		{"My Store Price", current, "348918,Magic,Revised Edition,Underground Sea,,,R,Heavily Played,732.78,,721.99,720,,1,865,610,12,", 865},
		{"blank My Store Price", current, "3035713,Magic,Revised Edition,Bayou,,,R,Moderately Played,,,450,450,,2,,450,0,", 450},
		{"no My Store Price column", old, "348918,Magic,Revised Edition,Underground Sea,,,R,Heavily Played,732.78,,721.99,720,,1,610,", 610},
		{"blank seller prices", current, "348918,Magic,Revised Edition,Underground Sea,,,R,Heavily Played,732.78,,721.99,720,,1,,,0,", 732.78},
		{"blank Marketplace Price, no My Store Price column", old, "348918,Magic,Revised Edition,Underground Sea,,,R,Heavily Played,732.78,,721.99,720,,1,,", 732.78},
	} {
		indexMap, err := p.ParseHeader(strings.Split(tc.header, ","))
		if err != nil {
			t.Fatalf("%s: ParseHeader: %v", tc.name, err)
		}
		entry, err := p.ParseRow(indexMap, strings.Split(tc.row, ","))
		if err != nil {
			t.Fatalf("%s: ParseRow: %v", tc.name, err)
		}
		if entry.OriginalPrice != tc.want {
			t.Errorf("%s: price %v, want %v", tc.name, entry.OriginalPrice, tc.want)
		}
		// Only the market column's 732.78 is not the seller's own
		if entry.PriceIsMarket != (tc.want == 732.78) {
			t.Errorf("%s: PriceIsMarket is %v", tc.name, entry.PriceIsMarket)
		}
	}
}

// A collection export can name its folder before the card: "List Name" is
// a name too, and taking the first one priced every row as the folder.
func TestParseHeaderListNameIsNotTheCard(t *testing.T) {
	p := &Parser{}
	header := []string{"List Type", "List Name", "Collection", "Format", "Board", "Quantity", "Card Name", "Set Code", "Set Name", "Card Number", "Condition", "Printing", "Rarity", "Language", "Price Bought"}
	indexMap, err := p.ParseHeader(header)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	want := map[string]int{
		"cardName": 6, "edition": 7, "variant": 9, "conditions": 10,
		"printing": 11, "price": 14, "quantity": 5,
	}
	for field, idx := range want {
		if got, found := indexMap[field]; !found || got != idx {
			t.Errorf("%s = %d (found %v), want %d", field, got, found, idx)
		}
	}
}

func TestGetQuantity(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
		ok   bool
	}{
		{"4", 4, true},
		{"4x", 4, true},
		{" 12x ", 0, false}, // suffix strip happens before trim
		{"12 ", 12, true},
		{"x", 0, false},
		{"", 0, false},
	} {
		got, err := GetQuantity(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("GetQuantity(%q) = %d, %v; want %d, ok=%v", tc.in, got, err, tc.want, tc.ok)
		}
	}
}

func TestParseRowInfersConditionFromSKU(t *testing.T) {
	p := &Parser{
		TCGSkuToUUID: func(sku string) string { return "uuid-" + sku },
		TCGSkuToCondition: func(sku string) mtgban.Condition {
			if sku == "SKU-SP" {
				return "SP"
			}
			return ""
		},
	}

	tests := []struct {
		name     string
		indexMap map[string]int
		record   []string
		want     mtgban.Condition
	}{
		{
			"inferred from SKU when no condition column",
			map[string]int{"quantity": 0, "tcgSku": 1},
			[]string{"1", "SKU-SP"},
			"SP",
		},
		{
			"explicit condition column wins over the SKU",
			map[string]int{"quantity": 0, "tcgSku": 1, "conditions": 2},
			[]string{"1", "SKU-SP", "Heavily Played"},
			"HP",
		},
		{
			"unknown SKU leaves the condition blank",
			map[string]int{"quantity": 0, "tcgSku": 1},
			[]string{"1", "SKU-UNKNOWN"},
			"",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Card matching needs the datastore (not loaded here); the condition
			// is inferred before Match, so the resolution error is irrelevant.
			res, _ := p.ParseRow(tt.indexMap, tt.record)
			if res.OriginalCondition != tt.want {
				t.Errorf("OriginalCondition = %q, want %q", res.OriginalCondition, tt.want)
			}
		})
	}
}

// One number can be a TCGplayer SKU of one card and the product id of
// another: the row's name says which, wherever the columns sit.
func TestResolveTCGplayer(t *testing.T) {
	card := func(uuid, name string) *matcher.CardObject {
		return &matcher.CardObject{Card: matcher.Card{UUID: uuid, Name: name}}
	}
	etched := card("ritual-etched", "Dark Ritual")
	etched.Etched = true
	box := card("box-10e", "Tenth Edition Booster Box")
	box.Sealed = true
	b := &matcher.Backend{
		UUIDs: map[string]*matcher.CardObject{
			"glasses-2ed":   card("glasses-2ed", "Glasses of Urza"),
			"glasses-3ed":   card("glasses-3ed", "Glasses of Urza"),
			"gate-mrd":      card("gate-mrd", "Gate to the Aether"),
			"ape-token":     card("ape-token", "Shapeshifter Token // Ape"),
			"ritual-etched": etched,
			"box-10e":       box,
		},
		ExternalIdentifiers: map[matcher.IDSpace]map[string]string{
			matcher.IDSpaceTCGplayer: {"9073": "glasses-2ed", "235": "ritual-etched", "601": "box-10e", "602": "box-10e"},
		},
	}
	skus := map[string]string{"9073": "gate-mrd", "501": "glasses-2ed", "502": "glasses-3ed", "503": "ape-token", "602": "gate-mrd", "701": "box-10e", "235": "box-10e"}
	p := &Parser{Backend: b, TCGSkuToUUID: func(sku string) string { return skus[sku] }}

	for _, tc := range []struct {
		desc, header, row string
		uuid, sku         string
	}{
		{"a product id that is another card's SKU", "Card,TCGplayer ID", "Glasses of Urza,9073", "glasses-2ed", ""},
		{"the same number as a SKU", "Card,TCGplayer ID", "Gate to the Aether,9073", "gate-mrd", "9073"},
		{"neither card is the row's", "Card,TCGplayer ID", "Fraying Sanity,9073", "", ""},
		{"no name to check", "Set,TCGplayer ID", "Unlimited Edition,9073", "gate-mrd", "9073"},
		{"TCGplayer's export is all SKUs", "TCGplayer Id,Product Line,Product Name", "9073,Magic,Renamed", "gate-mrd", "9073"},
		{"a listing's wording around the name", "Card,TCGplayer ID", "Shapeshifter // Ape Double-Sided Token,503", "ape-token", "503"},
		{"a sealed product named otherwise", "Name,TCGplayer ID", "10th Edition - Booster Box,601", "box-10e", ""},
		{"a sealed product's SKU", "Name,TCGplayer ID", "10th Edition - Booster Box,701", "box-10e", "701"},
		{"a sealed product id that is a card's SKU", "Name,TCGplayer ID", "10th Edition - Booster Box,602", "", ""},
		{"a sealed SKU that is a card's product id", "Name,TCGplayer ID", "10th Edition - Booster Box,235", "", ""},
		{"a SKU over the product id", "Card,TCGplayer ID,SKU ID", "Glasses of Urza,9073,501", "glasses-2ed", "501"},
		{"a SKU before the product id", "SKU ID,TCGplayer ID,Card", "501,9073,Glasses of Urza", "glasses-2ed", "501"},
		{"a SKU of another card", "Card,TCGplayer ID,SKU ID", "Dark Ritual,235,501", "ritual-etched", ""},
		{"a SKU of another printing", "Card,TCGplayer ID,SKU ID", "Glasses of Urza,9073,502", "glasses-2ed", ""},
		{"a SKU of another printing than the uuid", "Card,UUID,SKU", "Glasses of Urza,glasses-2ed,502", "", ""},
		{"ids a spreadsheet left a decimal on", "Card,TCGplayer ID,SKU ID", "Glasses of Urza,9073.0,501.0", "glasses-2ed", "501"},
		{"a product id with a decimal", "Card,TCGplayer ID", "Glasses of Urza,9073.0", "glasses-2ed", ""},
		{"a SKU alone", "Card,SKU", "Glasses of Urza,502", "glasses-3ed", "502"},
	} {
		indexMap, err := p.ParseHeader(strings.Split(tc.header, ","))
		if err != nil {
			t.Fatalf("%s: ParseHeader: %v", tc.desc, err)
		}
		uuid, sku := p.resolveTCGplayer(indexMap, strings.Split(tc.row, ","))
		if uuid != tc.uuid || sku != tc.sku {
			t.Errorf("%s: got %q by SKU %q, want %q by SKU %q", tc.desc, uuid, sku, tc.uuid, tc.sku)
		}
	}

	// An etched product is etched under either header, whatever "Foil" says
	for _, header := range []string{"TCGplayer ID", "TCGplayer Product ID"} {
		indexMap, err := p.ParseHeader([]string{"Card", header, "Finish"})
		if err != nil {
			t.Fatalf("%s: ParseHeader: %v", header, err)
		}
		// Match needs a game's rules, which this backend has none of
		entry, _ := p.ParseRow(indexMap, []string{"Dark Ritual (Foil Etched)", "235.0", "Foil"})
		if entry.Card.Finish != matcher.FinishEtched {
			t.Errorf("%s: finish %q, want etched", header, entry.Card.Finish)
		}
	}
}

// TestParseHeaderCardmarketID pins which columns name a Cardmarket product
// and, as much, which ones do not: the mtgban export's own "Original Id" and
// "Instance Id" carry the word without naming the marketplace, and a column
// naming the marketplace without an id is a price.
func TestParseHeaderCardmarketID(t *testing.T) {
	for _, tt := range []struct {
		desc   string
		header []string
		want   int
		found  bool
	}{
		{"the column mkmhtml2csv writes", []string{"uuid", "card_name", "mcm_id"}, 2, true},
		// The site spells the marketplace MKM everywhere else - MKMTrend,
		// MKMLow - so a hand-written list is as likely to say that as mcm.
		{"spelled the way the site spells it", []string{"Name", "MKM Id"}, 1, true},
		{"no separator, mkm", []string{"Name", "mkmId"}, 1, true},
		{"spelled out", []string{"Name", "Edition", "Cardmarket Id"}, 2, true},
		{"no separator", []string{"Name", "mcmId"}, 1, true},
		{"the mtgban export's own id columns", []string{"Key", "Name", "Original Id", "Instance Id"}, 0, false},
		{"a price is not an id", []string{"Name", "Edition", "Cardmarket Price"}, 0, false},
		// "mkm" and "id" inside a header naming something else: a price
		// read as a product id prices the row as whatever card that is.
		{"a price guide", []string{"Name", "MKM Price Guide"}, 0, false},
		{"a price paid", []string{"Name", "Price Paid (Cardmarket)"}, 0, false},
		{"another cardmarket id space", []string{"Name", "mcmMetaId", "MKM Expansion Id"}, 0, false},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			p := &Parser{}
			indexMap, err := p.ParseHeader(tt.header)
			if err != nil {
				t.Fatalf("ParseHeader: %v", err)
			}
			got, found := indexMap["mkmID"]
			if found != tt.found {
				t.Fatalf("mkmID found = %v, want %v (map %v)", found, tt.found, indexMap)
			}
			if found && got != tt.want {
				t.Errorf("mkmID = %d, want %d", got, tt.want)
			}
		})
	}
}

// TestParseRowResolvesCardmarketID pins that the hook fills an id nothing
// else answered with, and only then.
func TestParseRowResolvesCardmarketID(t *testing.T) {
	resolving := &Parser{
		MKMIDToUUID: func(mkmID string) string {
			if mkmID == "265854" {
				return "uuid-from-mkm"
			}
			return ""
		},
	}

	for _, tt := range []struct {
		desc     string
		parser   *Parser
		indexMap map[string]int
		record   []string
		want     string
	}{
		{
			"a known product id resolves",
			resolving,
			map[string]int{"cardName": 0, "mkmID": 1},
			[]string{"Some Card", "265854"},
			"uuid-from-mkm",
		},
		{
			"an unknown product id resolves to nothing",
			resolving,
			map[string]int{"cardName": 0, "mkmID": 1},
			[]string{"Some Card", "999999"},
			"",
		},
		{
			"a uuid column wins over the product id",
			resolving,
			map[string]int{"cardName": 0, "mkmID": 1, "id": 2},
			[]string{"Some Card", "265854", "uuid-explicit"},
			"uuid-explicit",
		},
		{
			"a spreadsheet's decimal is not part of the id",
			resolving,
			map[string]int{"cardName": 0, "mkmID": 1},
			[]string{"Some Card", "265854.0"},
			"uuid-from-mkm",
		},
		{
			"anything else is passed on as it came",
			resolving,
			map[string]int{"cardName": 0, "mkmID": 1},
			[]string{"Some Card", "265854.5"},
			"",
		},
		{
			"without the hook the column is ignored",
			&Parser{},
			map[string]int{"cardName": 0, "mkmID": 1},
			[]string{"Some Card", "265854"},
			"",
		},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			// Matching needs the datastore (not loaded here); the id is
			// resolved before Match, so its failure is irrelevant.
			res, _ := tt.parser.ParseRow(tt.indexMap, tt.record)
			if res.Card.ID != tt.want {
				t.Errorf("Card.ID = %q, want %q", res.Card.ID, tt.want)
			}
		})
	}
}

// The cm-banner extension writes a Cardmarket offers page into its last
// column, and the upload results turn that into the link on the loaded
// price. The column is named to land in "notes" because that is the field
// the results already carry through a round trip - nothing in the matcher
// was widened for it, since a case matching "url" would also swallow the
// image-url columns other exports carry.
//
// This is the join between two repositories, so it is pinned here: the
// header is cm-banner's, and a change that stops it reaching notes breaks
// a feature whose other half is not in this tree.
func TestBannerHeaderReachesNotes(t *testing.T) {
	header := []string{
		"mcm_id", "card_name", "edition", "condition",
		"foil", "quantity", "price_usd", "mkm_language", "article_id", "mkm_notes",
	}

	p := &Parser{}
	indexMap, err := p.ParseHeader(header)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}

	idx, found := indexMap["notes"]
	if !found {
		t.Fatal("mkm_notes does not reach the notes column")
	}
	if header[idx] != "mkm_notes" {
		t.Errorf("notes is column %d (%q), want mkm_notes", idx, header[idx])
	}

	// And the columns beside it still land where they did.
	for key, want := range map[string]string{
		"mkmID":      "mcm_id",
		"cardName":   "card_name",
		"edition":    "edition",
		"conditions": "condition",
		"printing":   "foil",
		"quantity":   "quantity",
		"price":      "price_usd",
	} {
		at, ok := indexMap[key]
		if !ok {
			t.Errorf("%s reaches nothing", key)
			continue
		}
		if header[at] != want {
			t.Errorf("%s is column %q, want %q", key, header[at], want)
		}
	}

	// mkm_language is there for whoever reads the file, and article_id for
	// tracing; both are meant to reach nothing.
	for key, at := range indexMap {
		if header[at] == "mkm_language" || header[at] == "article_id" {
			t.Errorf("%s was read as %s", header[at], key)
		}
	}
}

// A row shorter than its header keeps the fields it has: a CSV row can stop
// early, and an xlsx row ends at its last cell that is not blank. The name
// column past the row's end used to be indexed anyway and panic.
func TestParseRowKeepsTheFieldsOfAShortRow(t *testing.T) {
	p := &Parser{}
	for _, tt := range []struct {
		name    string
		header  []string
		record  []string
		edition string
		id      string
	}{
		{"name missing", []string{"set", "qty", "name"}, []string{"FZZ", "2"}, "FZZ", ""},
		{"id kept", []string{"uuid", "qty", "name"}, []string{"FZZ-1", "2"}, "", "FZZ-1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			indexMap, err := p.ParseHeader(tt.header)
			if err != nil {
				t.Fatal(err)
			}
			res, err := p.ParseRow(indexMap, tt.record)
			if err != nil {
				t.Fatalf("ParseRow: %v", err)
			}
			if res.Card.Name != "" || res.Card.Edition != tt.edition || res.Card.ID != tt.id {
				t.Errorf("card = %+v, want edition %q and id %q", res.Card, tt.edition, tt.id)
			}
			if !res.HasQuantity || res.Quantity != 2 {
				t.Errorf("quantity = %d (has=%v), want 2", res.Quantity, res.HasQuantity)
			}
		})
	}
}

// A one-field row in a file with a header ("Total", a note) is read as a
// decklist line, but only that row: the rows after it still take their name
// from the column the header named, not column 0.
func TestParseRowOneFieldRowLeavesTheHeaderAlone(t *testing.T) {
	p := &Parser{}
	indexMap, err := p.ParseHeader([]string{"Quantity", "Edition", "Name"})
	if err != nil {
		t.Fatal(err)
	}
	before := maps.Clone(indexMap)

	if _, err := p.ParseRow(indexMap, []string{"Total"}); err != nil {
		t.Fatalf("ParseRow: %v", err)
	}
	if !maps.Equal(indexMap, before) {
		t.Errorf("header map changed to %v, was %v", indexMap, before)
	}
	res, _ := p.ParseRow(indexMap, []string{"2", "Beta", "Lightning Bolt"})
	if res.Card.Name != "Lightning Bolt" {
		t.Errorf("name after a one-field row = %q, want Lightning Bolt", res.Card.Name)
	}
}

// Copies of a card loaded at two prices stay two lines; at one price, and
// with no price, they are one.
func TestMergeIdenticalEntriesKeepsTwoPricesApart(t *testing.T) {
	merged := MergeIdenticalEntries([]Entry{
		{CardID: "bolt", OriginalCondition: mtgban.NM, OriginalPrice: 10},
		{CardID: "bolt", OriginalCondition: mtgban.NM, OriginalPrice: 4},
		{CardID: "bolt", OriginalCondition: mtgban.NM, OriginalPrice: 10},
		{CardID: "bolt", OriginalCondition: mtgban.NM, OriginalPrice: 4, PriceIsMarket: true},
		{CardID: "ring"},
		{CardID: "ring"},
	})
	var got []string
	for _, e := range merged {
		got = append(got, fmt.Sprintf("%s %v%s x%d", e.CardID, e.OriginalPrice, map[bool]string{true: "m"}[e.PriceIsMarket], e.QuantityOrOne()))
	}
	want := []string{"bolt 10 x2", "bolt 4 x1", "bolt 4m x1", "ring 0 x2"}
	if !slices.Equal(got, want) {
		t.Errorf("merged into %q, want %q", got, want)
	}
}
