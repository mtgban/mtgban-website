package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/matcher/sealed"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/banprice"
	"github.com/mtgban/mtgban-website/internal/bulkrates"
	"github.com/mtgban/mtgban-website/internal/docparse"
	"github.com/mtgban/mtgban-website/internal/infrastructure"
	"github.com/mtgban/mtgban-website/internal/pledge"
	"github.com/mtgban/mtgban-website/internal/sessionstore"
	"github.com/mtgban/mtgban-website/internal/tcgskuparser"
	"github.com/mtgban/mtgban-website/internal/uploadsort"
	"github.com/mtgban/mtgban-website/internal/uploadtie"
	"github.com/mtgban/mtgban-website/internal/xlsread/xlstest"
	"github.com/mtgban/mtgban-website/moxfield"
	"github.com/mtgban/mtgban-website/userstate"
	"github.com/xuri/excelize/v2"
)

// The mtgban inventory/cart CSV export must round-trip through the uploader:
// the Key column resolves directly by uuid, and with no usable id the sealed
// name fallback must handle punctuation loss and parenthesized variants.
// Relies on the datastore loaded in TestMain, which is why it lives here
// rather than in internal/docparse.
func TestUploadSealedCSV(t *testing.T) {
	if len(backend().GetSealedUUIDs()) == 0 {
		t.Skip("matcher data not loaded; skipping")
	}

	parser := newUploadParser(backend(), currentPrices())
	header := []string{"Key", "Name", "Edition", "Finish", "Number", "Rarity", "Conditions", "Price", "Quantity", "URL", "Seller", "Bundle", "Original Id", "Instance Id"}
	indexMap, err := parser.ParseHeader(header)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if idx, found := indexMap["id"]; !found || idx != 0 {
		t.Fatalf("Key column not mapped to id: %v", indexMap)
	}

	rows := [][]string{
		{"9e295ba4-a378-5259-8ba9-5a67ead6d17f", "Champions of Kamigawa Fat Pack", "Champions of Kamigawa", "sealed", "", "product", "NM", "368.58", "4", "url", "", "", "116082", "750831"},
		{"25997430-5fe6-50fb-8d56-a7feac5369a3", "Mystery Booster Booster Box (Retail Edition)", "Mystery Booster", "sealed", "", "product", "NM", "15.36", "150", "url", "", "", "101685", "659571"},
		{"96772e6d-0aba-5362-ab10-d5f3f6d23634", "Urzas Saga Tournament Pack", "Urza's Saga", "sealed", "", "product", "NM", "645.01", "70", "url", "", "", "23679", "159742"},
	}

	// Path 1: resolve via the Key uuid
	for _, row := range rows {
		if _, err := backend().GetUUID(row[0]); err != nil {
			t.Logf("uuid %s not in local datastore, skipping id check", row[0])
			continue
		}
		res, err := parser.ParseRow(indexMap, append([]string{}, row...))
		if err != nil {
			t.Fatalf("ParseRow(%s): %v", row[1], err)
		}
		if res.MismatchError != nil {
			t.Errorf("id path %q: MismatchError = %v", row[1], res.MismatchError)
		}
		if res.CardID == "" {
			t.Errorf("id path %q: empty CardId", row[1])
		}
	}

	// Path 2: blank the Key so the sealed-name fallback has to do the work
	for _, row := range rows {
		nameOnly := append([]string{}, row...)
		nameOnly[0] = ""
		res, err := parser.ParseRow(indexMap, nameOnly)
		if err != nil {
			t.Fatalf("ParseRow(%s): %v", row[1], err)
		}
		if res.MismatchError != nil {
			t.Errorf("name path %q: MismatchError = %v", row[1], res.MismatchError)
			continue
		}
		if res.CardID == "" {
			t.Errorf("name path %q: empty CardId", row[1])
			continue
		}
		co, err := backend().GetUUID(res.CardID)
		if err != nil || !co.Sealed {
			t.Errorf("name path %q: resolved to non-sealed %q", row[1], res.CardID)
		}
		t.Logf("name path %q -> %s (%s)", row[1], res.CardID, co.Name)
	}
}

// Deck per-copy printings arrive as set+number instead of a scryfall id;
// they must resolve to the exact printing with the finish applied, so
// mixed-printing decks don't collapse into one variation.
func TestResolveMoxItemPrinting(t *testing.T) {
	if _, err := backend().GetSet("UNF"); err != nil {
		t.Skip("datastore not loaded")
	}

	check := func(item moxfield.Item, wantNumber string, wantFoil bool) string {
		t.Helper()
		cardID, err := resolveMoxItem(backend(), item)
		if err != nil {
			t.Fatalf("resolve %+v: %s", item, err)
		}
		co, err := backend().GetUUID(cardID)
		if err != nil {
			t.Fatal(err)
		}
		if co.SetCode != "UNF" || co.Number != wantNumber || co.Foil != wantFoil {
			t.Errorf("resolved to %s %s foil=%v, want UNF %s foil=%v",
				co.SetCode, co.Number, co.Foil, wantNumber, wantFoil)
		}
		return cardID
	}

	// The galaxy-foil printing is its own collector number
	check(moxfield.Item{Name: "Island", SetCode: "unf", Number: "487", IsFoil: true}, "487", true)

	// Same number, different finishes stay distinct
	regular := check(moxfield.Item{Name: "Island", SetCode: "unf", Number: "236"}, "236", false)
	foil := check(moxfield.Item{Name: "Island", SetCode: "unf", Number: "236", IsFoil: true}, "236", true)
	if regular == foil {
		t.Error("foil and nonfoil of the same printing should resolve to different uuids")
	}

	// Unknown printings surface a mismatch error instead of a silent match
	if _, err := resolveMoxItem(backend(), moxfield.Item{Name: "Island", SetCode: "unf", Number: "9999"}); err == nil {
		t.Error("unknown collector number should error")
	}
}

// A deck link's card matches by its Scryfall id and finish, and one that
// matches nothing keeps the name and copies the site gave it.
func TestScryfallEntry(t *testing.T) {
	const unknown = "00000000-0000-0000-0000-000000000000"
	got := scryfallEntry(backend(), unknown, "No Such Card", 3, true, false)
	if got.MismatchError == nil || got.CardID != "" {
		t.Errorf("unknown id: CardID = %q, error = %v, want no card and an error", got.CardID, got.MismatchError)
	}
	if got.Card.Name != "No Such Card" || !got.Card.Foil || !got.HasQuantity || got.Quantity != 3 {
		t.Errorf("unknown id: row = %+v, want 3 foil copies of No Such Card", got)
	}

	skipWithoutDatastore(t)
	uuid, err := backend().Match(&matcher.InputCard{Name: "Island", Edition: "UNF", Variation: "236"})
	if err != nil {
		t.Fatal(err)
	}
	co, err := backend().GetUUID(uuid)
	if err != nil {
		t.Fatal(err)
	}
	for _, foil := range []bool{false, true} {
		got := scryfallEntry(backend(), co.Identifiers["scryfallId"], "Island", 1, foil, false)
		if got.MismatchError != nil {
			t.Fatalf("foil=%v: %v", foil, got.MismatchError)
		}
		matched, err := backend().GetUUID(got.CardID)
		if err != nil {
			t.Fatal(err)
		}
		if matched.SetCode != co.SetCode || matched.Number != co.Number || matched.Foil != foil {
			t.Errorf("foil=%v: matched %s %s foil=%v, want %s %s", foil, matched.SetCode, matched.Number, matched.Foil, co.SetCode, co.Number)
		}
	}
}

// A card that matches nothing is listed by its name, whether a deck names
// its printing by Scryfall id or by set and number, or a collection holds it.
func TestLoadMoxfieldNamesWhatItCannotMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/collection/abc" {
			fmt.Fprint(w, `{"totalResults":1,"data":[{"game":"paper","quantity":1,"finish":"foil",
				"card":{"scryfall_id":"00000000-0000-0000-0000-000000000000","name":"In Collection"}}]}`)
			return
		}
		fmt.Fprint(w, `{"name":"Deck","boards":{"mainboard":{"cards":{
			"a":{"quantity":2,"finish":"foil","card":{"scryfall_id":"00000000-0000-0000-0000-000000000000","name":"By Id"}},
			"b":{"quantity":1,"card":{"name":"By Printing"},"printingData":[{"quantity":1,"finish":"nonFoil","set":"zzz","cn":"1"}]}}}}}`)
	}))
	defer srv.Close()
	withInfrastructureConfig(t, "infrastructure.json")
	infrastructurePtr.Store(&infrastructure.Config{Uploader: map[string]string{"moxfield": srv.URL}})

	for _, tt := range []struct {
		link string
		want []string
	}{
		{"/decks/abc", []string{"By Id foil=true", "By Printing foil=false"}},
		{"/collection/abc", []string{"In Collection foil=true"}},
	} {
		entries, _, err := loadMoxfield(t.Context(), backend(), tt.link, 10)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, entry := range entries {
			if entry.MismatchError == nil {
				t.Errorf("%s: %+v matched, want an error", tt.link, entry)
			}
			got = append(got, fmt.Sprintf("%s foil=%v", entry.Card.Name, entry.Card.Foil))
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: unmatched rows = %q, want %q", tt.link, got, tt.want)
		}
	}
}

// A "hide above" cap stands on its own while the floor filter is off; the
// floor's amount only overrules it once that filter is switched on.
func TestUpperBound(t *testing.T) {
	tests := []struct {
		name    string
		v       float64
		floor   float64
		floorOn bool
		want    float64
	}{
		{"cap equal to an unused floor", 0.5, 0.5, false, 0.5},
		{"cap under an unused floor", 0.5, 1, false, 0.5},
		{"cap above the floor", 0.5, 0.1, true, 0.5},
		{"cap equal to the floor", 0.5, 0.5, true, 0},
		{"cap under the floor", 0.5, 1, true, 0},
		{"no cap", 0, 0.1, false, 0},
		{"negative cap", -1, 0.1, false, 0},
	}
	for _, tt := range tests {
		got := upperBound(tt.v, tt.floor, tt.floorOn)
		if got != tt.want {
			t.Errorf("%s: upperBound(%v, %v, %v) = %v, want %v", tt.name, tt.v, tt.floor, tt.floorOn, got, tt.want)
		}
	}
}

// A Moxfield link's fetch is built from its kind and id, so a sub-page
// fetches its deck, and a path whose id is not one is refused rather than
// cleaned: "..", encoded or not, would walk the GET anywhere on the proxy.
func TestMoxfieldURL(t *testing.T) {
	for _, base := range []string{"https://proxy", "https://proxy/moxfield/"} {
		for link, want := range map[string]string{
			"https://moxfield.com/decks/Kq5j7Q8cJE2XyH3xNfZ1Xg": "/decks/Kq5j7Q8cJE2XyH3xNfZ1Xg",
			"https://www.moxfield.com/decks/abc_-123/":          "/decks/abc_-123",
			"https://moxfield.com/decks/abc123?foo=bar#x":       "/decks/abc123",
			"https://moxfield.com/decks/abc123/primer":          "/decks/abc123",
			"https://moxfield.com/decks/abc123/history/":        "/decks/abc123",
			"https://moxfield.com/binders/Zz9_-a":               "/binders/Zz9_-a",
			"https://moxfield.com/collection/Zz9_-a":            "/collection/Zz9_-a",
		} {
			u, err := url.Parse(link)
			if err != nil {
				t.Fatal(err)
			}
			got, err := moxfieldURL(base, u.Path)
			if err != nil {
				t.Errorf("moxfieldURL(%q, %q): %v", base, link, err)
				continue
			}
			// What the uploader fetched for the bare deck link before ids
			// were checked
			wantURL, _ := url.Parse(base)
			wantURL.Path = path.Join(wantURL.Path, want)
			if got != wantURL.String() {
				t.Errorf("moxfieldURL(%q, %q) = %q, want %q", base, link, got, wantURL)
			}
		}
	}

	for _, link := range []string{
		"https://moxfield.com/decks/../../../../internal/x",
		"https://moxfield.com/decks/..",
		"https://moxfield.com/decks/%2e%2e/%2e%2e/internal",
		"https://moxfield.com/decks/%2E%2E",
		"https://moxfield.com/decks/a%3Fx=1",
		"https://moxfield.com/decks/",
		"https://moxfield.com/decks",
		"https://moxfield.com/internal/abc",
		"https://moxfield.com/",
		"https://moxfield.com//evil.example/decks/abc",
	} {
		u, err := url.Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := moxfieldURL("https://proxy", u.Path); err == nil {
			t.Errorf("moxfieldURL(%q) = %q, want an error", link, got)
		}
	}
}

// The sheet id goes into the Sheets API path unescaped, so it must be an id
// and nothing else: no dot segment, query or fragment.
func TestSpreadsheetID(t *testing.T) {
	for link, want := range map[string]string{
		"https://docs.google.com/spreadsheets/d/1AbC_-xyz9/edit":       "1AbC_-xyz9",
		"https://docs.google.com/spreadsheets/d/1AbC_-xyz9/edit#gid=0": "1AbC_-xyz9",
		"https://docs.google.com/spreadsheets/d/1AbC_-xyz9/":           "1AbC_-xyz9",
		"https://docs.google.com/spreadsheets/d/1AbC_-xyz9":            "1AbC_-xyz9",
		"https://docs.google.com/spreadsheets/d/1AbC_-xyz9/edit/":      "1AbC_-xyz9",
		"https://docs.google.com/spreadsheets/d/1AbC_-xyz9/view":       "1AbC_-xyz9",
		"https://docs.google.com/spreadsheets/d/1AbC_-xyz9/htmlview":   "1AbC_-xyz9",
		"https://docs.google.com/spreadsheets/d/1AbC_-xyz9/copy":       "1AbC_-xyz9",
		"https://docs.google.com/spreadsheets/u/1/d/1AbC_-xyz9/edit":   "1AbC_-xyz9",
	} {
		u, _ := url.Parse(link)
		got, err := spreadsheetID(u.Path)
		if err != nil || got != want {
			t.Errorf("spreadsheetID(%q) = %q, %v, want %q", link, got, err, want)
		}
	}
	for _, link := range []string{
		"https://docs.google.com/spreadsheets/d/../edit",
		"https://docs.google.com/spreadsheets/d/%2e%2e/edit",
		"https://docs.google.com/spreadsheets/d/x%3Ffields=y/edit",
		"https://docs.google.com/spreadsheets/d/x%23y/edit",
		"https://docs.google.com/",
	} {
		u, _ := url.Parse(link)
		if got, err := spreadsheetID(u.Path); err == nil {
			t.Errorf("spreadsheetID(%q) = %q, want an error", link, got)
		}
	}

	// A "Publish to web" link carries no id the Sheets API takes, and says so
	u, _ := url.Parse("https://docs.google.com/spreadsheets/d/e/2PACX-1vQ_abc/pubhtml")
	if got, err := spreadsheetID(u.Path); err == nil || !strings.Contains(err.Error(), "published") {
		t.Errorf("spreadsheetID(published link) = %q, %v, want an error naming published links", got, err)
	}
}

// A Sheets link is read under a cap, and no longer than the request lasts.
func TestLoadSpreadsheet(t *testing.T) {
	quietUploadLog(t)
	cell := func(value string) string { return `{"formattedValue":"` + value + `"}` }
	sheet := `{"properties":{"title":"My Cards"},"sheets":[{"properties":{"title":"Sheet1"},"data":[{"rowData":[` +
		`{"values":[` + cell("Name") + `,` + cell("Quantity") + `]},{"values":[` + cell("Counterspell") + `,` + cell("2") + `]}]}]}]}`

	for _, tt := range []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"a sheet", func(w http.ResponseWriter, r *http.Request) {
			if r.FormValue("prettyPrint") != "false" || !strings.Contains(r.FormValue("fields"), "formattedValue") {
				t.Errorf("asked with %q", r.URL.RawQuery)
			}
			w.Write([]byte(sheet))
		}, ""},
		{"past the cap", func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(sheet + strings.Repeat(" ", maxSpreadsheet)))
		}, "spreadsheet larger than"},
		{"stalled", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(sheet[:20]))
			err := http.NewResponseController(w).Flush()
			if err != nil {
				t.Error(err)
			}
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}, "context deadline exceeded"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			target, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			saved := GoogleDocsClient
			GoogleDocsClient = &http.Client{Transport: toCollectionServer{next: http.DefaultTransport, srv: target}}
			t.Cleanup(func() { GoogleDocsClient = saved })

			ctx := context.Background()
			if tt.name == "stalled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 20*time.Millisecond)
				defer cancel()
			}
			entries, name, err := loadSpreadsheet(ctx, collectionParser(), "/spreadsheets/d/abc/edit", uploadRowLimit)
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("got %v, want %q", err, tt.want)
				}
				return
			}
			if err != nil || name != "My Cards" || len(entries) != 1 || entries[0].Quantity != 2 {
				t.Errorf("got %+v of %q, %v, want one row of 2 copies of My Cards", entries, name, err)
			}
		})
	}
}

// The buylist side of Upload follows its own grant, not Upload's.
func TestCanUploadBuylist(t *testing.T) {
	withSigMode(t, true, true)
	for _, tc := range []struct {
		value string
		want  bool
	}{{"true", true}, {"false", false}, {"", false}} {
		sig := testSig(map[string]string{"Upload": "true", "UploadBuylistEnabled": tc.value})
		got := canUploadBuylist(sig)
		if got != tc.want {
			t.Errorf("UploadBuylistEnabled=%q: canUploadBuylist = %v, want %v", tc.value, got, tc.want)
		}
	}
	withSigMode(t, true, false)
	if !canUploadBuylist("") {
		t.Error("dev without signing lost the buylist side")
	}
}

// An export lifts the row cap only for a reader it runs for: one it refuses
// falls through to the priced page, which keeps the tier's cap.
func TestUploadModesExportsLiftTheCapWhereTheyRun(t *testing.T) {
	for _, field := range []string{"tcgplayer_csv", "deckbox", "download"} {
		r := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(field+"=true"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if got := readUploadModes(r, false, true).maxRows; got != MaxUploadEntries {
			t.Errorf("%s without buylist access: maxRows = %d, want %d", field, got, MaxUploadEntries)
		}
		if got := readUploadModes(r, true, true).maxRows; got != MaxUploadTotalEntries {
			t.Errorf("%s with buylist access: maxRows = %d, want %d", field, got, MaxUploadTotalEntries)
		}
	}
}

// The TCGplayer export of an upload. A row loaded at its file's market
// price, which the page posts back with an "m", keeps that price; a card's
// lines at two prices share the copies cap, as they share its row; opened
// copies are capped apart from the loose line, two products' together, as
// the Optimizer lists them.
func TestWriteTCGplayerCSV(t *testing.T) {
	b, p := decklistCSVFixture(t)
	for _, tc := range []struct {
		name                      string
		qtys, conds, prices, from []string
		maxQty                    int
		rows, copies              int
		// price, where set, is both price columns of every row.
		price string
	}{
		{"file's market price", nil, []string{"NM", "SP"}, []string{"9.99m", "9.99"}, nil, 0, 2, 2, "9.99"},
		{"lines share the cap", []string{"4", "4"}, []string{"NM", "NM"}, []string{"10", "4"}, nil, 4, 1, 4, ""},
		{"opened capped apart", []string{"4", "4", "4"}, []string{"NM", "NM", "NM"}, []string{"10", "0", "0"}, []string{"", "box", "deck"}, 4, 1, 8, ""},
	} {
		ids := slices.Repeat([]string{"FIXTUREA-1"}, len(tc.conds))
		uploadedData, err := loadHashes(ids, tc.qtys, tc.conds, tc.prices, nil, tc.from, nil)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		err = writeTCGplayerCSV(rec, b, p, uploadedData, 1, tc.maxQty)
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
			if tc.price != "" && (row[14] != tc.price || row[15] != tc.price) {
				t.Errorf("%s: %s: My Store Price %q, TCG Marketplace Price %q, want %s in both", tc.name, row[7], row[14], row[15], tc.price)
			}
		}
		if len(records)-1 != tc.rows || copies != tc.copies {
			t.Errorf("%s: got %v, want %d rows of %d copies", tc.name, records[1:], tc.rows, tc.copies)
		}
	}
}

// The optimizer's Remove from TCG CSV takes copies off at the loaded price: a
// price the page posts is in both price columns, and a card with none, or one
// that does not parse, takes the market's in TCG Marketplace Price alone.
func TestServeUploadTagTCGPrices(t *testing.T) {
	b, p := decklistCSVFixture(t)
	for _, tc := range []struct {
		name               string
		price              []string
		store, marketplace string
	}{
		{"loaded", []string{"9.99"}, "9.99", "9.99"},
		{"none loaded", []string{"0"}, "", "1.60"},
		{"not a number", []string{"x"}, "", "1.60"},
		{"no field", nil, "", "1.60"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/upload", nil)
		r.Form = url.Values{
			"TCGhashes": {"FIXTUREA-1"}, "TCGhashesQtys": {"-3"}, "TCGhashesCond": {"NM"}, "TCGhashesPrice": tc.price,
		}
		rec := httptest.NewRecorder()
		served, err := serveUploadTag(rec, r, b, p, "TCG")
		if !served || err != nil {
			t.Fatalf("%s: served %v, %v", tc.name, served, err)
		}
		records, err := csv.NewReader(rec.Body).ReadAll()
		if err != nil || len(records) != 2 {
			t.Fatalf("%s: got %v, %v, want one row", tc.name, records, err)
		}
		row := records[1]
		if row[13] != "-3" || row[14] != tc.store || row[15] != tc.marketplace {
			t.Errorf("%s: quantity %q, My Store Price %q, TCG Marketplace Price %q, want -3, %q and %q", tc.name, row[13], row[14], row[15], tc.store, tc.marketplace)
		}
	}
}

// bulkCase is a printing and the bulk row that takes it, "" for none.
type bulkCase struct {
	id   string
	want string
}

func checkBulkOffers(t *testing.T, b *matcher.Backend, cases []bulkCase) {
	t.Helper()
	rates := bulkrates.New(b)
	for _, tc := range cases {
		co, err := b.GetUUID(magic.CurrentID(b, tc.id))
		if err != nil {
			t.Errorf("%s: %v", tc.id, err)
			continue
		}
		tier, _ := rates.Offer(co)
		if tier.Name != tc.want {
			t.Errorf("%s (%s): got %q, want %q", tc.id, co, tier.Name, tc.want)
		}
	}
}

func TestBulkOffersMagic(t *testing.T) {
	t.Parallel()
	skipWithoutDatastore(t)
	checkBulkOffers(t, backend(), []bulkCase{
		// Caravan Vigil, ISD
		{"0003caab-9ff5-5d1a-bc06-976dd0457f19", "1000 Bulk Commons/Uncommons"},
		{"0003caab-9ff5-5d1a-bc06-976dd0457f19_f", "Bulk Foil Commons and Uncommons"},
		// Goblin King, 3ED
		{"0001e0d0-2dcd-5640-aadc-a84765cf5fc9", "Bulk Rare"},
		// Form of the Dragon, 9ED 187★
		{"000da741-09c0-511a-96fc-9668f310abd8", "Bulk Foil Rares"},
		// Clone Legion, TLE
		{"0004822c-c181-5564-808d-a6cc48359a1a", "Bulk Mythic Rare"},
		{"0004822c-c181-5564-808d-a6cc48359a1a_f", "Bulk Foil Mythic Rare"},
		// Sphinx of the Final Word, POGW
		{"00010d56-fe38-5e35-8aed-518019aa36a5", "Bulk Promos"},
		// Island, CM2; Swamp, BFZ full art, in foil too
		{"00102364-7540-511e-8178-04dcc5725f16", "1000 Basic Land"},
		{"00631b32-5cfa-551a-9b2d-5c1ad960f368", "Any Full Art Basic Land"},
		{"00631b32-5cfa-551a-9b2d-5c1ad960f368_f", "Any Full Art Basic Land"},
		// Commander: a foil mythic of a Commander set, or of a Commander
		// deck elsewhere, is refused; nonfoil is a Bulk Mythic
		{"0a0cba19-eaa9-5e7d-b381-3bbf5938d889", ""},                 // Wildsear, BLC
		{"0404d63b-eeee-5e67-aa59-ac82514b7cf4", "Bulk Mythic Rare"}, // Inferno Titan, BLC
		{"0c04a6ce-ddbe-58d5-ae1d-fe31b2174b22", ""},                 // Rukarumel, CMM deck
		{"0964bdbf-acd7-516e-8c89-f0a116c0da3a", ""},                 // Burakos, CLB deck
		{"1a24b2fd-0631-5e66-b50e-fa36df50588c", "Bulk Mythic Rare"}, // Primeval Bounty, CLB deck
		// Not a Commander deck's: a CMM booster foil, a Secret Lair deck's
		{"04ef11e8-3918-5332-9f7c-3dc29d972c5e_f", "Bulk Foil Mythic Rare"}, // Kozilek, CMM
		{"00a1f936-ee43-55a3-aaa2-03adeb7d8f81_f", "Bulk Foil Mythic Rare"}, // Hexdrinker, SLD
		// Timeshifted rares and mythics are refused in nonfoil, and a foil
		// keeps its foil row; TSR's modern-frame cards are not timeshifted
		{"16790491-a95d-5f99-8ae4-1f3bc0d78f4f", ""},                        // Solitude, H2R
		{"16790491-a95d-5f99-8ae4-1f3bc0d78f4f_f", "Bulk Foil Mythic Rare"}, // Solitude, H2R foil
		{"485ea57b-16d8-54ba-a84a-c86e57cc70d7", "Bulk Foil Mythic Rare"},   // The First Sliver, H1R foil
		{"00dc5683-b09e-5860-8ebb-ed9ad78bf9b0", "Bulk Rare"},               // Glittering Wish, TSR
		// A playtest card outside Mystery Booster 2 keeps its row
		{"43a4c626-e28a-58a9-a724-de287a1bd7db", "Bulk Rare"}, // Counterspell, SLD
		// Refused: memorabilia, book promo, Un-set, gold border, token,
		// Japanese, Phyrexian
		{"d15b218d-411f-5517-98b7-ff366fe7f0a6", ""},   // Shivan Dragon, CED
		{"35a44c3b-c344-5685-ba89-2e227233e94f", ""},   // Shivan Dragon, 30A
		{"4bfcac0c-4b5f-5821-a126-8dfba5d2d384", ""},   // Mana Crypt, PHPR
		{"03c64bd2-e1f9-5451-bc06-aee5f1db8612", ""},   // Hardy of Myra's Marvels, UNF
		{"180727de-6673-5851-accd-bf73832db14a", ""},   // Earl of Squirrel, PUST
		{"d9e63e68-ce49-5586-a812-9328111afd95", ""},   // Ass Whuppin', PUNH
		{"0110702e-0151-574a-af73-7259033dcc4e", ""},   // Kozilek, Compleated, MB2 playtest
		{"00460d79-3570-58b8-af87-7b89106eb48c", ""},   // Balance, PTC
		{"00093ed9-5b6b-5a88-bd12-7c3e260abf1c", ""},   // Inkling, TBRC
		{"00b8e1e4-70e7-5d35-80ae-8b5acdd9c29e", ""},   // Royal Assassin, 4BB
		{"001b516c-09a3-5776-92d3-944fee7c18e6_f", ""}, // Forest, ONE 271
	})
}

func TestBulkOffersGames(t *testing.T) {
	t.Parallel()
	for game, cases := range map[matcher.Game][]bulkCase{
		matcher.GameLorcana: {
			{"1", "1000 Bulk Commons/Uncommons"},
			{"1003_coldfoil", "Bulk Cold Foil"},
			{"1001", "Bulk Rare"},
			{"10", "Bulk Super Rare"},
			{"1005", "Bulk Legendary"},
			// The rarity's row wins over the foil's
			{"1005_coldfoil", "Bulk Legendary"},
			{"1161_holofoil", ""}, // enchanted
		},
		matcher.GameRiftbound: {
			{"ogn-001-298", "1000 Bulk Commons/Uncommons"},
			{"ogn-001-298_foil", "Bulk Foil Riftbound Card"},
			{"ogn-025-298_foil", "Bulk Rare"},
			{"ogn-037-298_foil", "Bulk Epic"},
			{"ogn-007a-298_foil", ""}, // showcase
		},
		matcher.GameOnePiece: {
			{"eb01-004_544528", "1000 Bulk Commons/Uncommons"},
			{"eb01-002_544525_foil", "Bulk Rare"},
			{"eb01-006_544530_foil", "Bulk Super Rare"},
			{"eb01-001_544523", ""}, // leader
		},
		matcher.GameYuGiOh: {
			{"108333_limited", "Bulk Holos"},
			{"200570_unlimited", ""}, // common
		},
		matcher.GamePokemon: {
			{"001-064_560311", "1,000 Bulk Commons/Uncommons"},
			{"001-064_560311_reverseholofoil", "Bulk Reverse Foil Common/Uncommon"},
			{"001-017_83542", "Bulk Rare"},
			{"001-110_83496_reverseholofoil", "Bulk Reverse Foil Rare"},
			{"001-025_250300_holofoil", "Bulk Holo Rare"},
			{"001-102_106996_1steditionholofoil", "Bulk 1st Edition"},
			{"001-005_162268", "Bulk Promos"},
			{"017_645286_reverseholofoil", "Bulk Reverse Foil Basic Energy"},
			{"017_645286", ""}, // basic energy
			// Holo Rare names these three rarities
			{"58-156_157675_holofoil", "Bulk Holo Rare"},  // Giratina Prism Star
			{"027-189_272227_holofoil", "Bulk Holo Rare"}, // Radiant Heatran
			{"141-162_542654_holofoil", "Bulk Holo Rare"}, // Awakening Drum, ACE SPEC
			{"157-162_637518", ""},                        // Prime Catcher, World Championship deck
			// Refused: Prize Pack cards and organized play's promos
			{"003-142_619138", ""},          // Ledian, rare
			{"020-159_513804_holofoil", ""}, // Radiant Charizard
			{"002-146_185033", ""},          // Dragonite, League & Championship
			{"105-109_176625", ""},          // Fighting Energy, Professor Program
			{"662992", ""},                  // No. 3 Trainer
			// Refused wherever the set: Play! Pokemon's event stamps
			{"045_583700", ""},                 // Paradise Resort, World Championships
			{"004_85934", ""},                  // Grovyle, e-League winner
			{"133_580334_reverseholofoil", ""}, // Ledian, prerelease staff
			{"023_87374", ""},                  // Metang, Stadium Challenge
			// A prerelease promo also comes in retail boxes
			{"swsh068_224361_holofoil", "Bulk Promos"}, // Snorlax
		},
	} {
		t.Run(string(game), func(t *testing.T) {
			t.Parallel()
			checkBulkOffers(t, gameDatastore(t, game).backend, cases)
		})
	}
}

// A row goes to Filtered out at its bulk rate, in any condition, when no
// store buys it or the bulk shelf pays more a copy than the best one; a
// store keeps a tie and a row the reader placed, and one the datastore
// lacks, or any with no bulk shelf, goes where it went before.
func TestUploadBulkRows(t *testing.T) {
	skipWithoutDatastore(t)
	vigil := magic.CurrentID(backend(), "0003caab-9ff5-5d1a-bc06-976dd0457f19") // common, 0.01
	vigilFoil := magic.CurrentID(backend(), "0003caab-9ff5-5d1a-bc06-976dd0457f19_f")
	goblin := magic.CurrentID(backend(), "0001e0d0-2dcd-5640-aadc-a84765cf5fc9")  // rare, 0.10
	legion := magic.CurrentID(backend(), "0004822c-c181-5564-808d-a6cc48359a1a")  // mythic, 0.25
	inferno := magic.CurrentID(backend(), "0404d63b-eeee-5e67-aa59-ac82514b7cf4") // mythic, 0.25
	entries := []UploadEntry{
		{CardID: "card", OriginalPrice: 10},
		{CardID: vigil, OriginalCondition: "HP", OriginalPrice: 0.05},
		{CardID: vigilFoil, OriginalPrice: 0.10},
		{CardID: "nothing", OriginalPrice: 1},
		{CardID: goblin, OriginalPrice: 0.50},
		{CardID: legion, OriginalPrice: 0.50},
		{CardID: inferno, OriginalPrice: 0.50},
	}
	prices := uploadPrices{
		results: map[string]map[string]*BanPrice{
			"card":  {"CK": {Regular: 5}},
			goblin:  {"CK": {Regular: 0.02}},
			legion:  {"CK": {Regular: 0.25}},
			inferno: {"CK": {Regular: 0.05}},
		},
		enabledStores: []string{"CK"},
	}
	st := uploadSettings{percMargin: 1, multiplier: 1, moves: map[string]string{vigilFoil: notBoughtMove, inferno: "CK"}}

	rows := priceUploadRows(backend(), true, st, prices, uploadIndexes{}, bulkrates.New(backend()), entries)
	for card, want := range map[string]string{"card": "CK", legion: "CK", inferno: "CK moved", goblin: ""} {
		got := strings.Join(sectionOf(rows, card), ",")
		if got != want {
			t.Errorf("%s at %q, want %q", card, got, want)
		}
	}
	bulkRows := map[string]LeftoverEntry{}
	for _, e := range rows.filteredOut.rows {
		bulkRows[e.CardID] = e
	}
	hp := bulkRows[vigil]
	if len(bulkRows) != 2 || hp.Condition != "HP" || hp.Store != "" ||
		hp.Bulk.Name != "1000 Bulk Commons/Uncommons" || hp.Price != 0.01 || hp.Spread != 20 {
		t.Errorf("filtered out %+v, want the HP Vigil at the bulk rate, 20%% of its 0.05, and Goblin King", rows.filteredOut.rows)
	}
	rare := bulkRows[goblin]
	if rare.Store != "" || rare.Bulk.Name != "Bulk Rare" || rare.Price != 0.10 {
		t.Errorf("Goblin King %+v, want Bulk Rare at 0.10 over CK's 0.02", rare)
	}
	var notBought []string
	for _, e := range rows.notBought.rows {
		notBought = append(notBought, e.CardID)
	}
	if strings.Join(notBought, ",") != vigilFoil+",nothing" {
		t.Errorf("not bought %q, want the moved foil Vigil and the unknown id", notBought)
	}

	none := priceUploadRows(backend(), true, st, prices, uploadIndexes{}, nil, entries)
	got := strings.Join(sectionOf(none, goblin), ",")
	if len(none.filteredOut.rows) != 0 || len(none.notBought.rows) != 3 || got != "CK" {
		t.Errorf("no bulk: Goblin King at %q, filtered out %+v, not bought %+v", got, none.filteredOut.rows, none.notBought.rows)
	}
}

// Priced in credit, the bulk shelf's offer is its credit, so a store whose
// credit beats it keeps a rare the shelf would take for cash; in market
// credit, a shelf with no market credit pays nothing, so a common no store
// buys stays in Not bought.
func TestUploadBulkCredit(t *testing.T) {
	skipWithoutDatastore(t)
	withConfigCopy(t)
	goblin := magic.CurrentID(backend(), "0001e0d0-2dcd-5640-aadc-a84765cf5fc9") // rare, 0.10, 0.125 in credit
	vigil := magic.CurrentID(backend(), "0003caab-9ff5-5d1a-bc06-976dd0457f19")  // common, no store
	entries := []UploadEntry{{CardID: goblin, OriginalPrice: 0.50}, {CardID: vigil, OriginalPrice: 0.05}}
	for _, tc := range []struct {
		source string
		credit float64
		market map[string]float64
		store  string
		bulk   float64
	}{
		{"", 1.5, nil, "", 0.10},                                                        // cash: CK's 0.09 loses
		{"credit", 1.5, nil, "CK", 0},                                                   // CK's 0.135 in credit wins
		{"credit", 1.2, nil, "", 0.10 * 1.25},                                           // CK's 0.108 loses to 0.125
		{"marketCredit", 1.2, map[string]float64{"CK": 1, "CSI": 0.8}, "CK", 0},         // 0.108 beats 0.10
		{"marketCredit", 1.2, map[string]float64{"CK": 0.8, "CSI": 1}, "", 0.10 * 1.25}, // 0.0864 loses
		{"marketCredit", 1.2, map[string]float64{"CK": 1}, "CK", 0},                     // the shelf pays nothing
	} {
		Config().BuylistMarketCredit = tc.market
		prices := uploadPrices{
			results:       map[string]map[string]*BanPrice{goblin: {"CK": {Regular: 0.09}}},
			credits:       map[string]float64{"CK": tc.credit},
			enabledStores: []string{"CK"},
		}
		st := uploadSettings{percMargin: 1, multiplier: 1, priceSource: tc.source}
		rows := priceUploadRows(backend(), true, st, prices, uploadIndexes{}, bulkrates.New(backend()), entries)
		got := strings.Join(sectionOf(rows, goblin), ",")
		var bulk float64
		for _, e := range rows.filteredOut.rows {
			if e.CardID == goblin {
				bulk = e.Price
			}
		}
		if got != tc.store || math.Abs(bulk-tc.bulk) > 1e-9 {
			t.Errorf("%q at %v credit, %v: at %q, bulk %v; want %q, %v", tc.source, tc.credit, tc.market, got, bulk, tc.store, tc.bulk)
		}
		var vigilNotBought bool
		for _, e := range rows.notBought.rows {
			vigilNotBought = vigilNotBought || e.CardID == vigil
		}
		if vigilNotBought != (tc.source == "marketCredit" && tc.market["CSI"] == 0) {
			t.Errorf("%q, %v: Vigil in Not bought %v", tc.source, tc.market, vigilNotBought)
		}
	}
}

// A body past MaxUploadBodySize is cut off at the limit rather than spilled
// to disk whole, and the page says why nothing loaded. It goes through
// enforceSigning, whose FormValue is the first to read the body.
func TestUploadRefusesABodyPastTheLimit(t *testing.T) {
	quietUploadLog(t)
	savedDev, savedSig := DevMode, SigCheck
	DevMode, SigCheck = true, false // render the page from disk, unsigned
	t.Cleanup(func() { DevMode, SigCheck = savedDev, savedSig })

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("cardListFile", "list.csv")
	if err != nil {
		t.Fatal(err)
	}
	part.Write([]byte("Name,Quantity\n"))
	line := []byte("Lightning Bolt,1\n")
	part.Write(bytes.Repeat(line, MaxUploadBodySize/len(line)+1))
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/upload", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	enforceSigning(testSite, http.HandlerFunc(testSite.Upload)).ServeHTTP(rec, req)

	if page := rec.Body.String(); !strings.Contains(page, "request body too large") {
		t.Error("the page does not say the upload was too large")
	}
}

// The custom buylist is the reader's own rule over a store's retail list, so
// pricing the list in store credit leaves its offers as the rule sets them,
// while every store's own buylist is scaled by its credit rate.
func TestCustomBuylistKeepsItsOffersInCredit(t *testing.T) {
	cards := closeVendors(t)
	ref := mtgban.InventoryRecord{}
	for k, card := range cards {
		ref[card] = []mtgban.InventoryEntry{{Conditions: "NM", Price: 10 + float64(k)}}
	}
	sellers := []mtgban.Seller{mtgban.NewSellerFromInventory(ref, sessionInfo("ZZA"))}
	withPrices(t, sellers, currentPrices().vendors)

	var rows strings.Builder
	for _, card := range cards {
		fmt.Fprintf(&rows, "%s\t1\t\t0\t\n", card)
	}
	for _, source := range []string{"", "credit", "marketCredit"} {
		form := url.Values{
			"mode":          {"true"},
			"stores":        {"ZZV", "ZZW"},
			"rows":          {rows.String()},
			"custombuylist": {"true"},
			"customseller":  {"ZZA"},
			"customrate":    {"0.5"},
			"pricesource":   {source},
		}
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		testSite.Upload(rec, req)
		page := rec.Body.String()

		for k, card := range cards {
			offer := regexp.MustCompile(`/go/b/CUSTOM/` + regexp.QuoteMeta(card) + `" target="_blank">\$ ([0-9.]+)</a>`)
			want := fmt.Sprintf("%.2f", (10+float64(k))*0.5)
			m := offer.FindStringSubmatch(page)
			if m == nil {
				t.Errorf("price source %q: no custom offer for %s, want $%s", source, card, want)
			} else if m[1] != want {
				t.Errorf("price source %q: custom offer for %s is $%s, want $%s", source, card, m[1], want)
			}
		}
	}
}

// On upload a rate that is not a positive finite number leaves out the
// custom buylist, as on search and arbit, and an infinite minimum price is
// ignored, hiding no offer.
func TestUploadCustomBuylistIgnoresABadSetting(t *testing.T) {
	cards := closeVendors(t)
	ref := mtgban.InventoryRecord{}
	for k, card := range cards {
		ref[card] = []mtgban.InventoryEntry{{Conditions: "NM", Price: 10 + float64(k)}}
	}
	sellers := []mtgban.Seller{mtgban.NewSellerFromInventory(ref, sessionInfo("ZZA"))}
	withPrices(t, sellers, currentPrices().vendors)

	var rows strings.Builder
	for _, card := range cards {
		fmt.Fprintf(&rows, "%s\t1\t\t0\t\n", card)
	}
	for _, tt := range []struct {
		rate, minPrice string
		factor         float64
	}{
		{"Inf", "", 0},
		{"0", "", 0},
		{"abc", "", 0},
		{"", "", 0},
		{"0.5", "Inf", 0.5},
	} {
		form := url.Values{
			"mode":           {"true"},
			"stores":         {"ZZV", "ZZW"},
			"rows":           {rows.String()},
			"custombuylist":  {"true"},
			"customseller":   {"ZZA"},
			"customrate":     {tt.rate},
			"customminprice": {tt.minPrice},
		}
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		testSite.Upload(rec, req)
		page := rec.Body.String()

		if tt.factor == 0 {
			if strings.Contains(page, "/go/b/CUSTOM/") {
				t.Errorf("rate %q: the page has a custom buylist", tt.rate)
			}
			continue
		}
		for k, card := range cards {
			offer := regexp.MustCompile(`/go/b/CUSTOM/` + regexp.QuoteMeta(card) + `" target="_blank">\$ ([^<]+)</a>`)
			want := fmt.Sprintf("%.2f", (10+float64(k))*tt.factor)
			m := offer.FindStringSubmatch(page)
			if m == nil {
				t.Errorf("rate %q, minimum %q: no custom offer for %s, want $%s", tt.rate, tt.minPrice, card, want)
			} else if m[1] != want {
				t.Errorf("rate %q, minimum %q: custom offer for %s is $%s, want $%s", tt.rate, tt.minPrice, card, m[1], want)
			}
		}
	}
}

// On upload a row's grade the reference lacks is priced off the fallback at
// the rule's rate when the request names one; without it the row has no
// offer, but off an index, whose one price is every grade's. The form speaks
// for a re-post, the cookies otherwise.
func TestUploadCustomBuylistFallback(t *testing.T) {
	const card = "FIXTUREA-1"
	withSigMode(t, true, false)
	quietUploadLog(t)
	b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Card Alpha", "1"}})
	b.UUIDs[card].OriginalReleaseDate = "2020-01-01"
	s := fixtureSite(t, b, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			card: {{Conditions: "NM", Price: 10, Quantity: 1}},
		}, sessionInfo("ZZA")),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			card: {{Conditions: "NM", Price: 4, Quantity: 1}},
		}, sessionInfo("TCGLow")),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{
			card: {{Conditions: "NM", BuyPrice: 5}},
		}, sessionInfo("ZZV")),
	})

	offer := func(form url.Values, cookies map[string]string) string {
		t.Helper()
		form.Set("mode", "true")
		form.Set("stores", "ZZV")
		form.Set("rows", card+"\t1\tSP\t0\t\n")
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for name, value := range cookies {
			req.AddCookie(&http.Cookie{Name: name, Value: value})
		}
		rec := httptest.NewRecorder()
		s.Upload(rec, req)
		if !strings.Contains(rec.Body.String(), `data-hash="`+card+`"`) {
			t.Fatalf("no row for %s", card)
		}
		m := regexp.MustCompile(`/go/b/CUSTOM/` + regexp.QuoteMeta(card) + `" target="_blank">\$ ([0-9.]+)</a>`).FindStringSubmatch(rec.Body.String())
		if m == nil {
			return ""
		}
		return m[1]
	}

	base := url.Values{"custombuylist": {"true"}, "customseller": {"ZZA"}, "customrate": {"0.5"}}
	if got := offer(base, map[string]string{"UploadCustomSinglesFallback": "TCGLow"}); got != "" {
		t.Errorf("no fallback on the form: SP offer is $%s, want none", got)
	}
	index := url.Values{"custombuylist": {"true"}, "customseller": {"TCGLow"}, "customrate": {"0.5"}}
	if got := offer(index, nil); got != "2.00" {
		t.Errorf("an index reference: SP offer is $%s, want its one price's $2.00", got)
	}
	on := url.Values{"customfallback": {"TCGLow"}}
	for k, v := range base {
		on[k] = v
	}
	if got := offer(on, nil); got != "2.00" {
		t.Errorf("fallback on: SP offer is $%s, want $2.00", got)
	}
	got := offer(url.Values{}, map[string]string{
		"UploadCustomOpts": "enabled,", "UploadCustomBuyer": "ZZA",
		"UploadCustomRate": "0.5", "UploadCustomSinglesFallback": "TCGLow",
	})
	if got != "2.00" {
		t.Errorf("fallback on by cookie: SP offer is $%s, want $2.00", got)
	}
	got = offer(url.Values{}, map[string]string{
		"UploadCustomOpts": "enabled,", "UploadCustomBuyer": "ZZA", "UploadCustomRate": "0.5",
		"UploadCustomFallback": "TCGLow",
	})
	if got != "" {
		t.Errorf("the old toggle's cookie alone: SP offer is $%s, want none", got)
	}
}

// The custom buylist's column, totals and optimizer section all say its rule,
// and no other store's does.
func TestUploadSpellsTheCustomBuylistRule(t *testing.T) {
	cards := closeVendors(t)
	ref := mtgban.InventoryRecord{}
	for _, card := range cards {
		ref[card] = []mtgban.InventoryEntry{{Conditions: "NM", Price: 10}}
	}
	withPrices(t, []mtgban.Seller{mtgban.NewSellerFromInventory(ref, sessionInfo("ZZA"))}, currentPrices().vendors)
	withConfigCopy(t)
	Config().ScraperConfig.NameOverride = map[string]string{customStore: "Custom Buylist"}

	var rows strings.Builder
	for _, card := range cards {
		fmt.Fprintf(&rows, "%s\t1\t\t0\t\n", card)
	}
	form := url.Values{
		"mode":           {"true"},
		"stores":         {"ZZV"},
		"rows":           {rows.String()},
		"custombuylist":  {"true"},
		"customseller":   {"ZZA"},
		"customrate":     {"0.5"},
		"customminprice": {"2"},
		"optimizer":      {"true"},
	}
	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)
	page := rec.Body.String()

	const title = ` title="50% of ZZA if ≥ $2.00">Custom Buylist<`
	for _, tag := range []string{`<th class="r" data-sort-method="number" data-sort-descending`, `<span class="label"`, `<span class="toc-store"`, `<h3`} {
		if !strings.Contains(page, tag+title) {
			t.Errorf("no rule on %s in the %d byte page", tag, len(page))
		}
	}
	if !strings.Contains(page, `<th class="r" data-sort-method="number" data-sort-descending data-store="ZZV" data-store-kind="singles" draggable="true">Session ZZV<`) {
		t.Error("another store's column has lost its plain header")
	}
}

// On upload each row is priced by the first custom buylist rule that
// applies, the rules after the first coming from the form's customrules,
// and the column spells every rule, one a line.
func TestUploadCustomBuylistChain(t *testing.T) {
	cards := closeVendors(t)
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[0]: {{Conditions: "NM", Price: 20}},
			cards[1]: {{Conditions: "NM", Price: 10}},
		}, sessionInfo("ZZA")),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{
			cards[0]: {{Conditions: "NM", Price: 40}},
			cards[1]: {{Conditions: "NM", Price: 8}},
		}, sessionInfo("ZZB")),
	}, currentPrices().vendors)
	withConfigCopy(t)
	Config().ScraperConfig.NameOverride = map[string]string{customStore: "Custom Buylist"}

	var rows strings.Builder
	for _, card := range cards[:3] {
		fmt.Fprintf(&rows, "%s\t1\t\t0\t\n", card)
	}
	form := url.Values{
		"mode":           {"true"},
		"stores":         {"ZZV"},
		"rows":           {rows.String()},
		"custombuylist":  {"true"},
		"customseller":   {"ZZA"},
		"customrate":     {"0.5"},
		"customminprice": {"15"},
		"customrules":    {"0.25:0:ZZB:"},
	}
	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)
	page := rec.Body.String()

	for card, want := range map[string]string{cards[0]: "10.00", cards[1]: "2.00", cards[2]: ""} {
		offer := regexp.MustCompile(`/go/b/CUSTOM/` + regexp.QuoteMeta(card) + `" target="_blank">\$ ([^<]+)</a>`)
		var got string
		m := offer.FindStringSubmatch(page)
		if m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("custom offer for %s is $%s, want $%s", card, got, want)
		}
	}
	const title = ` title="50% of ZZA if ≥ $15.00` + "\n" + `25% of ZZB">Custom Buylist<`
	if !strings.Contains(page, `<th class="r" data-sort-method="number" data-sort-descending`+title) {
		i := strings.Index(page, ">Custom Buylist<")
		t.Errorf("the column does not spell the chain: %q", page[max(0, i-120):max(0, i+20)])
	}
}

// storesOfBothKinds serves one singles store, ZZS, and one sealed one, ZZT,
// as sellers or vendors by kind, and returns a card and a product for them to
// price.
func storesOfBothKinds(t *testing.T, kind string) (card, product string) {
	t.Helper()
	keepScrapers(t)
	cards := twoCards(t)
	products := backend().GetSealedUUIDs()
	if len(products) == 0 {
		t.Skip("no datastore loaded")
	}
	card, product = cards[0], products[0]

	withSigMode(t, true, false)
	saved := affiliatesPtr.Load()
	t.Cleanup(func() { affiliatesPtr.Store(saved) })
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Upload") })
	}

	sealed := sessionInfo("ZZT")
	sealed.SealedMode = true
	_, err := Sessions.Publish(backend(), kind, sessionInfo("ZZS"), []UploadEntry{{CardID: card, OriginalPrice: 1}})
	if err != nil {
		t.Fatalf("publishing the singles store: %v", err)
	}
	_, err = Sessions.Publish(backend(), kind, sealed, []UploadEntry{{CardID: product, OriginalPrice: 1}})
	if err != nil {
		t.Fatalf("publishing the sealed store: %v", err)
	}
	return card, product
}

// uploadWithoutStores posts rows the way the results page's own form does,
// with no store list, and returns the labels on the results strips.
func uploadWithoutStores(t *testing.T, id string, cookies ...*http.Cookie) []string {
	t.Helper()
	form := url.Values{}
	form.Set("rows", id+"\t1\t\t0\t\n")
	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)

	var labels []string
	stat := regexp.MustCompile(`<div class="res-summary-stat">\s*<span class="label">([^<]*)</span>`)
	for _, m := range stat.FindAllStringSubmatch(rec.Body.String(), -1) {
		labels = append(labels, m[1])
	}
	return labels
}

// Without a store list, a request is priced against the stores the form
// would have ticked. Those come from the affiliate list, which every
// deployment shares, so it also names sealed stores and stores this game
// does not carry: a singles list prices the singles sellers alone. Once
// chosen, the defaults are a cookie (the vendors' in buylist mode), and a
// store named in it can have gone since. A gone or uncarried store is
// never a nameless column.
func TestUploadWithoutStores(t *testing.T) {
	gone := func(name, store string) *http.Cookie { return &http.Cookie{Name: name, Value: store + "|ZZGone"} }
	buylist := &http.Cookie{Name: "uploadMode", Value: "true"}
	for _, tc := range []struct {
		name       string
		kind       string
		product    bool
		affiliates []string
		cookies    []*http.Cookie
		// want is priced, absent is not.
		want, absent string
	}{
		{"singles sellers", sessionstore.Retail, false, []string{"ZZS", "ZZT", "ZZX"}, nil, "ZZS", "ZZT"},
		{"gone sealed seller", sessionstore.Retail, true, nil, []*http.Cookie{gone("enabledSealedSellers", "ZZT")}, "ZZT", ""},
		{"gone vendor", sessionstore.Buylist, false, nil, []*http.Cookie{buylist, gone("enabledVendors", "ZZS")}, "ZZS", ""},
		{"gone sealed vendor", sessionstore.Buylist, true, nil, []*http.Cookie{buylist, gone("enabledSealedVendors", "ZZT")}, "ZZT", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, product := storesOfBothKinds(t, tc.kind)
			id := card
			if tc.product {
				id = product
			}
			if tc.affiliates != nil {
				affiliatesPtr.Store(&AffiliatesConfig{List: tc.affiliates})
			}
			labels := uploadWithoutStores(t, id, tc.cookies...)
			if !slices.Contains(labels, "Session "+tc.want) {
				t.Fatalf("%s is not priced: the strip shows %q", tc.want, labels)
			}
			if tc.absent != "" && slices.Contains(labels, "Session "+tc.absent) {
				t.Errorf("%s is priced: %q", tc.absent, labels)
			}
			if slices.Contains(labels, "") {
				t.Errorf("a store is a nameless column: %q", labels)
			}
		})
	}
}

// A lone bar is a list the reader cleared: no store is priced and none is
// what gets saved back, where an empty cookie would bring the defaults back.
// A list that comes out empty because every store it named has gone was not
// cleared, so it saves an empty cookie and the defaults return.
func TestUploadWithoutStoresKeepsAClearedList(t *testing.T) {
	_, product := storesOfBothKinds(t, sessionstore.Retail)

	for _, tc := range []struct{ cookie, want string }{
		{"|", "|"},
		{"ZZGone", ""},
	} {
		form := url.Values{}
		form.Set("rows", product+"\t1\t\t0\t\n")
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "enabledSealedSellers", Value: tc.cookie})
		rec := httptest.NewRecorder()
		testSite.Upload(rec, req)

		if strings.Contains(rec.Body.String(), "Session ZZT") {
			t.Errorf("cookie %q: the sealed store is priced", tc.cookie)
		}
		saved := "unset"
		for _, cookie := range rec.Result().Cookies() {
			if cookie.Name == "enabledSealedSellers" && cookie.Path == "/upload" {
				saved = cookie.Value
			}
		}
		if saved != tc.want {
			t.Errorf("cookie %q is saved back as %q, want %q", tc.cookie, saved, tc.want)
		}
	}
}

// A list with nothing picked is saved as none only when the reader said none;
// otherwise it keeps the defaults.
func TestStoreListCookie(t *testing.T) {
	for _, tc := range []struct {
		picked   []string
		saidNone bool
		want     string
	}{
		{[]string{"CK", "SCG"}, false, "CK|SCG"},
		{nil, true, "|"},
		{nil, false, ""},
	} {
		got := storeListCookie(tc.picked, tc.saidNone)
		if got != tc.want {
			t.Errorf("storeListCookie(%q, %v) = %q, want %q", tc.picked, tc.saidNone, got, tc.want)
		}
	}
}

// The optimizer's + Add store menu offers the stores this mode could price
// against that were not picked, in the picker's order: sealed ones only for
// a list with sealed products, and none to a reader who may not change stores.
func TestFillUploadKeysAddStores(t *testing.T) {
	selected := uploadStores{
		enabledStores:       []string{"CK"},
		enabledSealedStores: []string{"CKSealed"},
		singlesSellers:      []string{"CK", "SCG", "TCGPlayer"},
		sealedSellers:       []string{"CKSealed", "TCGSealed"},
		singlesVendors:      []string{"ABUGames", "CK", "CSI"},
		sealedVendors:       []string{"CKSealed", "SZSealed"},
	}
	singles := uploadIDs{cardIDs: []string{"card"}}
	both := uploadIDs{cardIDs: []string{"card"}, sealedProductIDs: []string{"product"}}
	sealedOnly := uploadIDs{sealedProductIDs: []string{"product"}}

	tests := []struct {
		name            string
		canChange       bool
		blMode          bool
		ids             uploadIDs
		stores, sealeds []string
	}{
		{"retail singles", true, false, singles, []string{"SCG", "TCGPlayer"}, nil},
		{"retail with sealed", true, false, both, []string{"SCG", "TCGPlayer"}, []string{"TCGSealed"}},
		{"buylist with sealed", true, true, both, []string{"ABUGames", "CSI"}, []string{"SZSealed"}},
		{"sealed only", true, false, sealedOnly, nil, []string{"TCGSealed"}},
		{"cannot change stores", false, false, both, nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vars := UploadVars{CanChangeStores: tc.canChange}
			fillUploadKeys(&vars, tc.blMode, selected, tc.ids, uploadPrices{}, uploadIndexes{})
			if !slices.Equal(vars.OptAddStores, tc.stores) {
				t.Errorf("OptAddStores = %v, want %v", vars.OptAddStores, tc.stores)
			}
			if !slices.Equal(vars.OptAddSealedStores, tc.sealeds) {
				t.Errorf("OptAddSealedStores = %v, want %v", vars.OptAddSealedStores, tc.sealeds)
			}
		})
	}
}

// A list posted with its stores out of the picker's order, as a dragged
// Results column posts it, has its reload form carry that order on; one in
// the picker's order carries nothing, so a reload reads the saved stores.
func TestFillUploadKeysStoreOrder(t *testing.T) {
	both := uploadIDs{cardIDs: []string{"card"}, sealedProductIDs: []string{"product"}}
	for _, tc := range []struct {
		name            string
		canChange       bool
		stores, sealeds []string
		order, sealed   []string
	}{
		{"picker's order", true, []string{"CK", "TCGPlayer"}, []string{"CKSealed", "TCGSealed"}, nil, nil},
		{"singles moved", true, []string{"TCGPlayer", "CK"}, []string{"CKSealed", "TCGSealed"}, []string{"TCGPlayer", "CK"}, nil},
		{"sealed moved", true, []string{"CK"}, []string{"TCGSealed", "CKSealed"}, nil, []string{"TCGSealed", "CKSealed"}},
		{"cannot change stores", false, []string{"TCGPlayer", "CK"}, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected := uploadStores{
				enabledStores:       tc.stores,
				enabledSealedStores: tc.sealeds,
				singlesSellers:      []string{"CK", "SCG", "TCGPlayer"},
				sealedSellers:       []string{"CKSealed", "TCGSealed"},
			}
			vars := UploadVars{CanChangeStores: tc.canChange}
			fillUploadKeys(&vars, false, selected, both, uploadPrices{}, uploadIndexes{})
			if !slices.Equal(vars.StoreOrder, tc.order) {
				t.Errorf("StoreOrder = %v, want %v", vars.StoreOrder, tc.order)
			}
			if !slices.Equal(vars.SealedStoreOrder, tc.sealed) {
				t.Errorf("SealedStoreOrder = %v, want %v", vars.SealedStoreOrder, tc.sealed)
			}
		})
	}
}

// firstPlainCard returns a nonfoil single, out long enough for the custom
// buylist to price, to hang the price entries on.
func firstPlainCard(t *testing.T) string {
	t.Helper()
	for _, id := range backend().GetUUIDs() {
		co, err := backend().GetUUID(id)
		if err == nil && !co.Sealed && !co.Foil && !co.Etched && !customBuylistSkips(backend(), co, time.Now().Add(-customBuylistMinAge)) {
			return id
		}
	}
	t.Skip("no datastore")
	return ""
}

// An index quotes one number for a printing, filed under whatever condition
// string its source uses. Asking it for the grade a row was uploaded at finds
// nothing and blanks the column - which is why an upload carrying MP rows lost
// its TCG Low prices while the NM rows kept theirs (the "spotty" shape: an
// index filing under NM answers NM and nothing else).
func TestIndexPriceIgnoresRowCondition(t *testing.T) {
	cardID := firstPlainCard(t)

	for _, indexCond := range []mtgban.Condition{"NM", "INDEX"} {
		out := map[string]map[string]*BanPrice{}
		processEntry(backend(), currentPrices(), out, []mtgban.InventoryEntry{{Conditions: indexCond, Price: 4.20}},
			"", "", cardID, "TCGLow", false, true /* conds */, false /* shouldBaseCond: an index */)
		price := out[cardID]["TCGLow"]

		// Every grade gets the one price the index carries, including the
		// grades it files nothing under.
		for _, row := range []mtgban.Condition{"", mtgban.NM, mtgban.SP, mtgban.MP, mtgban.HP, mtgban.PO} {
			if got := getPrice(price, row); got != 4.20 {
				t.Errorf("index filing under %q, row %q: got %v, want the flat 4.20", indexCond, row, got)
			}
		}
	}
}

// A real store among the index keys does list a price per grade, so it keeps
// the row's condition: answering an MP row with the NM price would overstate
// what is actually for sale.
func TestRealStoreKeepsRowCondition(t *testing.T) {
	cardID := firstPlainCard(t)

	out := map[string]map[string]*BanPrice{}
	processEntry(backend(), currentPrices(), out, []mtgban.InventoryEntry{
		{Conditions: "NM", Price: 10.00, Quantity: 1},
		{Conditions: "SP", Price: 7.00, Quantity: 1},
	}, "", "", cardID, "TCGDirect", false, true /* conds */, true /* shouldBaseCond: a real store */)
	price := out[cardID]["TCGDirect"]

	for _, tc := range []struct {
		cond mtgban.Condition
		want float64
	}{
		{"NM", 10.00},
		{"SP", 7.00},
		{"MP", 0}, // not stocked in that grade, and that is the true answer
	} {
		if got := getPrice(price, tc.cond); got != tc.want {
			t.Errorf("store, row %q: got %v, want %v", tc.cond, got, tc.want)
		}
	}
}

// The flat price sources are every loaded index, and nothing else.
func TestFlatPriceSourcesAreTheIndexes(t *testing.T) {
	var flat, priced int
	for _, seller := range currentPrices().sellers {
		if seller == nil {
			continue
		}
		if seller.Info().MetadataOnly {
			flat++
		} else {
			priced++
		}
	}
	if flat+priced == 0 {
		t.Skip("no scrapers loaded")
	}
	t.Logf("loaded scrapers: %d flat (index), %d with per-grade prices", flat, priced)
}

// The printing picker offers only the printings the page has details for,
// so every alias a row lists has to be in the map, including the aliases of
// a row whose own card an earlier row already listed as an alias.
func TestUploadMetadataHasEveryOfferedPrinting(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := backend().GetUUIDs()[:3]
	rows := []UploadEntry{
		{CardID: uuids[0], PossibleAliases: []string{uuids[0], uuids[1]}},
		{CardID: uuids[1], PossibleAliases: []string{uuids[1], uuids[2]}},
	}

	metadata := uploadMetadata(backend(), currentPrices(), uploadSettings{}, rows)
	for _, id := range uuids {
		if _, ok := metadata[id]; !ok {
			t.Errorf("no details for %s, which a row offers", id)
		}
	}
}

// twoCards returns a pair of plain singles to build a list out of, so the
// tests name no uuid of their own.
func twoCards(t *testing.T) []string {
	t.Helper()
	uuids := backend().GetUUIDs()
	if len(uuids) < 2 {
		t.Skip("no datastore loaded")
	}
	return []string{uuids[0], uuids[1]}
}

// End to end: the rows the page posts back come out priced on the other side,
// with no file, no paste and no link involved - the list never left.
func TestModeSwitchPricesTheSameRowsTheOtherWay(t *testing.T) {
	cards := twoCards(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Upload")
	}

	var packed strings.Builder
	for _, card := range cards {
		fmt.Fprintf(&packed, "%s\t1\t\t0\t\n", card)
	}

	form := url.Values{}
	form.Set("mode", "true")
	form.Set("rows", packed.String())

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)

	out := rec.Body.String()
	if !strings.Contains(out, "Buylist mode") {
		t.Error("the list came back on the side it was already on")
	}
	if !strings.Contains(out, "Switch to Retail") {
		t.Error("the page back does not offer the way back")
	}
	for _, card := range cards {
		if !strings.Contains(out, card) {
			t.Errorf("%s did not survive the switch", card)
		}
	}
}

// A buylist run told to ignore conditions still posts each row back with the
// condition it came with: retail prices them, and copies of one card that
// differ only by condition must not come back merged into one row.
func TestModeSwitchKeepsIgnoredConditions(t *testing.T) {
	cards := twoCards(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Upload")
	}

	form := url.Values{}
	form.Set("mode", "true")
	form.Set("nocond", "on")
	form.Set("rows", cards[0]+"\t1\tNM\t2\t\n"+cards[0]+"\t2\tMP\t1\t\n")

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)

	out := rec.Body.String()
	if !strings.Contains(out, "Buylist mode") {
		t.Fatal("the request did not come back as a page of buylist results")
	}
	for _, cond := range []string{"NM", "MP"} {
		if !strings.Contains(out, `data-cond="`+cond+`"`) {
			t.Errorf("the %s row lost its condition, so the switch would post it back blank", cond)
		}
	}
}

// A list that was opened stays opened across the switch. The rows the page
// posts back are the cards, each naming the box it came out of, so the other
// side is priced against the same sections rather than a flat list - and
// nothing is opened a second time.
func TestModeSwitchKeepsAnOpenedListOpen(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, _ := sealedProducts(t)
	if sealed == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Upload")
	}

	var packed strings.Builder
	unpacked, _ := unpackSealed(backend(), []UploadEntry{{CardID: sealed, Quantity: 1, HasQuantity: true}})
	for _, entry := range unpacked {
		if entry.Unpacked {
			continue
		}
		fmt.Fprintf(&packed, "%s\t%d\t\t0\t%s\t%s\t%d\n", entry.CardID, entry.Quantity,
			entry.Notes, entry.UnpackedFrom, entry.UnpackedQuantity)
	}

	form := url.Values{}
	form.Set("mode", "true")
	form.Set("rows", packed.String())

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)

	out := rec.Body.String()
	if !strings.Contains(out, "Buylist mode") {
		t.Error("the opened list came back on the side it was already on")
	}
	if !strings.Contains(out, "ures-block-unpacked") {
		t.Error("the switch flattened the sections the unpack built")
	}
	if !strings.Contains(out, mustCard(t, sealed).Name) {
		t.Error("the rebuilt section is not headed by the product")
	}
}

// The button is a shortcut through the page, not around the grant: the same
// request from a reader without it is priced retail, as every other route to
// buylist mode is.
func TestModeSwitchCannotBuyTheGrant(t *testing.T) {
	cards := twoCards(t)
	// Signature checks on with no signature to read: the grants are all off,
	// which is what a reader without them looks like to the handler.
	withSigMode(t, true, true)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Upload")
	}

	form := url.Values{}
	form.Set("mode", "true")
	form.Set("rows", cards[0]+"\t1\t\t0\t\n")

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)

	out := rec.Body.String()
	if strings.Contains(out, "Buylist mode") {
		t.Error("a forged mode field priced the list against buylists")
	}
	if !strings.Contains(out, "Retail mode") {
		t.Fatal("the request did not come back as a page of results at all")
	}
	if !strings.Contains(out, "res-mode-upsell") {
		t.Error("the page offers no way to get what it just refused")
	}
}

// moveRows prices the uploaded rows at CK for 5 and SCG for 4 a copy, best
// offer only, with the moves and filters st sets.
func moveRows(t *testing.T, entries []UploadEntry, st uploadSettings) uploadRows {
	t.Helper()
	prices := uploadPrices{
		results: map[string]map[string]*BanPrice{
			"card":  {"CK": {Regular: 5}, "SCG": {Regular: 4}},
			"other": {"CK": {Regular: 5}, "SCG": {Regular: 4}},
		},
		enabledStores: []string{"CK", "SCG", "ABU"},
	}
	st.percMargin = 1
	st.multiplier = 1
	return priceUploadRows(backend(), true, st, prices, uploadIndexes{}, nil, entries)
}

// A buylist's limit holds for a card's conditions together where they share an
// offer. The copies past it go to the next best store with room, past the bulk
// shelf when it pays less, and to Not bought or Filtered out when none takes
// them; a row the reader moved stays whole. CK pays 5 for NM and 4 for SP, SCG
// 3 for either.
func TestOptimizerHoldsBuyLimit(t *testing.T) {
	lines := []UploadEntry{
		{CardID: "card", OriginalCondition: mtgban.NM, OriginalPrice: 10, Quantity: 6, HasQuantity: true},
		{CardID: "card", OriginalCondition: mtgban.SP, OriginalPrice: 10, Quantity: 4, HasQuantity: true},
	}
	opened := []UploadEntry{
		{CardID: "card", OriginalCondition: mtgban.NM, Quantity: 3, HasQuantity: true, UnpackedFrom: "deck1"},
		{CardID: "card", OriginalCondition: mtgban.NM, Quantity: 3, HasQuantity: true, UnpackedFrom: "deck2"},
	}
	fours := []UploadEntry{
		{CardID: "card", OriginalCondition: mtgban.NM, Quantity: 4, HasQuantity: true, UnpackedFrom: "deck1"},
		{CardID: "card", OriginalCondition: mtgban.NM, Quantity: 4, HasQuantity: true, UnpackedFrom: "deck2"},
	}
	toCK := map[string]string{"cardNM": "CK"}
	for _, tc := range []struct {
		name     string
		entries  []UploadEntry
		st       uploadSettings
		ck, scg  int
		spID     string
		want     string
		total    float64
		ckTotal  float64
		scgTotal float64
	}{
		{"none stated", lines, uploadSettings{}, 0, 0, "77", "CK NM 6/6, CK SP 4/4", 46, 46, 0},
		{"shared", lines, uploadSettings{}, 8, 0, "77", "CK NM 6/6, CK SP 2/4, SCG SP 2/4", 44, 38, 6},
		{"one row past it", lines, uploadSettings{}, 5, 0, "77", "CK NM 5/6, SCG NM 1/6, SCG SP 4/4", 40, 25, 15},
		{"an offer each", lines, uploadSettings{}, 5, 0, "78", "CK NM 5/6, CK SP 4/4, SCG NM 1/6", 44, 41, 3},
		{"no store with room", lines, uploadSettings{}, 5, 2, "77", "CK NM 5/6, SCG NM 1/6, SCG SP 1/4, not bought SP 3/4", 31, 25, 6},
		{"next store filtered", lines, uploadSettings{skipLowValueAbs: true, minLowVal: 3.5}, 8, 0, "77", "CK NM 6/6, CK SP 2/4, filtered SP 2/4", 38, 38, 0},
		{"moved", lines, uploadSettings{moves: toCK}, 5, 0, "77", "CK NM 6/6, SCG SP 4/4", 37, 25, 12},
		// SCG is within the margin of CK, so it lists every copy too
		{"within the margin", lines[:1], uploadSettings{percMargin: 0.5}, 4, 0, "77", "CK NM 4/6, SCG NM 6/6", 26, 20, 18},
		{"opened copies", opened, uploadSettings{maxQty: 5}, 2, 0, "77", "CK NM 2, SCG NM 3", 19, 10, 9},
		{"opened cap below the limit", fours, uploadSettings{maxQty: 5}, 6, 0, "77", "CK NM 5", 25, 25, 0},
		{"opened cap past the limit", fours, uploadSettings{maxQty: 5}, 4, 0, "77", "CK NM 4, SCG NM 1", 23, 20, 3},
	} {
		prices := uploadPrices{
			results: map[string]map[string]*BanPrice{"card": {
				"CK":  {Regular: 5, Cond: "NM", Conditions: &BanConditions{NM: 5, SP: 4}},
				"SCG": {Regular: 3, Cond: "NM", Conditions: &BanConditions{NM: 3, SP: 3}},
			}},
			buylists: map[string]mtgban.BuylistRecord{
				"CK": {"card": {
					{Conditions: mtgban.NM, Quantity: tc.ck, InstanceID: "77"},
					{Conditions: mtgban.SP, Quantity: tc.ck, InstanceID: tc.spID},
				}},
				"SCG": {"card": {
					{Conditions: mtgban.NM, Quantity: tc.scg, InstanceID: "9"},
					{Conditions: mtgban.SP, Quantity: tc.scg, InstanceID: "9"},
				}},
			},
			enabledStores: []string{"CK", "SCG"},
		}
		tc.st.percMargin = cmp.Or(tc.st.percMargin, 1)
		tc.st.multiplier = 1
		rows := priceUploadRows(backend(), true, tc.st, prices, uploadIndexes{}, nil, tc.entries)

		var got []string
		list := func(where string, cond mtgban.Condition, qty, line int) {
			entry := fmt.Sprintf("%s %s %d", where, cond, qty)
			if line > 0 {
				entry += fmt.Sprintf("/%d", line)
			}
			got = append(got, entry)
		}
		for _, store := range prices.enabledStores {
			for _, e := range rows.optimizedResults[store] {
				list(store, e.Condition, e.Quantity, e.LineQty)
				if e.PastLimit != (store == "SCG" && tc.st.percMargin == 1) {
					t.Errorf("%s: past a limit %v at %s", tc.name, e.PastLimit, store)
				}
			}
		}
		for _, e := range rows.notBought.rows {
			list("not bought", e.Condition, e.Quantity, e.LineQty)
		}
		for _, e := range rows.filteredOut.rows {
			list("filtered", e.Condition, e.Quantity, e.LineQty)
		}
		if strings.Join(got, ", ") != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, strings.Join(got, ", "), tc.want)
		}
		if rows.highestTotal != tc.total || rows.optimizedTotals["CK"] != tc.ckTotal || rows.optimizedTotals["SCG"] != tc.scgTotal {
			t.Errorf("%s: highest %v, totals %v, want %v, CK %v and SCG %v", tc.name, rows.highestTotal, rows.optimizedTotals, tc.total, tc.ckTotal, tc.scgTotal)
		}
		if tc.name == "opened copies" && (rows.tallies["deck1"].Highest != 13 || rows.tallies["deck2"].Highest != 9) {
			t.Errorf("sections count %v and %v, want 13 and 9", rows.tallies["deck1"].Highest, rows.tallies["deck2"].Highest)
		}
	}
}

// A row with no condition takes its limit from the first priced entry, which
// priced it, whether or not the store lists NM.
func TestBuyLimitWithoutCondition(t *testing.T) {
	prices := uploadPrices{buylists: map[string]mtgban.BuylistRecord{"CK": {"card": {
		{Conditions: mtgban.NM, Quantity: 9, InstanceID: "unpriced"},
		{Conditions: mtgban.SP, BuyPrice: 4, Quantity: 3, InstanceID: "priced"},
	}}}}
	for _, tc := range []struct {
		card  string
		limit int
		id    string
	}{{"card", 3, "priced"}, {"absent", 0, ""}} {
		limit, id := prices.buyLimit("CK", tc.card, "")
		if limit != tc.limit || id != tc.id {
			t.Errorf("%s: limit %d of offer %q, want %d of %q", tc.card, limit, id, tc.limit, tc.id)
		}
	}
}

// sectionOf lists the stores each card is filed under, whether it was moved
// there, and the stores it is kept from, "-" for Not bought where some are.
func sectionOf(rows uploadRows, card string) []string {
	var out []string
	for _, store := range []string{"CK", "SCG", "ABU"} {
		for _, entry := range rows.optimizedResults[store] {
			if entry.CardID != card {
				continue
			}
			line := store
			if entry.Moved {
				line += " moved"
			}
			if entry.Excluded != "" {
				line += " not " + entry.Excluded
			}
			out = append(out, line)
		}
	}
	for _, entry := range rows.notBought.rows {
		if entry.CardID == card && entry.Excluded != "" {
			out = append(out, "- not "+entry.Excluded)
		}
	}
	return out
}

// A move puts the card at the reader's store alone, past the margin and
// each of the value and spread filters, and leaves the other cards where
// the optimizer put them; a move to a store with no offer for the card is
// no move. An excluded store is passed over for the next best, and a card
// excluded from every store is not bought, unless moved. Both cards were
// loaded at 10, so SCG's 4 is a 40% spread.
func TestOptimizerHonoursMoves(t *testing.T) {
	toSCG := map[string]string{"card": "SCG"}
	for _, tc := range []struct {
		name  string
		st    uploadSettings
		card  []string
		other []string
	}{
		{"no move", uploadSettings{}, []string{"CK"}, []string{"CK"}},
		{"to a lower offer", uploadSettings{moves: toSCG}, []string{"SCG moved"}, []string{"CK"}},
		{"past the low-value filter", uploadSettings{moves: toSCG, skipLowValueAbs: true, minLowVal: 4.5}, []string{"SCG moved"}, []string{"CK"}},
		{"past the high-value filter", uploadSettings{moves: toSCG, skipHighValueAbs: true, maxHighVal: 3}, []string{"SCG moved"}, nil},
		{"past the low-spread filter", uploadSettings{moves: toSCG, skipLowValue: true, percSpread: 45}, []string{"SCG moved"}, []string{"CK"}},
		{"past the high-spread filter", uploadSettings{moves: toSCG, skipHighValue: true, percSpreadMax: 30}, []string{"SCG moved"}, nil},
		{"to its best offer", uploadSettings{moves: map[string]string{"card": "CK"}}, []string{"CK moved"}, []string{"CK"}},
		{"to a store with no offer", uploadSettings{moves: map[string]string{"card": "ABU"}}, []string{"CK"}, []string{"CK"}},
		{"to a store not priced", uploadSettings{moves: map[string]string{"card": "ZZZ"}}, []string{"CK"}, []string{"CK"}},
		{"excluded from its best offer", uploadSettings{excluded: map[string][]string{"card": {"CK"}}}, []string{"SCG not CK"}, []string{"CK"}},
		{"excluded from every store", uploadSettings{excluded: map[string][]string{"card": {"SCG", "CK"}}}, []string{"- not CK,SCG"}, []string{"CK"}},
		{"excluded from a line it does not have", uploadSettings{excluded: map[string][]string{"card\t4": {"CK"}}}, []string{"CK"}, []string{"CK"}},
		{"excluded from its line's price", uploadSettings{excluded: map[string][]string{"card\t10": {"CK"}}}, []string{"SCG not CK"}, []string{"CK"}},
		{"moved to a store it is excluded from", uploadSettings{moves: toSCG, excluded: map[string][]string{"card": {"SCG"}}}, []string{"SCG moved not SCG"}, []string{"CK"}},
	} {
		entries := []UploadEntry{{CardID: "card", OriginalPrice: 10}, {CardID: "other", OriginalPrice: 10}}
		rows := moveRows(t, entries, tc.st)
		card, other := sectionOf(rows, "card"), sectionOf(rows, "other")
		if strings.Join(card, ",") != strings.Join(tc.card, ",") || strings.Join(other, ",") != strings.Join(tc.other, ",") {
			t.Errorf("%s: card at %q, other at %q, want %q and %q", tc.name, card, other, tc.card, tc.other)
		}
	}
}

// The highest total counts a moved card at the store it was moved to, and
// two uploaded rows of the same card and condition move together.
func TestOptimizerMovesEveryRowOfTheCard(t *testing.T) {
	rows := moveRows(t, []UploadEntry{{CardID: "card"}, {CardID: "card"}, {CardID: "other"}}, uploadSettings{moves: map[string]string{"card": "SCG"}})
	if got := sectionOf(rows, "card"); strings.Join(got, ",") != "SCG moved,SCG moved" {
		t.Errorf("card at %q, want both rows moved to SCG", got)
	}
	if rows.highestTotal != 4+4+5 {
		t.Errorf("highest total %v, want 13", rows.highestTotal)
	}
	if rows.optimizedTotals["SCG"] != 8 || rows.optimizedTotals["CK"] != 5 {
		t.Errorf("totals %v, want SCG 8 and CK 5", rows.optimizedTotals)
	}
}

// A card's lines at two prices move apart, each by the price its move
// names; a move naming no price, from an older page, moves every line.
func TestOptimizerMovesALineByItsPrice(t *testing.T) {
	entries := []UploadEntry{{CardID: "card", OriginalPrice: 10}, {CardID: "card", OriginalPrice: 4, PriceIsMarket: true}}
	for _, tc := range []struct {
		moves map[string]string
		want  string
	}{
		{map[string]string{"card\t4m": "SCG"}, "CK 10,SCG 4 moved"},
		{map[string]string{"card\t10": "SCG"}, "CK 4,SCG 10 moved"},
		{map[string]string{"card\t4": "SCG"}, "CK 10,CK 4"},
		{map[string]string{"card": "SCG"}, "SCG 10 moved,SCG 4 moved"},
		{map[string]string{"card\t4m": notBoughtMove}, "CK 10,- 4m moved"},
	} {
		rows := moveRows(t, entries, uploadSettings{moves: tc.moves})
		var got []string
		for _, store := range []string{"CK", "SCG"} {
			for _, entry := range rows.optimizedResults[store] {
				line := fmt.Sprintf("%s %v", store, entry.LoadedPrice)
				if entry.Moved {
					line += " moved"
				}
				got = append(got, line)
			}
		}
		// A line in Not bought carries its price for the page's next move
		for _, entry := range rows.notBought.rows {
			line := fmt.Sprintf("- %v", entry.LoadedPrice)
			if entry.LoadedIsMarket {
				line += "m"
			}
			if entry.Moved {
				line += " moved"
			}
			got = append(got, line)
		}
		if strings.Join(got, ",") != tc.want {
			t.Errorf("moves %v: lines at %q, want %s", tc.moves, got, tc.want)
		}
	}
}

// Moves come only from a results page pricing its own rows, in the mode
// they were made in; a line short of a card or a store is skipped. With
// conditions ignored no row holds one, so a move is read without the
// condition its row showed, and a card moved to two stores has no move.
func TestReadOptMoves(t *testing.T) {
	const moves = "buylist\r\ncard\tNM\tSCG\r\nother\t\tCK\r\nbad line\r\n\tNM\tCK\r\nnostore\tNM\t\r\n"
	both := map[string]string{"cardNM": "SCG", "other": "CK"}
	for _, tc := range []struct {
		name        string
		list        string
		rows        string
		moves       string
		blMode      bool
		ignoreConds bool
		want        map[string]string
	}{
		{"buylist", "rows", "card\t1", moves, true, false, both},
		{"switched to retail", "rows", "card\t1", moves, false, false, nil},
		{"a list that is not the page's", "rows", "", moves, true, false, nil},
		{"a backpack's send", "hashes", "card", "retail\ncard\tNM\tABU", false, false, map[string]string{"cardNM": "ABU"}},
		{"retail", "rows", "card\t1", "retail\ncard\t\tCK", false, false, map[string]string{"card": "CK"}},
		{"a line's price", "rows", "card\t1", "retail\ncard\tNM\tSCG\t4\ncard\tNM\tCK\t10m", false, false, map[string]string{"cardNM\t4": "SCG", "cardNM\t10m": "CK"}},
		{"an exclusion", "rows", "card\t1", "retail\ncard\tNM\t!CK\nother\t\tSCG", false, false, map[string]string{"other": "SCG"}},
		{"no moves", "rows", "card\t1", "", true, false, nil},
		{
			"conditions ignored", "rows", "card\t1", "retail\ncard\tSP\tSCG\ncard\tMP\tSCG\nother\t\tCK\nsplit\tSP\tSCG\nsplit\tMP\tCK\nsplit\tHP\tCK", false, true,
			map[string]string{"card": "SCG", "other": "CK", "split": ""},
		},
	} {
		form := url.Values{tc.list: {tc.rows}, "opt_moves": {tc.moves}}
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		got := readOptMoves(req, tc.blMode, tc.ignoreConds)
		if !maps.Equal(got, tc.want) {
			t.Errorf("%s: read %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Exclusions ride among the moves, "!" before the store, in the mode they
// were made in, each store once a line, a line's price keeping it apart;
// with conditions ignored they gather under the card.
func TestReadOptExcluded(t *testing.T) {
	for _, tc := range []struct {
		name        string
		moves       string
		blMode      bool
		ignoreConds bool
		want        map[string][]string
	}{
		{"buylist", "buylist\ncard\tNM\t!CK\ncard\tNM\t!SCG\ncard\tNM\t!CK\nother\t\tCK", true, false, map[string][]string{"cardNM": {"CK", "SCG"}}},
		{"switched to retail", "buylist\ncard\tNM\t!CK", false, false, nil},
		{"a line's price", "retail\ncard\tNM\t!CK\t4\ncard\tNM\t!SCG", false, false, map[string][]string{"cardNM\t4": {"CK"}, "cardNM": {"SCG"}}},
		{"no store", "retail\ncard\tNM\t!", false, false, nil},
		{"conditions ignored", "retail\ncard\tSP\t!CK\ncard\tMP\t!SCG", false, true, map[string][]string{"card": {"CK", "SCG"}}},
	} {
		form := url.Values{"rows": {"card\t1"}, "opt_moves": {tc.moves}}
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		got := readOptExcluded(req, tc.blMode, tc.ignoreConds)
		if !maps.EqualFunc(got, tc.want, slices.Equal) {
			t.Errorf("%s: read %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A row's Move to list is the page's other stores that offer for it, best
// first in the page's direction, each once; a price under no store of the
// page's, an index's, is not one.
func TestMoveOptions(t *testing.T) {
	stores := []string{"CK", "SCG", "ABU", "CSI", "SCG"}
	prices := map[string]float64{"CK": 5, "SCG": 4, "ABU": 6, "CSI": 4, "TCGLow": 9}
	if got := moveOptions(stores, "CK", prices, true); got != "ABU:6.00,SCG:4.00,CSI:4.00" {
		t.Errorf("buylist: %q", got)
	}
	if got := moveOptions(stores, "CK", prices, false); got != "SCG:4.00,CSI:4.00,ABU:6.00" {
		t.Errorf("retail: %q", got)
	}
	if got := moveOptions([]string{"CK", "SCG"}, "CK", map[string]float64{"CK": 5}, true); got != "" {
		t.Errorf("no other offer: %q", got)
	}
}

// A row's move button turns green when one of its other stores pays as
// much or more, or asks as little or less, to the cent; an index's price
// is no store's.
func TestMoveNoLoss(t *testing.T) {
	stores := []string{"CK", "SCG", "ABU", "CSI"}
	prices := map[string]float64{"CK": 5, "SCG": 4, "ABU": 6, "CSI": 4, "TCGLow": 9}
	for _, tc := range []struct {
		from   string
		prices map[string]float64
		bl     bool
		want   bool
	}{
		{"CK", prices, true, true},
		{"ABU", prices, true, false},
		{"SCG", prices, true, true},
		{"CK", prices, false, true},
		{"SCG", prices, false, true},
		{"CK", map[string]float64{"CK": 5.004, "SCG": 5}, true, true},
		{"CK", map[string]float64{"CK": 5, "SCG": 4.99}, true, false},
		{"CK", map[string]float64{"CK": 5}, true, false},
	} {
		if got := moveNoLoss(stores, tc.from, tc.prices, tc.bl); got != tc.want {
			t.Errorf("from %s in %v, buylist %v: %v, want %v", tc.from, tc.prices, tc.bl, got, tc.want)
		}
	}
}

// On a buylist a card moved to Not bought leaves every store's list and the
// highest total, past its offers, and lists there with the stores it can
// go back to and the grade a share sends; at retail, which has no such
// section, the move is ignored.
func TestOptimizerMovesToNotBought(t *testing.T) {
	st := uploadSettings{moves: map[string]string{"card": notBoughtMove}}
	entries := []UploadEntry{{CardID: "card", OriginalPrice: 10, IgnoredCondition: mtgban.SP}, {CardID: "other", OriginalPrice: 10}}
	rows := moveRows(t, entries, st)
	if got := sectionOf(rows, "card"); got != nil {
		t.Errorf("card at %q, want no store", got)
	}
	if got := sectionOf(rows, "other"); strings.Join(got, ",") != "CK" {
		t.Errorf("other at %q, want CK", got)
	}
	if rows.highestTotal != 5 {
		t.Errorf("highest total %v, want 5", rows.highestTotal)
	}
	notBought := rows.notBought.rows
	if len(notBought) != 1 || notBought[0].CardID != "card" || !notBought[0].Moved || notBought[0].Store != "" || notBought[0].LoadedCondition != mtgban.SP {
		t.Errorf("not bought %+v, want card alone, moved, with no store, loaded in SP", notBought)
	}
	if len(rows.filteredOut.rows) != 0 {
		t.Errorf("filtered out %+v, want none", rows.filteredOut.rows)
	}

	v := UploadVars{IsBuylist: true, NotBought: notBought, ResultPrices: rows.resultPrices}
	v.fillCarts(nil, []string{"CK", "SCG", "ABU"})
	if v.NotBought[0].MoveTo != "CK:5.00,SCG:4.00" {
		t.Errorf("move to %q, want CK and SCG", v.NotBought[0].MoveTo)
	}

	prices := uploadPrices{
		results:       map[string]map[string]*BanPrice{"card": {"CK": {Regular: 5}}},
		enabledStores: []string{"CK"},
	}
	retail := priceUploadRows(backend(), false, uploadSettings{moves: st.moves, percMargin: 1, multiplier: 1}, prices, uploadIndexes{}, nil, entries[:1])
	if got := sectionOf(retail, "card"); strings.Join(got, ",") != "CK" {
		t.Errorf("retail: card at %q, want CK", got)
	}
}

// A card moved to Not bought goes to no store, so it adds to no store's
// share of the list: CK's sole offer on it would win the tie on "tied" for
// CK, where SCG's sole offer on "scg" wins it without.
func TestNotBoughtMoveTipsNoTie(t *testing.T) {
	prices := uploadPrices{
		results: map[string]map[string]*BanPrice{
			"moved": {"CK": {Regular: 5}},
			"tied":  {"CK": {Regular: 3}, "SCG": {Regular: 3}},
			"scg":   {"SCG": {Regular: 2}},
		},
		enabledStores: []string{"CK", "SCG"},
	}
	entries := []UploadEntry{{CardID: "moved"}, {CardID: "tied"}, {CardID: "scg"}}
	for _, tc := range []struct {
		moves map[string]string
		want  string
	}{
		{nil, "CK"},
		{map[string]string{"moved": notBoughtMove}, "SCG"},
	} {
		st := uploadSettings{moves: tc.moves, percMargin: 1, multiplier: 1, tiebreak: uploadtie.Consolidate}
		rows := priceUploadRows(backend(), true, st, prices, uploadIndexes{}, nil, entries)
		if got := sectionOf(rows, "tied"); strings.Join(got, ",") != tc.want {
			t.Errorf("moves %v: tied at %q, want %s", tc.moves, got, tc.want)
		}
	}
}

// A card's lines at two prices share the copies cap: the later line adds
// only what the earlier one left, and nothing past it.
func TestOptimizerCapsACardsLinesTogether(t *testing.T) {
	entries := []UploadEntry{
		{CardID: "card", Quantity: 3, HasQuantity: true, OriginalPrice: 1},
		{CardID: "card", Quantity: 3, HasQuantity: true, OriginalPrice: 2},
		{CardID: "card", Quantity: 3, HasQuantity: true, OriginalPrice: 3},
	}
	rows := moveRows(t, entries, uploadSettings{maxQty: 4})
	var got []string
	for _, entry := range rows.optimizedResults["CK"] {
		got = append(got, fmt.Sprintf("%v x%d", entry.LoadedPrice, entry.Quantity))
	}
	if !slices.Equal(got, []string{"1 x3", "2 x1"}) {
		t.Errorf("CK lists %q, want the $1 line's 3 and the $2 line's 1", got)
	}
	if rows.optimizedQtys["CK"] != 4 {
		t.Errorf("CK counts %d copies, want the cap's 4", rows.optimizedQtys["CK"])
	}
}

// closeVendors serves two vendors buying the same five cards within 10% of
// each other, ZZW paying 50 cents more for each, and returns the cards.
func closeVendors(t *testing.T) []string {
	t.Helper()
	keepScrapers(t)
	cards := backend().GetUUIDs()
	if len(cards) < 5 {
		t.Skip("no datastore loaded")
	}
	cards = cards[:5]

	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Upload") })
	}

	v, w := mtgban.BuylistRecord{}, mtgban.BuylistRecord{}
	for k, card := range cards {
		v[card] = []mtgban.BuylistEntry{{Conditions: "NM", BuyPrice: 5 + float64(k)}}
		w[card] = []mtgban.BuylistEntry{{Conditions: "NM", BuyPrice: 5.5 + float64(k)}}
	}
	vendors := []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(v, sessionInfo("ZZV")),
		mtgban.NewVendorFromBuylist(w, sessionInfo("ZZW")),
	}
	withPrices(t, currentPrices().sellers, vendors)
	return cards
}

// optimizeBuylist sells cards to ZZV and ZZW with a 10% margin and returns
// the page.
func optimizeBuylist(t *testing.T, cards []string) string {
	t.Helper()
	form := url.Values{}
	form.Set("mode", "true")
	form["stores"] = []string{"ZZV", "ZZW"}
	form.Set("minmargin", "true")
	form.Set("margin", "10")
	form.Set("lowval", "")
	form.Set("lowvalabs", "")
	var rows strings.Builder
	for _, card := range cards {
		fmt.Fprintf(&rows, "%s\t1\t\t0\t\n", card)
	}
	form.Set("rows", rows.String())

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)
	return rec.Body.String()
}

var optimizedMaximum = regexp.MustCompile(`theoretical maximum of <strong>\$ ([0-9.]+)</strong>`)

// Each card's best offer is the higher one wherever the other falls within
// the margin, and the same list makes the same page every time it is sent.
func TestUploadOptimizerIgnoresStoreOrder(t *testing.T) {
	cards := closeVendors(t)

	first := optimizeBuylist(t, cards)
	m := optimizedMaximum.FindStringSubmatch(first)
	if m == nil {
		t.Fatal("the page shows no optimized maximum")
	}
	if m[1] != "37.50" {
		t.Errorf("the maximum is $%s, want $37.50, ZZW's offer for every card", m[1])
	}
	for range 20 {
		page := optimizeBuylist(t, cards)
		if page != first {
			t.Fatalf("the same upload made another page: maximum $%s, then %q",
				m[1], optimizedMaximum.FindStringSubmatch(page))
		}
	}
}

// A store's place among the offers is decided by its price, and by its
// shorthand only between equal prices.
func TestBestOffers(t *testing.T) {
	for _, tc := range []struct {
		name       string
		offers     map[string]float64
		blMode     bool
		percMargin float64
		want       []string
	}{
		{"buylist keeps those within the margin of the highest", map[string]float64{"A": 5, "B": 5.4, "C": 5.9}, true, 0.9, []string{"C", "B"}},
		{"buylist without a margin keeps the highest", map[string]float64{"A": 5, "B": 5.4, "C": 5.9}, true, 1, []string{"C"}},
		{"a tie within the margin keeps both", map[string]float64{"B": 5, "A": 5}, true, 0.9, []string{"A", "B"}},
		{"a tie without a margin goes to the first shorthand", map[string]float64{"B": 5, "A": 5, "C": 4}, true, 1, []string{"A"}},
		{"retail keeps the lowest", map[string]float64{"C": 5, "B": 4, "A": 4.5}, false, 1, []string{"B"}},
		{"no offers", map[string]float64{}, true, 0.9, nil},
	} {
		got := bestOffers(tc.offers, tc.blMode, tc.percMargin, uploadtie.Breaker{})
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A buylist's margin is the one posted or saved, and the page's 10% when
// neither names one; a 0 posted is no margin.
func TestUploadMarginDefault(t *testing.T) {
	for _, tc := range []struct {
		name   string
		form   url.Values
		cookie string
		want   float64
	}{
		{"nothing posted or saved", url.Values{}, "", 0.9},
		{"not a number", url.Values{"margin": {"x"}}, "", 0.9},
		{"negative", url.Values{"margin": {"-5"}}, "", 0.9},
		{"NaN", url.Values{"margin": {"NaN"}}, "", 0.9},
		{"infinite", url.Values{"margin": {"Inf"}}, "", 0},
		{"over 100", url.Values{"margin": {"150"}}, "", 0},
		{"100", url.Values{"margin": {"100"}}, "", 0},
		{"posted", url.Values{"margin": {"25"}}, "", 0.75},
		{"zero", url.Values{"margin": {"0"}}, "", 1},
		{"saved", url.Values{}, "5", 0.95},
		{"option off", url.Values{"minmargin": {""}}, "", 1},
	} {
		cookies := map[string]string{}
		if tc.cookie != "" {
			cookies["UploadMargin"] = tc.cookie
		}
		st := readUploadSettings(uploadRequest(t, "/upload", tc.form, cookies), true)
		if math.Abs(st.percMargin-tc.want) > 1e-9 {
			t.Errorf("%s: margin %v, want %v", tc.name, st.percMargin, tc.want)
		}
	}
}

// A row two stores tie on goes to the one the tiebreak picks: ZZW pays more
// for four cards, both pay 9 for the fifth, and only ZZW pays credit.
func TestOptimizerTiebreak(t *testing.T) {
	cards := closeVendors(t)
	v, w := mtgban.BuylistRecord{}, mtgban.BuylistRecord{}
	for k, card := range cards {
		v[card] = []mtgban.BuylistEntry{{Conditions: "NM", BuyPrice: 5}}
		w[card] = []mtgban.BuylistEntry{{Conditions: "NM", BuyPrice: 6}}
		if k == len(cards)-1 {
			v[card][0].BuyPrice, w[card][0].BuyPrice = 9, 9
		}
	}
	credit := sessionInfo("ZZW")
	credit.CreditMultiplier = 1.3
	withPrices(t, currentPrices().sellers, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(v, sessionInfo("ZZV")),
		mtgban.NewVendorFromBuylist(w, credit),
	})

	for _, tc := range []struct {
		tiebreak, order string
		zzv             bool
	}{
		{"", "", true},
		{uploadtie.Consolidate, "", false},
		{uploadtie.Custom, "ZZW", false},
		{uploadtie.Custom, "ZZX,ZZV", true},
		{uploadtie.Credit, "", false},
		{uploadtie.MarketCredit, "", false},
	} {
		form := url.Values{"mode": {"true"}, "stores": {"ZZV", "ZZW"}, "minmargin": {""},
			"lowval": {""}, "lowvalabs": {""}, "tiebreak": {tc.tiebreak}, "tieorder": {tc.order}}
		var rows strings.Builder
		for _, card := range cards {
			fmt.Fprintf(&rows, "%s\t1\t\t0\t\n", card)
		}
		form.Set("rows", rows.String())
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		testSite.Upload(rec, req)

		page := rec.Body.String()
		if !strings.Contains(page, `id="opt-ZZW"`) {
			t.Fatalf("%q %q: no ZZW section", tc.tiebreak, tc.order)
		}
		if got := strings.Contains(page, `id="opt-ZZV"`); got != tc.zzv {
			t.Errorf("%q %q: ZZV listed %v, want %v", tc.tiebreak, tc.order, got, tc.zzv)
		}
	}
}

// The custom buylist pays in credit what it pays in cash, so a credit
// tiebreak ranks it at its price, above a store paying no credit and, on
// offers priced in credit, above a store whose credit is worth less. A
// custom order naming it ranks its sealed side in the same place, as the
// settings offer the two as one.
func TestUploadTiebreakCustomStore(t *testing.T) {
	credits := uploadPrices{credits: map[string]float64{"ABC": 0, customStore: 0, "CK": 1.3}}
	for _, tc := range []struct {
		name   string
		st     uploadSettings
		prices uploadPrices
		stores []string
		want   []string
	}{
		{"credit", uploadSettings{tiebreak: uploadtie.Credit}, credits, []string{"ABC", "CK", customStore}, []string{"CK", customStore, "ABC"}},
		{"market credit on credit offers", uploadSettings{tiebreak: uploadtie.MarketCredit, priceSource: uploadtie.Credit}, credits, []string{"ABC", "CK", customStore}, []string{customStore, "CK", "ABC"}},
		{"custom order", uploadSettings{tiebreak: uploadtie.Custom, tieOrder: []string{"CK", customStore, "SCG"}}, uploadPrices{}, []string{"SCG", customSealedStore, "ABC", "CK"}, []string{"CK", customSealedStore, "SCG", "ABC"}},
	} {
		got := slices.Clone(tc.stores)
		slices.SortFunc(got, uploadTiebreak(true, tc.st, tc.prices, nil).Compare)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestUploadTiebreakNeedsMultiSelectOff ignores the tie rule only where
// multi-select lists a row under every tied store: on a buylist, with a margin.
func TestUploadTiebreakNeedsMultiSelectOff(t *testing.T) {
	for _, tc := range []struct {
		minmargin, margin string
		blMode            bool
		want              string
	}{
		{"", "10", true, uploadtie.Custom},
		{"true", "10", true, ""},
		{"true", "0", true, uploadtie.Custom},
		{"true", "10", false, uploadtie.Custom},
	} {
		form := url.Values{"tiebreak": {uploadtie.Custom}, "tieorder": {"ZZW"}, "minmargin": {tc.minmargin}, "margin": {tc.margin}}
		req := httptest.NewRequest(http.MethodGet, "/upload?"+form.Encode(), nil)
		if err := req.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if got := readUploadSettings(req, tc.blMode).tiebreak; got != tc.want {
			t.Errorf("minmargin %q margin %q, buylist %v: tiebreak %q, want %q", tc.minmargin, tc.margin, tc.blMode, got, tc.want)
		}
	}
}

// TestOptimizerCountsTheStoreItKept adds a row to the highest totals at the
// store the optimizer lists it under: when the high-value filter drops the
// best offer, that is the next one it kept.
func TestOptimizerCountsTheStoreItKept(t *testing.T) {
	rows := uploadRows{
		resultPrices:     map[string]map[string]float64{"card": {"CK": 55, "SCG": 49.5}},
		optimizedResults: map[string][]OptimizedUploadEntry{},
		optimizedAt:      map[optimizedKey]int{},
		openedListed:     map[string]int{},
		optimizedTotals:  map[string]float64{},
		optimizedQtys:    map[string]int{},
	}
	row := uploadRow{UploadEntry: &UploadEntry{CardID: "card"}, priceKey: "card", qty: 3}
	st := uploadSettings{skipHighValueAbs: true, maxHighVal: 50}
	rows.optimizeRow(row, []string{"CK", "SCG"}, st, uploadPrices{}, uploadIndexes{})

	if len(rows.optimizedResults["CK"]) != 0 || len(rows.optimizedResults["SCG"]) != 1 {
		t.Fatalf("listed under %v, want SCG alone", rows.optimizedResults)
	}
	if rows.highestTotal != 148.5 || rows.singlesHighest != 148.5 {
		t.Errorf("highest %v, singles %v, want SCG's 148.5 in both", rows.highestTotal, rows.singlesHighest)
	}
	if rows.optimizedQtys["CK"] != 0 || rows.optimizedQtys["SCG"] != 3 {
		t.Errorf("quantities %v, want SCG's 3 alone", rows.optimizedQtys)
	}
}

// TestOptimizerKeepsWhatTheRowLoaded carries the row's own price and grade
// past settings that compare it to an index and skip conditions: a share of
// the section sends those.
func TestOptimizerKeepsWhatTheRowLoaded(t *testing.T) {
	rows := uploadRows{
		resultPrices:     map[string]map[string]float64{"card": {"CK": 2}},
		optimizedResults: map[string][]OptimizedUploadEntry{},
		optimizedAt:      map[optimizedKey]int{},
		openedListed:     map[string]int{},
		optimizedTotals:  map[string]float64{},
		optimizedQtys:    map[string]int{},
	}
	row := uploadRow{
		UploadEntry: &UploadEntry{CardID: "card", OriginalPrice: 3.5, PriceIsMarket: true, IgnoredCondition: mtgban.SP},
		priceKey:    "card",
		qty:         1,
	}
	st := uploadSettings{skipPrices: true, altPriceSource: "TCGLow"}
	indexes := uploadIndexes{results: map[string]map[string]*BanPrice{
		"card": {"TCGLow": {Regular: 9}},
	}}
	rows.optimizeRow(row, []string{"CK"}, st, uploadPrices{}, indexes)

	got := rows.optimizedResults["CK"]
	if len(got) != 1 {
		t.Fatalf("listed %v, want one row", got)
	}
	if got[0].Price != 9 || got[0].Condition != "" {
		t.Errorf("compared against %v in %q, want the index's 9 and no grade", got[0].Price, got[0].Condition)
	}
	if got[0].LoadedPrice != 3.5 || !got[0].LoadedIsMarket || got[0].LoadedCondition != mtgban.SP {
		t.Errorf("loaded %v (market %v) in %q, want the market's 3.5 in SP", got[0].LoadedPrice, got[0].LoadedIsMarket, got[0].LoadedCondition)
	}
}

// TestOptimizerMergesOpenedCopies lists a card opened from several products
// once per store, its copies added up and capped as one card's, while each
// product's section still counts its own copy.
func TestOptimizerMergesOpenedCopies(t *testing.T) {
	rows := uploadRows{
		resultPrices:     map[string]map[string]float64{"card": {"CK": 2}},
		optimizedResults: map[string][]OptimizedUploadEntry{},
		optimizedAt:      map[optimizedKey]int{},
		openedListed:     map[string]int{},
		optimizedTotals:  map[string]float64{},
		optimizedQtys:    map[string]int{},
		tallies:          map[string]*unpackedTally{},
	}
	st := uploadSettings{maxQty: 3}
	for _, deck := range []string{"deck1", "deck2", "deck3", "deck4"} {
		entry := &UploadEntry{CardID: "card", Notes: deck, UnpackedFrom: deck}
		row := uploadRow{UploadEntry: entry, priceKey: "card", qty: 1}
		rows.optimizeRow(row, []string{"CK"}, st, uploadPrices{}, uploadIndexes{})
	}

	got := rows.optimizedResults["CK"]
	if len(got) != 1 || got[0].Quantity != 3 {
		t.Fatalf("CK lists %+v, want one row of 3", got)
	}
	if rows.optimizedTotals["CK"] != 6 || rows.optimizedQtys["CK"] != 3 || rows.highestTotal != 6 {
		t.Errorf("total %v, quantity %v, highest %v, want 6, 3 and 6",
			rows.optimizedTotals["CK"], rows.optimizedQtys["CK"], rows.highestTotal)
	}
	for _, deck := range []string{"deck1", "deck2", "deck3", "deck4"} {
		if rows.tallies[deck].Highest != 2 {
			t.Errorf("%s's section counts %v, want its own copy's 2", deck, rows.tallies[deck].Highest)
		}
	}
}

// TestTotalsCapOpenedCopies holds the page's store and index totals to the
// copies the optimizer lists, a card opened from several products capped as
// one card, while each product's section and an uploaded row count whole.
func TestTotalsCapOpenedCopies(t *testing.T) {
	rows := uploadRows{
		resultPrices:  map[string]map[string]float64{},
		totalEntries:  map[string]float64{},
		openedCounted: map[optimizedKey]int{},
		tallies:       map[string]*unpackedTally{},
	}
	st := uploadSettings{maxQty: 3}
	prices := uploadPrices{results: map[string]map[string]*BanPrice{"card": {"CK": {Regular: 2}}}}
	indexes := uploadIndexes{results: map[string]map[string]*BanPrice{"card": {"TCGLow": {Regular: 1}}}}
	for _, entry := range []*UploadEntry{
		{CardID: "card", UnpackedFrom: "deck1"},
		{CardID: "card", UnpackedFrom: "deck2"},
		{CardID: "card", UnpackedFrom: "deck3"},
		{CardID: "card", UnpackedFrom: "deck4"},
		{CardID: "card"},
	} {
		row := uploadRow{UploadEntry: entry, priceKey: "card", qty: 1, counts: true}
		rows.tallyIndexes(row, st, indexes)
		offers := rows.tallyOffers(row, false, st, prices, indexes)
		if offers["CK"] != 2 {
			t.Fatalf("offer %v, want the row's own 2", offers["CK"])
		}
	}

	if rows.totalEntries["CK"] != 8 || rows.totalEntries["TCGLow"] != 4 {
		t.Errorf("totals CK %v and TCGLow %v, want 8 and 4: three opened copies and the uploaded one",
			rows.totalEntries["CK"], rows.totalEntries["TCGLow"])
	}
	for _, deck := range []string{"deck1", "deck2", "deck3", "deck4"} {
		if rows.tallies[deck].Totals["CK"] != 2 || rows.tallies[deck].Totals["TCGLow"] != 1 {
			t.Errorf("%s's section totals %v, want its own copy's", deck, rows.tallies[deck].Totals)
		}
	}
}

// TestMissingCountsBlankCells counts a row missing at a store whose cell is
// blank: no listing, or none in the row's condition. A line capped to no
// copies keeps its price and is not missing.
func TestMissingCountsBlankCells(t *testing.T) {
	rows := uploadRows{
		resultPrices:  map[string]map[string]float64{},
		totalEntries:  map[string]float64{},
		missingCounts: map[string]int{},
		missingPrices: map[string]float64{},
		openedCounted: map[optimizedKey]int{},
		tallies:       map[string]*unpackedTally{},
	}
	nm := &banprice.Conditions{}
	nm.Set("NM", 5)
	sp := &banprice.Conditions{}
	sp.Set("SP", 3)
	prices := uploadPrices{
		results: map[string]map[string]*BanPrice{"card": {
			"CK":  {Cond: "NM", Conditions: nm},
			"SCG": {Cond: "SP", Conditions: sp},
		}},
		enabledStores: []string{"CK", "SCG", "ABU"},
	}
	indexes := uploadIndexes{results: map[string]map[string]*BanPrice{"card": {"TCGLow": {Regular: 2}}}}
	for _, qty := range []int{1, 0} {
		row := uploadRow{UploadEntry: &UploadEntry{CardID: "card"}, conds: "SP", priceKey: "cardSP", qty: qty, counts: true}
		rows.tallyOffers(row, false, uploadSettings{}, prices, indexes)
		rows.tallyMissing(row, prices, indexes)
	}

	want := map[string]int{"CK": 2, "ABU": 2}
	if !maps.Equal(rows.missingCounts, want) {
		t.Errorf("missing %v, want %v", rows.missingCounts, want)
	}
	if rows.missingPrices["CK"] != 4 || rows.missingPrices["ABU"] != 4 {
		t.Errorf("missing value %v, want 4 at CK and ABU", rows.missingPrices)
	}
}

// TestOptimizerKeepsUploadedCopiesApart leaves a row uploaded with a price of
// its own out of the opened copies' row: it was judged on that price, which
// the opened ones do not have.
func TestOptimizerKeepsUploadedCopiesApart(t *testing.T) {
	rows := uploadRows{
		resultPrices:     map[string]map[string]float64{"card": {"CK": 2}},
		optimizedResults: map[string][]OptimizedUploadEntry{},
		optimizedAt:      map[optimizedKey]int{},
		openedListed:     map[string]int{},
		optimizedTotals:  map[string]float64{},
		optimizedQtys:    map[string]int{},
		tallies:          map[string]*unpackedTally{},
	}
	for _, entry := range []*UploadEntry{
		{CardID: "card", OriginalPrice: 4},
		{CardID: "card", UnpackedFrom: "deck1"},
		{CardID: "card", UnpackedFrom: "deck2"},
	} {
		row := uploadRow{UploadEntry: entry, priceKey: "card", qty: 1}
		rows.optimizeRow(row, []string{"CK"}, uploadSettings{}, uploadPrices{}, uploadIndexes{})
	}

	got := rows.optimizedResults["CK"]
	if len(got) != 2 || got[0].Price != 4 || got[0].Quantity != 1 || got[1].Price != 0 || got[1].Quantity != 2 {
		t.Fatalf("CK lists %+v, want the uploaded row at 4 alone and the opened copies as one of 2", got)
	}
}

// An emptied option list is saved as a lone comma, which must not read as
// a cookie never set: that would bring the default options back.
func TestHasUploadOptCookie(t *testing.T) {
	for _, tc := range []struct {
		cookie string
		want   bool
	}{
		{"", true},
		{",", false},
		{"highval,", false},
		{"lowval,", true},
	} {
		req := httptest.NewRequest(http.MethodGet, "/upload", nil)
		if tc.cookie != "" {
			req.AddCookie(&http.Cookie{Name: "UploadOptimizerOpts", Value: tc.cookie})
		}
		req.ParseForm()
		got := hasUploadOpt(req, "lowval")
		if got != tc.want {
			t.Errorf("cookie %q: lowval = %v, want %v", tc.cookie, got, tc.want)
		}
	}
}

// TestSortByProfitabilityLeadsWithOffersOverTheBase orders offers at or over
// the base price, which all score zero, by their factor ahead of the rest.
func TestSortByProfitabilityLeadsWithOffersOverTheBase(t *testing.T) {
	results := map[string][]OptimizedUploadEntry{"store": {
		{CardID: "short", Spread: 50, Profitability: 2},
		{CardID: "at", Spread: 100},
		{CardID: "over", Spread: 140},
	}}
	sortResults(nil, nil, nil, results, "profitability")
	var got []string
	for _, e := range results["store"] {
		got = append(got, e.CardID)
	}
	want := []string{"over", "at", "short"}
	if !slices.Equal(got, want) {
		t.Errorf("sorted as %v, want %v", got, want)
	}
}

// A row that matched no card sorts after every one that did, whichever card
// sort is picked, and leaves their order as it would be without it.
func TestSortResultsPutsUnmatchedRowsLast(t *testing.T) {
	skipWithoutDatastore(t)
	var cards []UploadEntry
	for _, name := range []string{"Wrath of God", "Armageddon", "Dark Ritual", "Counterspell"} {
		cardID, err := backend().Match(&matcher.InputCard{Name: name, Edition: "LEB"})
		if err != nil {
			t.Fatal(err)
		}
		cards = append(cards, UploadEntry{CardID: cardID})
	}
	ids := func(entries []UploadEntry) []string {
		var out []string
		for _, entry := range entries {
			out = append(out, entry.CardID)
		}
		return out
	}
	for _, sorting := range []string{"alphabetical", "setalpha", "setchrono"} {
		matched := slices.Clone(cards)
		sortResults(backend(), nil, matched, nil, sorting)
		want := append(ids(matched), "")
		for at := range len(cards) + 1 {
			rows := slices.Insert(slices.Clone(cards), at, UploadEntry{MismatchError: errors.New("unknown card")})
			sortResults(backend(), nil, rows, nil, sorting)
			if got := ids(rows); !slices.Equal(got, want) {
				t.Errorf("%s, unmatched row at %d: sorted as %v, want %v", sorting, at, got, want)
			}
		}
	}
}

// numberSortTies gives the rows a sort cannot tell apart one group, for
// the page to break their ties, uploaded and optimized rows alike. A list
// the setting does not sort stays ungrouped (0), so the page's tie-breakers
// lead it. Profitability ties offers at or over the base on their factor
// and spread, the rest on the spread alone. A card-data sort keeps one
// printing's rows in one group though another printing sits between them.
func TestNumberSortTies(t *testing.T) {
	unsorted := []UploadEntry{{CardID: "a", OriginalPrice: 1}, {CardID: "b", OriginalPrice: 5}}
	bySpread := []OptimizedUploadEntry{{CardID: "x", Spread: 20}, {CardID: "y", Spread: 10}}
	for _, tc := range []struct {
		sorting               string
		uploaded              []UploadEntry
		optimized             []OptimizedUploadEntry
		wantUploaded, wantOpt []int
	}{
		{
			"highprice",
			[]UploadEntry{{CardID: "b", OriginalPrice: 5}, {CardID: "d", OriginalPrice: 5}, {CardID: "a", OriginalPrice: 1}, {CardID: "c", OriginalPrice: 1}},
			[]OptimizedUploadEntry{{CardID: "y", BestPrice: 3}, {CardID: "x", BestPrice: 2}, {CardID: "z", BestPrice: 2}},
			[]int{1, 1, 2, 2}, []int{1, 2, 2},
		},
		{"", unsorted, bySpread, []int{0, 0}, []int{0, 0}},
		{"highspread", unsorted, bySpread, []int{0, 0}, []int{1, 2}},
		{
			"profitability", nil,
			[]OptimizedUploadEntry{
				{CardID: "a", Spread: 140}, {CardID: "b", Spread: 140}, {CardID: "c", Spread: 100},
				{CardID: "d", Spread: 50, Profitability: 2}, {CardID: "e", Spread: -5, Profitability: 1}, {CardID: "f", Spread: -5, Profitability: 3},
			},
			nil, []int{1, 1, 2, 3, 4, 4},
		},
		{
			"setchrono",
			[]UploadEntry{{CardID: "a"}, {CardID: "b"}, {CardID: "a"}},
			[]OptimizedUploadEntry{{CardID: "b"}, {CardID: "a"}, {CardID: "b"}},
			[]int{1, 2, 1}, []int{1, 2, 1},
		},
	} {
		uploaded, optimized := slices.Clone(tc.uploaded), slices.Clone(tc.optimized)
		numberSortTies(uploaded, map[string][]OptimizedUploadEntry{"store": optimized}, tc.sorting)
		var gotUploaded, gotOpt []int
		for _, e := range uploaded {
			gotUploaded = append(gotUploaded, e.SortLead)
		}
		for _, e := range optimized {
			gotOpt = append(gotOpt, e.SortLead)
		}
		if !slices.Equal(gotUploaded, tc.wantUploaded) || !slices.Equal(gotOpt, tc.wantOpt) {
			t.Errorf("%q: groups %v and %v, want %v and %v", tc.sorting, gotUploaded, gotOpt, tc.wantUploaded, tc.wantOpt)
		}
	}
}

// TestOptimizerListsLeftovers lists, after the stores' sections, a buylist
// row whose offers the minimum value drops under Filtered out with its best
// offer and the stores it can be moved to, and one neither a store nor the
// bulk shelf buys under Not bought, and neither at retail.
func TestOptimizerListsLeftovers(t *testing.T) {
	cards := closeVendors(t)
	bulk := bulkrates.New(backend())
	var extra string
	for _, id := range backend().GetUUIDs() {
		co, err := backend().GetUUID(id)
		if err != nil || slices.Contains(cards, id) {
			continue
		}
		_, bulkTakes := bulk.Offer(co)
		if !bulkTakes {
			extra = id
			break
		}
	}
	inv := mtgban.InventoryRecord{}
	for k, card := range cards {
		inv[card] = []mtgban.InventoryEntry{{Conditions: "NM", Price: 5 + float64(k), Quantity: 1}}
	}
	withPrices(t, []mtgban.Seller{mtgban.NewSellerFromInventory(inv, sessionInfo("ZZS"))}, currentPrices().vendors)

	// Both vendors pay under 6 for the first card, and ZZS sells it for 5
	page := func(blMode bool, minval string, stores ...string) string {
		form := url.Values{}
		form.Set("mode", fmt.Sprint(blMode))
		form["stores"] = stores
		form.Set("minmargin", "true")
		form.Set("margin", "10")
		form.Set("lowval", "")
		form.Set("lowvalabs", "true")
		form.Set("minval", minval)
		var rows strings.Builder
		for _, card := range append(slices.Clone(cards), extra) {
			fmt.Fprintf(&rows, "%s\t1\t\t0\t\n", card)
		}
		form.Set("rows", rows.String())
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		testSite.Upload(rec, req)
		return rec.Body.String()
	}

	buylist := page(true, "6", "ZZV", "ZZW")
	stores, _, _ := strings.Cut(buylist, `id="opt-filtered-out"`)
	if strings.Contains(stores, `data-opt-id="`+cards[0]+`"`) {
		t.Error("the first card is in a store's list although its offers are under the minimum")
	}
	for _, tc := range []struct {
		id, card string
		want     []string
	}{
		{"opt-filtered-out", cards[0], []string{"Session ZZW", `<a href="/go/b/ZZW/`, `data-move="ZZW:5.50,ZZV:5.00"`, "opt-move-btn"}},
		{"opt-not-bought", extra, nil},
	} {
		section := leftoverRows(buylist, tc.id)
		if n := strings.Count(section, "<tr data-opt-id="); n != 1 {
			t.Errorf("%s lists %d rows, want 1", tc.id, n)
		}
		co, err := backend().GetUUID(tc.card)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(section, co.Name) {
			t.Errorf("%s does not name %s", tc.id, co.Name)
		}
		for _, w := range tc.want {
			if !strings.Contains(section, w) {
				t.Errorf("%s lacks %s", tc.id, w)
			}
		}
		if tc.want == nil && (strings.Contains(section, "/go/b/") || strings.Contains(section, "data-move=")) {
			t.Errorf("%s shows an offer or a move for a card no store buys", tc.id)
		}
	}

	retail := page(false, "6", "ZZS")
	if !strings.Contains(retail, `id="panel-optimizer"`) {
		t.Fatal("no optimizer at retail")
	}
	if strings.Contains(retail, `id="opt-not-bought"`) || strings.Contains(retail, `id="opt-filtered-out"`) {
		t.Error("a leftover section at retail")
	}

	// With every offer under the minimum the tab still opens, on the leftovers
	none := page(true, "100", "ZZV", "ZZW")
	if !strings.Contains(none, "showResTab('optimizer'") || strings.Contains(none, "data-load-idx=") {
		t.Error("no Optimizer tab, or a store's list, when the filters drop every row")
	}
	for id, want := range map[string]int{"opt-filtered-out": len(cards), "opt-not-bought": 1} {
		if n := strings.Count(leftoverRows(none, id), "<tr data-opt-id="); n != want {
			t.Errorf("%s lists %d rows when the filters drop every row, want %d", id, n, want)
		}
	}
}

// leftoverRows is the body of the page's leftover section id, or nothing.
func leftoverRows(page, id string) string {
	_, section, _ := strings.Cut(page, `id="`+id+`"`)
	_, section, _ = strings.Cut(section, "<tbody>")
	section, _, _ = strings.Cut(section, "</tbody>")
	return section
}

// TestLeftoversMergeOpenedCopies lists copies of a card opened from several
// products as one line, while an uploaded copy stays its own.
func TestLeftoversMergeOpenedCopies(t *testing.T) {
	var l leftovers
	for _, from := range []string{"box-a", "box-b", ""} {
		l.add(uploadRow{UploadEntry: &UploadEntry{CardID: "card", UnpackedFrom: from}, priceKey: "card", qty: 2}, LeftoverEntry{CardID: "card", Quantity: 2})
	}
	if len(l.rows) != 2 || l.rows[0].Quantity != 4 || l.rows[1].Quantity != 2 {
		t.Errorf("listed %+v, want the opened copies as 4 and the uploaded as 2", l.rows)
	}
}

// TestMergedCopiesKeepOnlyACommonOffer keeps the offer link on opened copies
// merged into one line, in a store's list or the leftovers, only when every
// copy's notes name the same offer.
func TestMergedCopiesKeepOnlyACommonOffer(t *testing.T) {
	const a, b = "https://example.com/offer/a", "https://example.com/offer/b"
	for _, tc := range []struct {
		notes []string
		want  string
	}{
		{[]string{a, a}, a},
		{[]string{a, b}, ""},
		{[]string{a, b, a}, ""},
	} {
		rows := uploadRows{
			resultPrices:     map[string]map[string]float64{"card": {"CK": 2}},
			optimizedResults: map[string][]OptimizedUploadEntry{},
			optimizedAt:      map[optimizedKey]int{},
			openedListed:     map[string]int{},
			optimizedTotals:  map[string]float64{},
			optimizedQtys:    map[string]int{},
			tallies:          map[string]*unpackedTally{},
		}
		var l leftovers
		for i, note := range tc.notes {
			entry := &UploadEntry{CardID: "card", Notes: note, UnpackedFrom: fmt.Sprint("deck", i)}
			row := uploadRow{UploadEntry: entry, priceKey: "card", qty: 1}
			rows.optimizeRow(row, []string{"CK"}, uploadSettings{maxQty: 10}, uploadPrices{}, uploadIndexes{})
			l.add(row, LeftoverEntry{CardID: "card", Quantity: 1, Notes: note})
		}
		got := rows.optimizedResults["CK"]
		if len(got) != 1 || got[0].Notes != tc.want {
			t.Errorf("notes %q: CK lists %+v, want one row noting %q", tc.notes, got, tc.want)
		}
		if len(l.rows) != 1 || l.rows[0].Notes != tc.want {
			t.Errorf("notes %q: leftovers %+v, want one row noting %q", tc.notes, l.rows, tc.want)
		}
	}
}

// The parsers log through the site's page logger, which only exists once the
// server has started. Give them somewhere to write and take it away again.
func quietUploadLog(t *testing.T) {
	t.Helper()
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Upload") })
	}
}

const uploadRowLimit = 100

// A header the parser recognises, and two rows under it. Written once so the
// delimiter tests differ only in what separates the fields.
var parserHeader = []string{"Name", "Edition", "Quantity", "Price", "Condition", "Notes"}
var parserRows = [][]string{
	{"Lightning Bolt", "Beta", "4", "$12.50", "NM", "top of the box"},
	{"Counterspell", "Ice Age", "2", "$1.00", "LP", ""},
}

func joinRows(sep string) string {
	var b strings.Builder
	b.WriteString(strings.Join(parserHeader, sep) + "\n")
	for _, row := range parserRows {
		b.WriteString(strings.Join(row, sep) + "\n")
	}
	return b.String()
}

// The columns a header names are the columns the rows are read from.
func TestLoadCsvReadsWhatTheHeaderNames(t *testing.T) {
	quietUploadLog(t)

	entries, err := loadCsv(newUploadParser(backend(), currentPrices()), strings.NewReader(joinRows(",")), ',', uploadRowLimit)
	if err != nil {
		t.Fatalf("loadCsv: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("read %d rows, want 2", len(entries))
	}

	first := entries[0]
	if !first.HasQuantity || first.Quantity != 4 {
		t.Errorf("quantity = %d (has=%v), want 4", first.Quantity, first.HasQuantity)
	}
	if first.OriginalPrice != 12.50 {
		t.Errorf("price = %v, want 12.50", first.OriginalPrice)
	}
	if first.OriginalCondition != "NM" {
		t.Errorf("condition = %q, want NM", first.OriginalCondition)
	}
	if first.Notes != "top of the box" {
		t.Errorf("notes = %q, want %q", first.Notes, "top of the box")
	}
	if entries[1].OriginalCondition != "SP" {
		t.Errorf("LP maps to %q, want SP", entries[1].OriginalCondition)
	}
}

// How loadCsv splits a file into rows. A file is not always separated by
// what the caller was told: when the header comes back as one field, the
// next separator is tried. A first line "sep=X" names the separator for
// the rest and is no header; "sep=" alone names none. A list with no
// header is a decklist whose first line is a card. A row holding none of
// something is not a row, and the row limit stops the read. A file with
// nothing to read is refused.
func TestLoadCsvSplitsTheRows(t *testing.T) {
	quietUploadLog(t)

	var long strings.Builder
	long.WriteString("Name,Edition,Quantity\n")
	for range 50 {
		long.WriteString("Lightning Bolt,Beta,1\n")
	}
	for _, tc := range []struct {
		name  string
		body  string
		comma rune
		max   int
		// says, where set, is in the error the file is refused with.
		says string
		// qtys is each row's quantity.
		qtys []int
	}{
		{"commas", joinRows(","), ',', uploadRowLimit, "", []int{4, 2}},
		{"tabs offered as commas", joinRows("\t"), ',', uploadRowLimit, "", []int{4, 2}},
		{"semicolons offered as tabs", joinRows(";"), '\t', uploadRowLimit, "", []int{4, 2}},
		{"declared separator", "sep=;\n" + joinRows(";"), ',', uploadRowLimit, "", []int{4, 2}},
		{"bare sep= line", "sep=\n" + joinRows(","), ',', uploadRowLimit, "", []int{4, 2}},
		{"headerless list", "4 Lightning Bolt\n2 Counterspell\n1 Black Lotus\n", ',', uploadRowLimit, "", []int{4, 2, 1}},
		{"no stock", "Name,Edition,Quantity\nLightning Bolt,Beta,4\nCounterspell,Ice Age,0\nBlack Lotus,Alpha,1\n", ',', uploadRowLimit, "", []int{4, 1}},
		{"row limit", long.String(), ',', 10, "", slices.Repeat([]int{1}, 10)},
		{"empty", "", ',', uploadRowLimit, "empty", nil},
		{"only a separator", "sep=;\n", ',', uploadRowLimit, "header", nil},
		{"only sep=", "sep=\n", ',', uploadRowLimit, "header", nil},
	} {
		entries, err := loadCsv(newUploadParser(backend(), currentPrices()), strings.NewReader(tc.body), tc.comma, tc.max)
		if tc.says != "" {
			if err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("%s: error %v, want one saying %q", tc.name, err, tc.says)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		var qtys []int
		for _, entry := range entries {
			if !entry.HasQuantity {
				t.Errorf("%s: a row has no quantity", tc.name)
			}
			qtys = append(qtys, entry.Quantity)
		}
		if !slices.Equal(qtys, tc.qtys) {
			t.Errorf("%s: quantities %v, want %v", tc.name, qtys, tc.qtys)
		}
	}
}

// A short row is not a reason to throw the file away: the rows around it still
// carry cards.
func TestLoadCsvKeepsReadingPastARaggedRow(t *testing.T) {
	quietUploadLog(t)

	body := "Name,Edition,Quantity,Price\n" +
		"Lightning Bolt,Beta,4,$12.50\n" +
		"Counterspell,Ice Age\n" +
		"Black Lotus,Alpha,1,$9999.00\n"

	entries, err := loadCsv(newUploadParser(backend(), currentPrices()), strings.NewReader(body), ',', uploadRowLimit)
	if err != nil {
		t.Fatalf("loadCsv: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("read %d rows, want all 3", len(entries))
	}
	if entries[2].OriginalPrice != 9999.00 {
		t.Errorf("the row after the short one has price %v, want 9999", entries[2].OriginalPrice)
	}
}

// A decklist whose card names contain commas cannot be split on commas at all,
// so the parser reads each line whole instead. Commander lists are full of
// these - "Hanna, Ship's Navigator" is one card, not two columns.
func TestLoadCsvReadsADecklistWithCommasInTheNames(t *testing.T) {
	quietUploadLog(t)

	body := "1 Hanna, Ship's Navigator\n1 Jhoira, Weatherlight Captain\n1 Sisay, Weatherlight Captain\n"
	entries, err := loadCsv(newUploadParser(backend(), currentPrices()), strings.NewReader(body), ',', uploadRowLimit)
	if err != nil {
		t.Fatalf("loadCsv: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("read %d rows, want 3 - the names were split on their commas", len(entries))
	}
	for i, entry := range entries {
		if !entry.HasQuantity || entry.Quantity != 1 {
			t.Errorf("row %d quantity = %d, want 1", i, entry.Quantity)
		}
		// The quantity came off the front, so what is left is the name - and
		// it has to still hold everything after the comma.
		if entry.Card.Name == "" {
			t.Errorf("row %d parsed no card name at all", i)
		}
	}
	if got := entries[0].Card.Name; !strings.HasPrefix(got, "Hanna") {
		t.Errorf("first card is %q, want it to start with Hanna", got)
	}
}

// A card nobody can match still has to say which line it came from, because
// that is the only way the reader finds it in a file of thousands.
func TestLoadCsvNamesTheLineACardFailedOn(t *testing.T) {
	quietUploadLog(t)

	body := "Name,Edition,Quantity\n" +
		"Lightning Bolt,Beta,1\n" +
		"Definitely Not A Magic Card,Nowhere,1\n"

	entries, err := loadCsv(newUploadParser(backend(), currentPrices()), strings.NewReader(body), ',', uploadRowLimit)
	if err != nil {
		t.Fatalf("loadCsv: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("read %d rows, want 2", len(entries))
	}
	bad := entries[1]
	if bad.MismatchError == nil {
		t.Skip("this datastore matched a card that should not exist")
	}
	if !strings.Contains(bad.MismatchError.Error(), "record on line 3") {
		t.Errorf("mismatch says %q, want it to name line 3", bad.MismatchError)
	}
}

// dyingReader serves a prefix and then fails every read after it, which is how
// an uploaded file behaves when it is a temp file on a disk that goes away.
type dyingReader struct {
	data  []byte
	pos   int
	until int
}

func (d *dyingReader) Read(p []byte) (int, error) {
	if d.pos >= d.until {
		return 0, errors.New("the file went away")
	}
	end := d.until
	if end > len(d.data) {
		end = len(d.data)
	}
	n := copy(p, d.data[d.pos:end])
	d.pos += n
	return n, nil
}

func (d *dyingReader) Seek(offset int64, whence int) (int64, error) {
	d.pos = int(offset)
	return offset, nil
}

// A file that stops being readable is not a list, and it is not a long list
// either. csv.Reader answers with the same error for every row asked of it
// once the reader underneath has failed, so a loop that recorded the error
// and carried on would fill itself to the row limit with one error repeated.
// The read stops at the first failure and returns it.
func TestLoadCsvStopsWhenTheFileStopsBeingReadable(t *testing.T) {
	quietUploadLog(t)

	var b strings.Builder
	b.WriteString("Name,Edition,Quantity\n")
	for i := 0; i < 20; i++ {
		b.WriteString("Lightning Bolt,Beta,1\n")
	}

	for _, maxRows := range []int{50, MaxUploadTotalEntries} {
		reader := &dyingReader{data: []byte(b.String()), until: 60}
		entries, err := loadCsv(newUploadParser(backend(), currentPrices()), reader, ',', maxRows)
		if err == nil {
			t.Errorf("maxRows=%d: a file that died mid-read came back as %d good entries",
				maxRows, len(entries))
			continue
		}
		if len(entries) != 0 {
			t.Errorf("maxRows=%d: %d entries came back beside the error", maxRows, len(entries))
		}
		if !strings.Contains(err.Error(), "the file went away") {
			t.Errorf("maxRows=%d: error is %q, want it to carry the read failure", maxRows, err)
		}
	}
}

// The other half of that: trouble inside the file is not the file failing.
// A stray quote is swallowed rather than ending the read - LazyQuotes is set
// for exactly that - so loadCsv still answers with rows and no error, which is
// what makes the hard stop above specific to a reader that has actually died.
func TestLoadCsvDoesNotFailAFileOverAStrayQuote(t *testing.T) {
	quietUploadLog(t)

	body := "Name,Edition,Quantity\n" +
		"Lightning Bolt,Beta,4\n" +
		"Sol\"Ring,Commander 2013,1\n"

	entries, err := loadCsv(newUploadParser(backend(), currentPrices()), strings.NewReader(body), ',', uploadRowLimit)
	if err != nil {
		t.Fatalf("a stray quote failed the whole file: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("a stray quote emptied the file")
	}
	if entries[0].Card.Name != "Lightning Bolt" {
		t.Errorf("first card is %q, want Lightning Bolt", entries[0].Card.Name)
	}
}

// buildXlsx writes a workbook in memory, which is how the xlsx tests get a
// real file without one being committed.
func buildXlsx(t *testing.T, sheets map[string][][]string, order []string) io.Reader {
	t.Helper()
	f := excelize.NewFile()
	defer f.Close()

	for i, name := range order {
		rows := sheets[name]
		if i == 0 {
			if err := f.SetSheetName("Sheet1", name); err != nil {
				t.Fatalf("naming the first sheet: %v", err)
			}
		} else if _, err := f.NewSheet(name); err != nil {
			t.Fatalf("adding sheet %q: %v", name, err)
		}
		for r, row := range rows {
			for c, val := range row {
				cell, err := excelize.CoordinatesToCellName(c+1, r+1)
				if err != nil {
					t.Fatalf("cell %d,%d: %v", c, r, err)
				}
				if err := f.SetCellStr(name, cell, val); err != nil {
					t.Fatalf("writing %s!%s: %v", name, cell, err)
				}
			}
		}
	}

	var buf bytes.Buffer
	if err := f.Write(&buf); err != nil {
		t.Fatalf("writing the workbook: %v", err)
	}
	return bytes.NewReader(buf.Bytes())
}

func TestLoadXlsxRefusesWhatIsNotAWorkbook(t *testing.T) {
	quietUploadLog(t)

	for _, tt := range []struct {
		name string
		body string
	}{
		{"plain text", "Name,Edition\nLightning Bolt,Beta\n"},
		{"empty", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := loadXlsx(newUploadParser(backend(), currentPrices()), strings.NewReader(tt.body), uploadRowLimit); err == nil {
				t.Error("a file that is not a workbook was accepted")
			}
		})
	}
}

// What a workbook reader takes from a file, .xlsx and .xls alike: the
// columns its header names, from the sheet named for the site when the
// workbook carries others, read past a blank row and up to the row limit.
func TestLoadWorkbookRows(t *testing.T) {
	quietUploadLog(t)

	ours := append([][]string{parserHeader}, parserRows...)
	decoy := [][]string{{"Name", "Edition", "Quantity"}, {"Decoy Card", "Nowhere", "99"}}
	long := [][]string{{"Name", "Edition", "Quantity"}}
	for range 50 {
		long = append(long, []string{"Lightning Bolt", "Beta", "1"})
	}
	for _, tc := range []struct {
		name   string
		sheets []xlstest.Sheet
		max    int
		qtys   []int
	}{
		{"header", []xlstest.Sheet{{Name: "Sheet1", Rows: ours}}, uploadRowLimit, []int{4, 2}},
		{"our sheet", []xlstest.Sheet{{Name: "Instructions", Rows: decoy}, {Name: "MTGBAN List", Rows: ours}}, uploadRowLimit, []int{4, 2}},
		{"blank row", []xlstest.Sheet{{Name: "Sheet1", Rows: [][]string{parserHeader, parserRows[0], nil, parserRows[1]}}}, uploadRowLimit, []int{4, 2}},
		{"row limit", []xlstest.Sheet{{Name: "Sheet1", Rows: long}}, 10, slices.Repeat([]int{1}, 10)},
	} {
		sheets, order := map[string][][]string{}, []string{}
		for _, sheet := range tc.sheets {
			sheets[sheet.Name] = sheet.Rows
			order = append(order, sheet.Name)
		}
		xlsx, err := loadXlsx(newUploadParser(backend(), currentPrices()), buildXlsx(t, sheets, order), tc.max)
		if err != nil {
			t.Fatalf("%s: loadXlsx: %v", tc.name, err)
		}
		xls, err := loadOldXls(newUploadParser(backend(), currentPrices()), buildXls(tc.sheets...), tc.max)
		if err != nil {
			t.Fatalf("%s: loadOldXls: %v", tc.name, err)
		}
		for format, entries := range map[string][]UploadEntry{"xlsx": xlsx, "xls": xls} {
			var qtys []int
			for _, entry := range entries {
				qtys = append(qtys, entry.Quantity)
			}
			if !slices.Equal(qtys, tc.qtys) {
				t.Errorf("%s %s: quantities %v, want %v", format, tc.name, qtys, tc.qtys)
				continue
			}
			if tc.qtys[0] == 4 && entries[0].OriginalPrice != 12.50 {
				t.Errorf("%s %s: price %v, want 12.50", format, tc.name, entries[0].OriginalPrice)
			}
		}
	}
}

// A sheet's row ends at its last cell that is not blank, so a blank name in
// the last column is a row shorter than the header. It is kept, as in a CSV.
func TestLoadXlsxKeepsARowWithABlankLastCell(t *testing.T) {
	quietUploadLog(t)

	rows := [][]string{{"Edition", "Quantity", "Name"}, {"Beta", "4", ""}, {"Beta", "1", "Lightning Bolt"}}
	entries, err := loadXlsx(newUploadParser(backend(), currentPrices()), buildXlsx(t, map[string][][]string{"Sheet1": rows}, []string{"Sheet1"}), uploadRowLimit)
	if err != nil {
		t.Fatalf("loadXlsx: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("read %d rows, want 2", len(entries))
	}
	if entries[0].Quantity != 4 || entries[0].Card.Name != "" {
		t.Errorf("short row = %+v, want quantity 4 and no name", entries[0])
	}
	if entries[1].Card.Name != "Lightning Bolt" {
		t.Errorf("name after the short row = %q, want Lightning Bolt", entries[1].Card.Name)
	}
}

// excelize pads a row out to its last cell, so one cell in column XFD makes
// every row 16384 strings wide: a row past the column cap is refused.
func TestLoadXlsxRefusesARowPastTheColumnCap(t *testing.T) {
	quietUploadLog(t)

	f := excelize.NewFile()
	defer f.Close()
	for c, h := range []string{"Name", "Edition", "Quantity"} {
		cell, _ := excelize.CoordinatesToCellName(c+1, 1)
		f.SetCellStr("Sheet1", cell, h)
	}
	f.SetCellStr("Sheet1", "XFD2", "x")
	var buf bytes.Buffer
	if err := f.Write(&buf); err != nil {
		t.Fatal(err)
	}

	_, err := loadXlsx(newUploadParser(backend(), currentPrices()), &buf, uploadRowLimit)
	if err == nil || !strings.Contains(err.Error(), "row 2 has 16384 columns") {
		t.Errorf("err = %v, want row 2 refused for its width", err)
	}
}

// A row as wide as the cap is still a row: it is reported as a mismatch
// against its header, as any row wider than the header is.
func TestLoadXlsxReadsARowAtTheColumnCap(t *testing.T) {
	quietUploadLog(t)

	wide := make([]string, maxUploadColumns)
	wide[0], wide[len(wide)-1] = "Lightning Bolt", "x"
	rows := [][]string{{"Name", "Edition", "Quantity"}, wide, {"Lightning Bolt", "Beta", "1"}}
	entries, err := loadXlsx(newUploadParser(backend(), currentPrices()), buildXlsx(t, map[string][][]string{"Sheet1": rows}, []string{"Sheet1"}), uploadRowLimit)
	if err != nil {
		t.Fatalf("loadXlsx: %v", err)
	}
	if len(entries) != 2 || entries[0].MismatchError == nil {
		t.Errorf("entries = %+v, want the wide row as a mismatch and the next one read", entries)
	}
}

// A workbook is a zip, and what it unpacks to is bounded rather than left at
// excelize's 16GB default.
func TestLoadXlsxRefusesAWorkbookPastTheUnzipLimit(t *testing.T) {
	quietUploadLog(t)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("xl/worksheets/sheet1.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(w, zeros{}, xlsxUnzipSizeLimit+1); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	_, err = loadXlsx(newUploadParser(backend(), currentPrices()), &buf, uploadRowLimit)
	if err == nil || !strings.Contains(err.Error(), "unzip size exceeds") {
		t.Errorf("err = %v, want the workbook refused for its unpacked size", err)
	}
}

// excelize writes a part over the XML limit to a temp file before the open
// can fail on the rest; a refused workbook leaves nothing on disk.
func TestLoadXlsxLeavesNoTempFileWhenRefused(t *testing.T) {
	quietUploadLog(t)
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("xl/worksheets/sheet1.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(w, zeros{}, xlsxUnzipXMLSizeLimit+1); err != nil {
		t.Fatal(err)
	}
	w, err = zw.Create("xl/workbook.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("<workbook><sheets><sheet")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	_, err = loadXlsx(newUploadParser(backend(), currentPrices()), &buf, uploadRowLimit)
	if err == nil {
		t.Fatal("loadXlsx read a workbook with a broken workbook.xml")
	}
	left, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("left %d entries in the temp dir, want none: %v", len(left), left)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// excelize hands any compound file to its decryptor, whose container reader
// sizes a slice from the header's directory sector count: this 512-byte
// header asks it for 32GB. An .xlsx is a zip, so loadXlsx refuses the
// header before excelize sees it.
func TestLoadXlsxRefusesACompoundFile(t *testing.T) {
	quietUploadLog(t)

	header := make([]byte, 512)
	copy(header, oleSignature)
	binary.LittleEndian.PutUint16(header[24:], 0x3e)       // minor version
	binary.LittleEndian.PutUint16(header[26:], 4)          // major version 4: 4096-byte sectors
	binary.LittleEndian.PutUint16(header[28:], 0xfffe)     // byte order
	binary.LittleEndian.PutUint16(header[30:], 12)         // sector shift
	binary.LittleEndian.PutUint16(header[32:], 6)          // mini sector shift
	binary.LittleEndian.PutUint32(header[40:], 0xfffffff0) // directory sectors
	binary.LittleEndian.PutUint32(header[48:], 0xfffffffe) // directory start: end of chain
	binary.LittleEndian.PutUint32(header[60:], 0xfffffffe) // mini FAT start
	binary.LittleEndian.PutUint32(header[68:], 0xfffffffe) // DIFAT start

	_, err := loadXlsx(newUploadParser(backend(), currentPrices()), bytes.NewReader(header), uploadRowLimit)
	if err == nil || !strings.Contains(err.Error(), ".xls") {
		t.Errorf("err = %v, want the compound file refused", err)
	}
}

func buildXls(sheets ...xlstest.Sheet) io.Reader {
	return bytes.NewReader(xlstest.Workbook(sheets...))
}

func TestLoadOldXlsRefusesARowPastTheColumnCap(t *testing.T) {
	quietUploadLog(t)

	wide := make([]string, maxUploadColumns+1)
	wide[0], wide[maxUploadColumns] = "Lightning Bolt", "x"
	rows := [][]string{{"Name", "Edition", "Quantity"}, wide}
	_, err := loadOldXls(newUploadParser(backend(), currentPrices()), buildXls(xlstest.Sheet{Name: "Sheet1", Rows: rows}), uploadRowLimit)
	if err == nil || !strings.Contains(err.Error(), "row 2 has 257 columns") {
		t.Errorf("err = %v, want row 2 refused for its width", err)
	}
}

// A compound file is an .xls whatever it is called, and excelize, which
// would hand it to its decryptor, never sees one.
func TestLoadUploadFileReadsAnXlsByItsContent(t *testing.T) {
	quietUploadLog(t)

	rows := append([][]string{parserHeader}, parserRows...)
	data := xlstest.Workbook(xlstest.Sheet{Name: "Sheet1", Rows: rows})
	for _, name := range []string{"list.xls", "list.xlsx", "list.csv"} {
		entries, err := loadUploadFile(newUploadParser(backend(), currentPrices()), bytes.NewReader(data), name, uploadRowLimit)
		if err != nil || len(entries) != 2 {
			t.Errorf("%s: %d entries, err %v, want the 2 rows", name, len(entries), err)
		}
	}
}

// An extension is matched in any case: LIST.XLSX is a workbook, not a CSV.
func TestLoadUploadFileReadsAnUppercaseExtension(t *testing.T) {
	quietUploadLog(t)

	rows := append([][]string{parserHeader}, parserRows...)
	xlsx, err := io.ReadAll(buildXlsx(t, map[string][][]string{"Sheet1": rows}, []string{"Sheet1"}))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := loadUploadFile(newUploadParser(backend(), currentPrices()), bytes.NewReader(xlsx), "LIST.XLSX", uploadRowLimit)
	if err != nil || len(entries) != 2 {
		t.Errorf("%d entries, err %v, want the 2 rows", len(entries), err)
	}
}

// A compound file cut off after its header, 30 bytes, is refused rather
// than read past its end.
func TestLoadOldXlsRefusesATruncatedCompoundFile(t *testing.T) {
	quietUploadLog(t)

	data := append(append([]byte{}, oleSignature...), make([]byte, 20)...)
	data = append(data, 0xfe, 0xff)
	if _, err := loadOldXls(newUploadParser(backend(), currentPrices()), bytes.NewReader(data), uploadRowLimit); err == nil {
		t.Error("a 30-byte compound file was accepted")
	}
}

// Whatever is not a workbook is refused rather than handed back as rows
// built from noise.
func TestLoadOldXlsRefusesWhatIsNotAWorkbook(t *testing.T) {
	quietUploadLog(t)

	for _, tt := range []struct {
		name string
		body string
	}{
		{"plain text", "Name,Edition\nLightning Bolt,Beta\n"},
		{"empty", ""},
		{"a zip, which is the newer format", "PK\x03\x04not really"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			entries, err := loadOldXls(newUploadParser(backend(), currentPrices()), strings.NewReader(tt.body), uploadRowLimit)
			if err == nil {
				t.Errorf("accepted %s and returned %d entries", tt.name, len(entries))
			}
		})
	}
}

// loadCollection fetches a page, so the half worth pinning without a network is
// the guard in front of it: the link is re-parsed here rather than trusted, and
// anything that is not a TCGplayer collection is refused before a request is
// built. Every case below has to fail without reaching the network.
func TestLoadCollectionOnlyFetchesATCGplayerCollection(t *testing.T) {
	quietUploadLog(t)

	for _, tt := range []struct {
		name string
		link string
	}{
		{"another host entirely", "https://example.com/collection/view/abc"},
		{"an internal address", "https://169.254.169.254/collection/view/abc"},
		{"localhost", "https://127.0.0.1:8080/collection/view/abc"},
		{"plain http", "http://store.tcgplayer.com/collection/view/abc"},
		{"the right host, the wrong path", "https://store.tcgplayer.com/admin/secrets"},
		{"a lookalike host", "https://store.tcgplayer.com.evil.test/collection/view/abc"},
		{"the host as a userinfo field", "https://store.tcgplayer.com@evil.test/collection/view/abc"},
		{"not a URL at all", "://"},
		{"empty", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := loadCollection(context.Background(), newUploadParser(backend(), currentPrices()), tt.link, uploadRowLimit)
			if err == nil {
				t.Fatalf("%q was accepted", tt.link)
			}
			if !strings.Contains(err.Error(), "unsupported URL") {
				t.Errorf("%q failed with %q, which means it got past the guard", tt.link, err)
			}
		})
	}
}

// collectionPage writes a TCGplayer collection page with the header and rows
// given, each row's id attribute carrying its TCGplayer product id.
func collectionPage(header []string, rows map[string][]string, order []string) io.Reader {
	var b strings.Builder
	b.WriteString(`<html><head><title>Fuzz's Collection | TCGplayer</title></head><body><div id="collectionContainer"><table><thead><tr>`)
	for _, th := range header {
		b.WriteString("<th>" + th + "</th>")
	}
	b.WriteString("</tr></thead><tbody>")
	for _, id := range order {
		b.WriteString(`<tr id="row_` + id + `">`)
		for _, td := range rows[id] {
			b.WriteString("<td>" + td + "</td>")
		}
		b.WriteString("</tr>")
	}
	b.WriteString("</tbody></table></div></body></html>")
	return strings.NewReader(b.String())
}

// A backend that knows one TCGplayer product id, so a row's id attribute is
// taken over the columns, as it is on a real page.
func collectionParser() *docparse.Parser {
	return newUploadParser(&matcher.Backend{
		ExternalIdentifiers: map[matcher.IDSpace]map[string]string{
			matcher.IDSpaceTCGplayer: {"1234": "fzz-uuid"},
		},
	}, currentPrices())
}

// The page's own layout: the product id goes to column 5 and the finish to
// column 2, over what the cells said.
func TestReadCollectionPageTakesTheRowsProductID(t *testing.T) {
	quietUploadLog(t)

	header := []string{"Name", "Set", "Printing", "Condition", "Quantity", "Notes"}
	rows := map[string][]string{
		"1234": {"Lightning Bolt [Foil]", "Beta", "", "NM", "3", "a note"},
		"9999": {"Counterspell", "Ice Age", "Normal", "LP", "2", "kept"},
	}
	entries, name, err := readCollectionPage(collectionParser(), collectionPage(header, rows, []string{"1234", "9999"}), uploadRowLimit)
	if err != nil {
		t.Fatalf("readCollectionPage: %v", err)
	}
	if name != "Fuzz's Collection" {
		t.Errorf("collection name = %q", name)
	}
	if len(entries) != 2 {
		t.Fatalf("read %d rows, want 2", len(entries))
	}
	if !entries[0].Card.Foil || entries[0].Quantity != 3 {
		t.Errorf("first row = %+v, want foil and quantity 3", entries[0])
	}
	if entries[1].Quantity != 2 || entries[1].OriginalCondition != "SP" {
		t.Errorf("second row = %+v, want quantity 2 and SP", entries[1])
	}
	// The layout is the known product's row only: the next row has no id
	// column, so its notes are not read as one
	if entries[1].Card.ID == "kept" {
		t.Errorf("second row took id %q from the notes column", entries[1].Card.ID)
	}
}

// A page is someone else's HTML: a row with more cells than the header, or a
// header too short for the product-id layout, is read as far as it goes.
func TestReadCollectionPageReadsARowAsFarAsItGoes(t *testing.T) {
	quietUploadLog(t)

	for _, tt := range []struct {
		name string
		id   string
		row  []string
	}{
		{"more cells than the header", "9999", []string{"Counterspell", "Ice Age", "2", "extra", "and more"}},
		{"a known product under a short header", "1234", []string{"Counterspell", "Ice Age", "2"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			page := collectionPage([]string{"Name", "Set", "Quantity"}, map[string][]string{tt.id: tt.row}, []string{tt.id})
			entries, _, err := readCollectionPage(collectionParser(), page, uploadRowLimit)
			if err != nil {
				t.Fatalf("readCollectionPage: %v", err)
			}
			if len(entries) != 1 {
				t.Fatalf("read %d rows, want 1", len(entries))
			}
			if entries[0].Card.Edition != "Ice Age" || entries[0].Quantity != 2 {
				t.Errorf("row = %+v, want Ice Age, quantity 2", entries[0])
			}
		})
	}
}

// toCollectionServer sends every request to srv in place of TCGplayer.
type toCollectionServer struct {
	next http.RoundTripper
	srv  *url.URL
}

func (rt toCollectionServer) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme = rt.srv.Scheme
	req.URL.Host = rt.srv.Host
	req.Host = ""
	return rt.next.RoundTrip(req)
}

// useCollectionServer points the TCGplayer client at srv, with the given
// timeout, for one test.
func useCollectionServer(t *testing.T, srv *httptest.Server, timeout time.Duration) {
	t.Helper()
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	saved := tcgCollectionClient
	tcgCollectionClient = mtgban.NewHTTPClient(
		mtgban.WithHTTPTimeout(timeout),
		mtgban.WithHTTPRetries(0),
		mtgban.WithHTTPTransport(func(next http.RoundTripper) http.RoundTripper {
			return toCollectionServer{next: next, srv: target}
		}),
	)
	t.Cleanup(func() { tcgCollectionClient = saved })
}

const collectionLink = "https://store.tcgplayer.com/collection/view/1"

func TestLoadCollectionReadsThePage(t *testing.T) {
	quietUploadLog(t)

	header := []string{"Name", "Set", "Printing", "Condition", "Quantity", "Notes"}
	rows := map[string][]string{"9999": {"Counterspell", "Ice Age", "Normal", "LP", "2", ""}}
	page, err := io.ReadAll(collectionPage(header, rows, []string{"9999"}))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(page)
	}))
	defer srv.Close()
	useCollectionServer(t, srv, 30*time.Second)

	entries, name, err := loadCollection(context.Background(), collectionParser(), collectionLink, uploadRowLimit)
	if err != nil || name != "Fuzz's Collection" || len(entries) != 1 {
		t.Fatalf("got %d rows of %q, %v, want 1 row of Fuzz's Collection", len(entries), name, err)
	}
}

// A page that stalls mid-body is cut off by the client's timeout.
func TestLoadCollectionStalledBodyTimesOut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><head><title>`))
		err := http.NewResponseController(w).Flush()
		if err != nil {
			t.Error(err)
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer srv.Close()
	useCollectionServer(t, srv, 200*time.Millisecond)

	start := time.Now()
	_, _, err := loadCollection(context.Background(), collectionParser(), collectionLink, uploadRowLimit)
	if err == nil {
		t.Fatal("a stalled page read without error")
	}
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("stalled page took %v to fail, want about the 200ms timeout", elapsed)
	}
}

// A page past the cap is refused, not parsed as however many rows fit.
func TestLoadCollectionOversizePageErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(strings.Repeat(" ", maxCollectionPage+1)))
	}))
	defer srv.Close()
	useCollectionServer(t, srv, 30*time.Second)

	_, _, err := loadCollection(context.Background(), collectionParser(), collectionLink, uploadRowLimit)
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("got %v, want a page past maxCollectionPage refused", err)
	}
}

// TCGplayer's refusal is reported with its status, not parsed as a page.
func TestLoadCollectionRefusedErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "Forbidden", http.StatusForbidden)
	}))
	defer srv.Close()
	useCollectionServer(t, srv, 30*time.Second)

	_, _, err := loadCollection(context.Background(), collectionParser(), collectionLink, uploadRowLimit)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("got %v, want the 403 reported", err)
	}
}

// A collection that does not exist lands on TCGplayer's home page, which has
// no collection table.
func TestReadCollectionPageWithoutTableErrors(t *testing.T) {
	page := strings.NewReader(`<html><head><title>TCGplayer</title></head><body></body></html>`)
	_, _, err := readCollectionPage(collectionParser(), page, uploadRowLimit)
	if err == nil || !strings.Contains(err.Error(), "no TCGplayer collection") {
		t.Fatalf("got %v, want no collection found", err)
	}
}

// With a TCGplayer uploader configured, the page is asked of it by id.
func TestLoadCollectionGoesThroughTheProxy(t *testing.T) {
	quietUploadLog(t)

	header := []string{"Name", "Set", "Printing", "Condition", "Quantity", "Notes"}
	rows := map[string][]string{"9999": {"Counterspell", "Ice Age", "Normal", "LP", "2", ""}}
	page, err := io.ReadAll(collectionPage(header, rows, []string{"9999"}))
	if err != nil {
		t.Fatal(err)
	}
	var asked string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Path
		w.Write(page)
	}))
	defer srv.Close()
	useCollectionServer(t, srv, 30*time.Second)
	withInfrastructureConfig(t, "infrastructure.json")
	infrastructurePtr.Store(&infrastructure.Config{Uploader: map[string]string{"tcgplayer": "https://proxifier.test/tcgcollection/"}})

	entries, _, err := loadCollection(context.Background(), collectionParser(), collectionLink+"/extra", uploadRowLimit)
	if err != nil || len(entries) != 1 {
		t.Fatalf("got %d rows, %v, want 1 row", len(entries), err)
	}
	if asked != "/tcgcollection/1" {
		t.Errorf("asked for %q, want the proxy's /tcgcollection/1", asked)
	}
}

type fakeShareReader struct {
	share userstate.UploadShare
	found bool
	err   error
	asked []string
}

func (f *fakeShareReader) UploadShareByKey(_ context.Context, key, _ string) (userstate.UploadShare, bool, error) {
	f.asked = append(f.asked, key)
	return f.share, f.found, f.err
}

const goodShareKey = "AbCdEfGhIjKlMnOpQrStUv"

func TestLoadUploadShareRefusesBadKeys(t *testing.T) {
	rd := &fakeShareReader{found: true, share: userstate.UploadShare{Key: goodShareKey}}
	for _, key := range []string{"", "abc", "AbCdEfGhIjKlMnOpQrStU'", goodShareKey + "x"} {
		if _, found := loadUploadShare(context.Background(), rd, key); found {
			t.Errorf("%q found", key)
		}
	}
	if len(rd.asked) != 0 {
		t.Fatalf("store asked about %v", rd.asked)
	}
}

func TestLoadUploadShare(t *testing.T) {
	ctx := context.Background()
	if _, found := loadUploadShare(ctx, nil, goodShareKey); found {
		t.Fatal("found without a reader")
	}
	if _, found := loadUploadShare(ctx, &fakeShareReader{err: errors.New("down")}, goodShareKey); found {
		t.Fatal("found on a read error")
	}
	if _, found := loadUploadShare(ctx, &fakeShareReader{}, goodShareKey); found {
		t.Fatal("found an unknown key")
	}
	want := userstate.UploadShare{Key: goodShareKey, Rows: "uuid-1\t1\t\t\t\t\t", Buylist: true}
	got, found := loadUploadShare(ctx, &fakeShareReader{share: want, found: true}, goodShareKey)
	if !found || got != want {
		t.Fatalf("got %+v found %v", got, found)
	}
}

func TestWithSharedRowsKeepsEveryFieldButNotes(t *testing.T) {
	in := withSharedRows(uploadInput{textArea: "ignored"}, "uuid-1\t2\tNM\t1.50\tnote\tbox-1\t1\nuuid-2\t1\t\t\t\t\t")
	if !slices.Equal(in.hashes, []string{"uuid-1", "uuid-2"}) {
		t.Fatalf("hashes %v", in.hashes)
	}
	if !slices.Equal(in.hashesQtys, []string{"2", "1"}) || !slices.Equal(in.hashesCond, []string{"NM", ""}) ||
		!slices.Equal(in.hashesPrice, []string{"1.50", ""}) || !slices.Equal(in.hashesNotes, []string{"", ""}) ||
		!slices.Equal(in.hashesFrom, []string{"box-1", ""}) || !slices.Equal(in.hashesFromQtys, []string{"1", ""}) {
		t.Fatalf("fields %+v", in)
	}
	if in.textArea != "ignored" {
		t.Fatal("other input fields changed")
	}
	if !in.shared || in.rowsCap != 0 {
		t.Fatalf("shared %v, rowsCap %d: want a shared list, uncut", in.shared, in.rowsCap)
	}
}

// A share opens in the reader's own last mode, whatever the sharer's, and
// in retail for a reader without the buylist grant.
func TestShareOpensInTheReadersMode(t *testing.T) {
	cards := twoCards(t)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	savedSrc, savedLog := uploadShareSource, LogPages["Upload"]
	t.Cleanup(func() { uploadShareSource, LogPages["Upload"] = savedSrc, savedLog })
	LogPages["Upload"] = log.New(io.Discard, "", 0)

	cases := []struct {
		name         string
		grant        bool
		shareBuylist bool
		cookie       string
		want         string
	}{
		{"last mode buylist, retail share", true, false, "true", "Buylist mode"},
		{"last mode retail, buylist share", true, true, "false", "Retail mode"},
		{"no last mode, buylist share", true, true, "", "Retail mode"},
		{"no grant", false, true, "true", "Retail mode"},
	}
	for _, tc := range cases {
		// Signature checks on with no signature to read are a reader without the grant
		withSigMode(t, true, !tc.grant)
		share := userstate.UploadShare{Key: goodShareKey, Rows: cards[0] + "\t1\t\t\t\t\t", Buylist: tc.shareBuylist, ExpiresAt: time.Now().Add(time.Hour)}
		uploadShareSource = func() uploadShareReader { return &fakeShareReader{share: share, found: true} }
		req := httptest.NewRequest(http.MethodGet, "/upload?share="+goodShareKey, nil)
		if tc.cookie != "" {
			req.AddCookie(&http.Cookie{Name: "uploadMode", Value: tc.cookie})
		}
		rec := httptest.NewRecorder()
		testSite.Upload(rec, req)
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s: page lacks %q", tc.name, tc.want)
		}
	}
}

func TestUploadShareSourceNilWithoutClient(t *testing.T) {
	saved := UserStateDB
	t.Cleanup(func() { UserStateDB = saved })
	UserStateDB = nil
	if rd := uploadShareSource(); rd != nil {
		t.Fatalf("reader %#v, want a nil interface", rd)
	}
}

type shareTestReader struct {
	share userstate.UploadShare
	found bool
}

func (f shareTestReader) UploadShareByKey(context.Context, string, string) (userstate.UploadShare, bool, error) {
	return f.share, f.found, nil
}

// shareRows packs n rows the way the page does.
func shareRows(n int) string {
	lines := make([]string, n)
	for i := range lines {
		lines[i] = fmt.Sprintf("uuid-%d\t1\t\t\t\t\t", i)
	}
	return strings.Join(lines, "\n")
}

// openShare serves GET /upload?share=, with query after it, as a signed-in
// Pioneer reader, who has Upload but no buylist grant, and returns the
// response.
func openShare(t *testing.T, rd uploadShareReader, query string) *httptest.ResponseRecorder {
	t.Helper()
	withSigMode(t, true, true)
	savedSrc := uploadShareSource
	t.Cleanup(func() { uploadShareSource = savedSrc })
	uploadShareSource = func() uploadShareReader { return rd }
	savedLogs := LogPages
	t.Cleanup(func() { LogPages = savedLogs })
	LogPages = map[string]*log.Logger{"Upload": log.New(io.Discard, "", 0)}

	r := httptest.NewRequest(http.MethodGet, "/upload?share="+goodShareKey+query, nil)
	user := &pledge.User{FullName: "A", Email: nextShareEmail(), EmailVerified: true}
	r.AddCookie(&http.Cookie{Name: "BAN_SIG", Value: sign("Pioneer", user, map[string]map[string]string{"Upload": {}}, time.Hour)})
	rec := httptest.NewRecorder()
	testSite.Upload(rec, r)
	return rec
}

// The body is counted for data-hash= rather than exposing the page vars.
func TestUploadOpensAShare(t *testing.T) {
	share := userstate.UploadShare{Key: goodShareKey, Rows: shareRows(3), Buylist: true}
	rec := openShare(t, shareTestReader{share: share, found: true}, "")
	body := rec.Body.String()
	for _, want := range []string{"Results from a shared list", "Retail mode", "upload-share-link"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q", want)
		}
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "gdocURL" {
			t.Errorf("share set the %s cookie", c.Name)
		}
	}
}

// A shared list is read whole, past the reader's own row cap, and a tier
// without Get CSV is offered the share's own CSV.
func TestUploadShowsAWholeSharePastTheReadersRows(t *testing.T) {
	share := userstate.UploadShare{Key: goodShareKey, Rows: shareRows(MaxUploadEntries + 5)}
	body := openShare(t, shareTestReader{share: share, found: true}, "").Body.String()
	if strings.Contains(body, "Input truncated") {
		t.Error("the share was cut at the reader's rows")
	}
	if n := strings.Count(body, "data-hash="); n != MaxUploadEntries+5 {
		t.Errorf("%d rows rendered, want %d", n, MaxUploadEntries+5)
	}
	if want := `href="/upload?share=` + goodShareKey + `&amp;download=true"`; !strings.Contains(body, want) {
		t.Errorf("body lacks the share's CSV, %s", want)
	}
}

// That CSV comes from the uploader, every row priced as the page prices
// them, for a reader whose tier has no Get CSV.
func TestUploadSharedCSVForATierWithoutCSV(t *testing.T) {
	ids := sharedIDs(t, MaxUploadEntries+5)
	share := userstate.UploadShare{Key: goodShareKey, Rows: sharedRowsOf(ids)}
	rec := openShare(t, shareTestReader{share: share, found: true}, "&download=true")
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "ban_prices.csv") {
		t.Fatalf("status %d, headers %v; want the CSV", rec.Code, rec.Header())
	}
	if lines := strings.Count(strings.TrimSpace(rec.Body.String()), "\n"); lines != len(ids) {
		t.Errorf("CSV holds %d rows, want %d", lines, len(ids))
	}
}

func TestUploadSaysADeadShareIsGone(t *testing.T) {
	body := openShare(t, shareTestReader{}, "").Body.String()
	if !strings.Contains(body, uploadShareMissingMsg) {
		t.Error("body lacks the dead-link message")
	}
	if strings.Contains(body, "problem uploading") {
		t.Error("dead link blamed on an upload")
	}
	if strings.Contains(body, "data-hash=") {
		t.Error("rows rendered for a dead link")
	}
}

// A share's notes stay with the owner. The note is written verbatim into
// the reader's CSV, so an owner could hand every reader a link, or a
// spreadsheet formula, under the site's own wording.
func TestSharedRowsCarryNoNotes(t *testing.T) {
	rows := "uuid-1\t1\tNM\t12.00\thttps://attacker.example/login?next=1\t\t\n" +
		"uuid-2\t2\tSP\t3.00\t=HYPERLINK(\"https://attacker.example\",\"open\")\t\t"
	in := withSharedRows(uploadInput{}, rows)
	entries, err := loadHashes(in.hashes, in.hashesQtys, in.hashesCond, in.hashesPrice,
		in.hashesNotes, in.hashesFrom, in.hashesFromQtys)
	if err != nil || len(entries) != 2 {
		t.Fatalf("loadHashes: %d entries, %v", len(entries), err)
	}
	for i, entry := range entries {
		if entry.Notes != "" {
			t.Errorf("row %d carries the owner's note %q", i, entry.Notes)
		}
	}
	// The rest of the row still arrives.
	if entries[0].OriginalPrice != 12 || entries[0].Quantity != 1 || entries[0].OriginalCondition != "NM" ||
		entries[1].OriginalPrice != 3 || entries[1].Quantity != 2 || entries[1].OriginalCondition != "SP" {
		t.Fatalf("other fields lost: %+v", entries)
	}
}

// The condition column is the other free text a reader's CSV copies as it
// is, so a shared row keeps one of the five grades or nothing.
func TestSharedRowsKeepOnlyKnownConditions(t *testing.T) {
	rows := "uuid-1\t1\t=HYPERLINK(\"https://attacker.example\",\"open\")\t\t\t\t\n" +
		"uuid-2\t1\tNM\t\t\t\t\nuuid-3\t1\tPO\t\t\t\t\nuuid-4\t1\tnm\t\t\t\t\nuuid-5\t1\t\t\t\t\t"
	in := withSharedRows(uploadInput{}, rows)
	entries, err := loadHashes(in.hashes, in.hashesQtys, in.hashesCond, in.hashesPrice,
		in.hashesNotes, in.hashesFrom, in.hashesFromQtys)
	if err != nil || len(entries) != 5 {
		t.Fatalf("loadHashes: %d entries, %v", len(entries), err)
	}
	want := []string{"", "NM", "PO", "", ""}
	for i, entry := range entries {
		if string(entry.OriginalCondition) != want[i] {
			t.Errorf("row %d condition %q, want %q", i, entry.OriginalCondition, want[i])
		}
	}
}

// matchKeys is the sort keys of the printing name and edition match.
func matchKeys(t *testing.T, b *matcher.Backend, name, edition string, foil bool) uploadsort.Keys {
	t.Helper()
	id, err := b.Match(&matcher.InputCard{Name: name, Edition: edition, Foil: foil})
	if err != nil {
		t.Fatalf("%s (%s): %v", name, edition, err)
	}
	return uploadsort.For(b, id)
}

func TestUploadSortKeysOrderMagicPrintings(t *testing.T) {
	skipWithoutDatastore(t)
	t.Parallel()
	b := backend()

	// One color in Magic's order, then two, then none: colorless cards,
	// artifacts, lands
	colors := []string{
		matchKeys(t, b, "Swords to Plowshares", "Ice Age", false).Color,
		matchKeys(t, b, "Counterspell", "Ice Age", false).Color,
		matchKeys(t, b, "Lightning Bolt", "Magic 2010", false).Color,
		matchKeys(t, b, "Lightning Helix", "Ravnica: City of Guilds", false).Color,
		matchKeys(t, b, "Kozilek, Butcher of Truth", "Rise of the Eldrazi", false).Color,
		matchKeys(t, b, "Sol Ring", "Commander 2021", false).Color,
		matchKeys(t, b, "Seat of the Synod", "Mirrodin", false).Color,
	}
	for i := 1; i < len(colors); i++ {
		if colors[i-1] >= colors[i] {
			t.Errorf("colors out of order: %q", colors)
		}
	}
	// An artifact land files with the other lands
	tower := matchKeys(t, b, "Command Tower", "Commander 2021", false).Color
	if tower != colors[len(colors)-1] {
		t.Errorf("Command Tower filed as %q, Seat of the Synod as %q", tower, colors[len(colors)-1])
	}

	alpha := matchKeys(t, b, "Lightning Bolt", "Limited Edition Alpha", false)
	m10 := matchKeys(t, b, "Lightning Bolt", "Magic 2010", false)
	if !strings.HasPrefix(alpha.Set, "1993-") || alpha.Set >= m10.Set {
		t.Errorf("Alpha's set key %q not before M10's %q", alpha.Set, m10.Set)
	}

	// A later drop files under its set's date, released on its own
	sld, err := b.Match(&matcher.InputCard{Name: "Archaeomancer", Edition: "Secret Lair Drop", Variation: "2242"})
	if err != nil {
		t.Fatal(err)
	}
	drop := uploadsort.For(b, sld)
	if !strings.HasPrefix(drop.Set, "2019-12-02 ") || drop.Release != "2025-12-01" {
		t.Errorf("Secret Lair drop's set key %q, release %q", drop.Set, drop.Release)
	}

	foil := matchKeys(t, b, "Lightning Bolt", "Magic 2010", true)
	if !strings.HasPrefix(m10.Finish, "0 ") || !strings.HasPrefix(foil.Finish, "1 ") {
		t.Errorf("finishes %q and %q, want nonfoil before foil", m10.Finish, foil.Finish)
	}

	// Rarest first, compared as numbers as the page does
	mythic := matchKeys(t, b, "Jace, the Mind Sculptor", "Worldwake", false)
	common := matchKeys(t, b, "Lightning Bolt", "Magic 2010", false)
	mythicRank, errM := strconv.Atoi(mythic.Rarity)
	commonRank, errC := strconv.Atoi(common.Rarity)
	if errM != nil || errC != nil || mythicRank >= commonRank {
		t.Errorf("mythic rank %q, common rank %q, want the mythic first", mythic.Rarity, common.Rarity)
	}
	if m10.Name != "lightning bolt" || m10.Number == "" {
		t.Errorf("name %q, number %q", m10.Name, m10.Number)
	}
}

// Another game's colors and rarities come from its own backend, with no list
// in this repository.
func TestUploadSortKeysFollowAnotherGamesOrder(t *testing.T) {
	t.Parallel()
	b := gameDatastore(t, "lorcana").backend
	if len(b.Colors) < 2 {
		t.Fatalf("lorcana lists colors %q", b.Colors)
	}

	byColor := map[string]string{}
	ranked := 0
	for id, co := range b.UUIDs {
		keys := uploadsort.For(b, id)
		if keys.Rarity != "" {
			ranked++
		}
		if len(co.Colors) == 1 && byColor[co.Colors[0]] == "" {
			byColor[co.Colors[0]] = keys.Color
		}
	}
	if ranked == 0 {
		t.Error("no lorcana printing has a ranked rarity")
	}
	first, second := byColor[b.Colors[0]], byColor[b.Colors[1]]
	if first == "" || second == "" || first >= second {
		t.Errorf("%s files as %q, %s as %q: want the game's order", b.Colors[0], first, b.Colors[1], second)
	}
}

// A sealed product files under its own release date, where it has one apart
// from its set's.
func TestUploadSortKeysDateSealedProducts(t *testing.T) {
	skipWithoutDatastore(t)
	t.Parallel()
	b := backend()

	checked := 0
	for id, co := range b.UUIDs {
		if !co.Sealed || co.OriginalReleaseDate == "" {
			continue
		}
		set, err := b.GetSet(co.SetCode)
		if err != nil || set.ReleaseDate == co.OriginalReleaseDate {
			continue
		}
		keys := uploadsort.For(b, id)
		if keys.Release != co.OriginalReleaseDate || !strings.HasPrefix(keys.Set, set.ReleaseDate+" ") {
			t.Fatalf("%s: release %q, set %q; want %s and %s", co.Name, keys.Release, keys.Set, co.OriginalReleaseDate, set.ReleaseDate)
		}
		checked++
	}
	if checked == 0 {
		t.Error("no sealed product released apart from its set")
	}
}

// TestUploadSortKeysTCGLow prices a single at TCGLow and a sealed product at
// TCGSealed, with no key for a card neither sells, an unpriced listing or a
// row that matched nothing.
func TestUploadSortKeysTCGLow(t *testing.T) {
	b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Alpha", "1"}, {"Beta", "2"}, {"Gamma", "3"}, {"Delta", "4"}})
	seller := func(shorthand string, prices map[string]float64) mtgban.Seller {
		inv := mtgban.InventoryRecord{}
		for id, price := range prices {
			inv[id] = []mtgban.InventoryEntry{{Conditions: mtgban.NM, Price: price}}
		}
		return mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: shorthand})
	}
	p := newPrices(nil, []mtgban.Seller{
		seller("TCGLow", map[string]float64{"FIXTUREA-1": 12.5, "FIXTUREA-3": 0, "FIXTUREA-4": 4}),
		seller("TCGSealed", map[string]float64{"FIXTUREA-box": 100}),
	}, nil, scraperIndex{})

	keys := uploadSortKeys(b, p, []UploadEntry{
		{CardID: "FIXTUREA-1"}, {CardID: "FIXTUREA-2"}, {CardID: "FIXTUREA-3"}, {CardID: "FIXTUREA-box"},
		{CardID: "FIXTUREA-4", MismatchError: errors.New("no match")},
	})
	for id, want := range map[string]string{
		"FIXTUREA-1": "12.50", "FIXTUREA-2": "", "FIXTUREA-3": "", "FIXTUREA-box": "100.00", "FIXTUREA-4": "",
	} {
		if keys[id].TCGLow != want {
			t.Errorf("%s: TCGplayer Low %q, want %q", id, keys[id].TCGLow, want)
		}
	}
	if keys["FIXTUREA-1"].Name != "alpha" {
		t.Errorf("the priced card lost its other keys: %+v", keys["FIXTUREA-1"])
	}
}

// TestSortStoreOrder lays real tables out by their stores' invoices: Mint
// buylist order 6072 from the printings' own sets and frames, CK sell order
// 160597924 from CK's fields on its buylist entries, and SCG, and ABU before
// its entries carry its fields, as they came.
func TestSortStoreOrder(t *testing.T) {
	skipWithoutDatastore(t)

	mint := []string{
		"091c88e3-0ea6-5d37-b3f7-7fa01e86da5d",   // Selective Memory, Worldwake
		"0b922fe8-0130-5a97-bea1-141f9e6705f4",   // Kiora Bests the Sea God, Theros Beyond Death
		"7bd8dbc4-ca8f-5895-926e-f071b78d3bbd",   // Tortured Existence, The List
		"e6456927-05f5-5682-a76d-f9df6caaedef",   // Archon of Emeria, Zendikar Rising
		"fd36161f-e1c8-5c22-87ef-7b90694c72a7",   // Shalai and Hallar, March of the Machine Commander
		"8387d9f9-cb2c-5485-8b9b-ebe5e86e105b_f", // Lurking Skirge, Urza's Legacy foil
		"157b7cc9-d634-5a18-b749-5c0815355815_f", // Bear's Companion, Khans of Tarkir foil
		"2ecba824-4c05-5cdf-8377-e46e4b9d757e_f", // Cursed Totem, Modern Horizons 2 foil
		"4209e887-b83d-593f-8a1c-381e4c8b8521",   // Wish (Extended Art), Adventures in the Forgotten Realms
	}
	ck := []string{
		"d911812a-7531-5935-a707-0a7240629679_f", // Wine of Blood and Iron, Saviors of Kamigawa foil
		"f4c730c1-39d6-5b43-b623-18f7e5c88a19_f", // Lord Windgrace, oversized
	}
	currentIDs(backend(), mint)
	currentIDs(backend(), ck)
	ckList := mtgban.BuylistRecord{}
	ckList.Add(ck[0], &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1, CustomFields: map[string]string{"CKEdition": "Saviors of Kamigawa", "CKTitle": "Wine of Blood and Iron", "CKFoil": "true"}})
	ckList.Add(ck[1], &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1, CustomFields: map[string]string{"CKEdition": "Commander 2018", "CKTitle": "Lord Windgrace (Oversized Foil)", "CKFoil": "true"}})
	mintList := mtgban.BuylistRecord{}
	for _, id := range mint {
		mintList.Add(id, &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1})
	}
	withPrices(t, nil, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(ckList, mtgban.ScraperInfo{Shorthand: "CK"}),
		mtgban.NewVendorFromBuylist(mintList, mtgban.ScraperInfo{Shorthand: "MMC"}),
		mtgban.NewVendorFromBuylist(mintList, mtgban.ScraperInfo{Shorthand: "ABUGames"}),
	})

	reversed := func(ids []string) []OptimizedUploadEntry {
		var entries []OptimizedUploadEntry
		for _, id := range slices.Backward(ids) {
			entries = append(entries, OptimizedUploadEntry{CardID: id})
		}
		return entries
	}
	results := map[string][]OptimizedUploadEntry{
		"MMC":      reversed(mint),
		"CK":       reversed(ck),
		"SCG":      reversed(ck),
		"ABUGames": reversed(mint),
	}
	sortStoreOrder(backend(), currentPrices(), results)

	scg := slices.Clone(ck)
	slices.Reverse(scg)
	abu := slices.Clone(mint)
	slices.Reverse(abu)
	for store, want := range map[string][]string{"MMC": mint, "CK": ck, "SCG": scg, "ABUGames": abu} {
		var got []string
		for _, entry := range results[store] {
			got = append(got, entry.CardID)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s laid out as %q, want %q", store, got, want)
		}
	}
}

func TestUploadTabLabel(t *testing.T) {
	tests := []struct {
		query    string
		isFile   bool
		quantity int
		want     string
	}{
		{"File 1.csv", true, 10, "File 1"},
		{"collection.xlsx", true, 10, "collection"},
		{".csv", true, 10, ".csv"},
		{"Deck v1.2", false, 10, "Deck v1.2"},
		{"pasted text", false, 42, "42 cards"},
		{"hashes", false, 3, "3 cards"},
		{"a shared list", false, 7, "7 cards"},
		{"a shared list", false, 1, "1 card"},
		{"remote URL", false, 5, "5 cards"},
		{"A very long spreadsheet name indeed", false, 1, "A very long spreadsheet…"},
	}
	for _, tc := range tests {
		got := uploadTabLabel(tc.query, tc.isFile, tc.quantity)
		if got != tc.want {
			t.Errorf("uploadTabLabel(%q, %v, %d) = %q, want %q", tc.query, tc.isFile, tc.quantity, got, tc.want)
		}
	}
}

// sealedProducts finds one product the datastore can open and one it cannot,
// so the tests name neither by uuid: a pinned product would make them fail for
// having been reprinted rather than for being wrong.
func sealedProducts(t *testing.T) (withDeck, withoutDeck string) {
	t.Helper()
	for _, code := range backend().GetAllSets() {
		set, err := backend().GetSet(code)
		if err != nil {
			continue
		}
		for _, product := range set.SealedProduct {
			if sealed.HasDecklist(backend(), code, product.UUID) {
				if withDeck == "" {
					withDeck = product.UUID
				}
			} else if withoutDeck == "" {
				withoutDeck = product.UUID
			}
			if withDeck != "" && withoutDeck != "" {
				return withDeck, withoutDeck
			}
		}
	}
	return withDeck, withoutDeck
}

// The quantity travels into the contents: two of a precon is two of every card
// in it.
func TestUnpackSealedCarriesTheQuantityInside(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, _ := sealedProducts(t)
	if sealed == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}

	out, _ := unpackSealed(backend(), []UploadEntry{{CardID: sealed, Quantity: 3, HasQuantity: true}})
	for _, entry := range out {
		if entry.Unpacked {
			continue
		}
		if entry.Quantity != 3 {
			t.Fatalf("%s came out at %d, want 3", entry.CardID, entry.Quantity)
		}
	}
}

// The view holds what came out of the boxes and nothing else: the products
// that opened, marked as opened, and their contents. A loose card, a product
// with nothing to open, and a row that never matched are all left out - they
// say nothing about what is inside a box, and keeping them is what would make
// a card held both loose and inside one read as two.
func TestUnpackSealedHoldsOnlyWhatCameOutOfTheBoxes(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, booster := sealedProducts(t)
	if sealed == "" || booster == "" {
		t.Skip("this datastore lacks one of the two product kinds")
	}
	loose := backend().GetUUIDs()[0]

	out, _ := unpackSealed(backend(), []UploadEntry{
		{CardID: loose, Quantity: 1, HasQuantity: true},
		{CardID: booster, Quantity: 1, HasQuantity: true},
		{CardID: "", Quantity: 1},
		{CardID: sealed, Quantity: 1, HasQuantity: true},
	})

	if len(out) < 2 {
		t.Fatalf("got %d rows, want the opened product and its contents", len(out))
	}
	for _, entry := range out {
		switch entry.CardID {
		case loose:
			t.Error("a loose card is in a view that is meant to hold box contents")
		case booster:
			t.Error("a product that could not be opened is in the view")
		case "":
			t.Error("an unmatched row is in the view")
		}
	}

	// What is left is the product, marked as opened, and what it held.
	if out[0].CardID != sealed || !out[0].Unpacked {
		t.Errorf("the view starts with %q (unpacked=%v), want the opened product",
			out[0].CardID, out[0].Unpacked)
	}
	for _, entry := range out[1:] {
		if entry.Unpacked {
			t.Errorf("%s is marked as opened, but it is one of the contents", entry.CardID)
			break
		}
	}
}

// The opened product keeps its row, ahead of what it became, and is marked so
// nothing counts it: it is not one of the cards, it is where they came from.
func TestUnpackSealedKeepsTheProductAsAGhost(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, _ := sealedProducts(t)
	if sealed == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}

	out, _ := unpackSealed(backend(), []UploadEntry{{CardID: sealed, Quantity: 1, HasQuantity: true}})
	if len(out) < 2 {
		t.Fatalf("got %d rows, want the product and its contents", len(out))
	}
	if out[0].CardID != sealed || !out[0].Unpacked {
		t.Errorf("the list starts with %q (unpacked=%v), want the opened product",
			out[0].CardID, out[0].Unpacked)
	}
	for _, entry := range out[1:] {
		if entry.Unpacked {
			t.Errorf("%s is marked as opened, but it is one of the contents", entry.CardID)
			break
		}
	}
}

// Adding up is the merge's job, and the handler runs it next - so two of a
// product is two of every card in it, and a card the decklist holds twice is
// held twice again.
func TestUnpackSealedAddsUpThroughTheMerge(t *testing.T) {
	skipWithoutDatastore(t)
	productUUID, _ := sealedProducts(t)
	if productUUID == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}
	co, err := backend().GetUUID(productUUID)
	if err != nil {
		t.Fatal(err)
	}
	picks, err := sealed.ProductDecklist(backend(), co.SetCode, co.UUID)
	if err != nil || len(picks) == 0 {
		t.Skipf("the chosen product does not open: %v", err)
	}

	unpacked, _ := unpackSealed(backend(), []UploadEntry{
		{CardID: productUUID, Quantity: 2, HasQuantity: true},
	})
	merged := docparse.MergeIdenticalEntries(unpacked)

	// Two of the product is two of everything in it, however the decklist
	// spreads them across rows.
	var total int
	var ghosts int
	for _, entry := range merged {
		if entry.Unpacked {
			ghosts++
			continue
		}
		total += entry.Quantity
	}
	if want := 2 * len(picks); total != want {
		t.Errorf("the contents add up to %d, want %d", total, want)
	}
	if ghosts != 1 {
		t.Errorf("the opened product appears %d times after the merge, want 1", ghosts)
	}
}

// The count is what decides whether the offer is made, and it counts only what
// can actually be opened.
func TestUnpackableSealedCountsOnlyDecklists(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, booster := sealedProducts(t)
	if sealed == "" || booster == "" {
		t.Skip("this datastore lacks one of the two product kinds")
	}
	loose := backend().GetUUIDs()[0]

	got := unpackableSealed(backend(), []UploadEntry{
		{CardID: loose}, {CardID: booster}, {CardID: sealed}, {CardID: ""},
	})
	if got != 1 {
		t.Errorf("counted %d openable rows, want 1", got)
	}
}

func mustCard(t *testing.T, uuid string) *matcher.CardObject {
	t.Helper()
	co, err := backend().GetUUID(uuid)
	if err != nil {
		t.Fatal(err)
	}
	return co
}

// Taking the offer retires it: the product left behind is marked as opened, so
// nothing counts it as something still to open.
func TestUnpackOfferRetiresItself(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, _ := sealedProducts(t)
	if sealed == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}
	entries := []UploadEntry{{CardID: sealed, Quantity: 1, HasQuantity: true}}

	if unpackableSealed(backend(), entries) != 1 {
		t.Fatal("the offer is not made for a product that can be opened")
	}
	unpacked, _ := unpackSealed(backend(), entries)
	if got := unpackableSealed(backend(), unpacked); got != 0 {
		t.Errorf("the offer is still made %d times after being taken", got)
	}

	// And a second pass hands the list back rather than a second helping of
	// contents: the product is marked, and the cards it became are not
	// products.
	again, _ := unpackSealed(backend(), unpacked)
	if len(again) != len(unpacked) {
		t.Errorf("unpacking twice turned %d rows into %d", len(unpacked), len(again))
	}
}

// The setting asks for this on every upload, so a list holding nothing that
// can be opened has to come back as it went in.
func TestUnpackSealedLeavesAListWithNothingToOpen(t *testing.T) {
	skipWithoutDatastore(t)
	_, booster := sealedProducts(t)
	entries := []UploadEntry{
		{CardID: backend().GetUUIDs()[0], Quantity: 1, HasQuantity: true},
		{CardID: booster, Quantity: 1, HasQuantity: true},
	}

	out, _ := unpackSealed(backend(), entries)
	if len(out) != len(entries) {
		t.Fatalf("a list with nothing to open came back with %d of its %d rows", len(out), len(entries))
	}
	for i := range out {
		if out[i].CardID != entries[i].CardID {
			t.Errorf("row %d changed from %q to %q", i, entries[i].CardID, out[i].CardID)
		}
	}
}

// Every card that came out of a product says which one, so the export can
// too - the CSV already has a Notes column, and this is what fills it.
func TestUnpackSealedNamesTheProductEachCardCameFrom(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, _ := sealedProducts(t)
	if sealed == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}
	product, err := backend().GetUUID(sealed)
	if err != nil {
		t.Fatal(err)
	}

	out, _ := unpackSealed(backend(), []UploadEntry{{CardID: sealed, Quantity: 1, HasQuantity: true}})
	for _, entry := range out {
		if entry.Unpacked {
			continue
		}
		if entry.Notes != product.Name {
			t.Fatalf("%s says it came from %q, want %q", entry.CardID, entry.Notes, product.Name)
		}
	}
}

// The provenance survives a re-submission, which is the round trip every
// export takes: the rows go back as hashes, and anything not carried with them
// is lost.
func TestLoadHashesCarriesTheNotes(t *testing.T) {
	entries, err := loadHashes(
		[]string{"card-1", "card-2"},
		[]string{"2", "1"},
		nil, nil,
		[]string{"A Precon", "A Precon"},
		[]string{"box-a", "box-a"},
		[]string{"2", "2"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
	for _, entry := range entries {
		if entry.Notes != "A Precon" {
			t.Errorf("%s lost its note: %q", entry.CardID, entry.Notes)
		}
		if entry.UnpackedFrom != "box-a" || entry.UnpackedQuantity != 2 {
			t.Errorf("%s came back from %q x%d, want box-a x2",
				entry.CardID, entry.UnpackedFrom, entry.UnpackedQuantity)
		}
	}
}

// A row posted back with no count, or none the page can use, is one copy.
func TestLoadHashesQuantity(t *testing.T) {
	for qty, want := range map[string]int{"3": 3, "1": 1, "0": 1, "": 1, "x": 1} {
		entries, err := loadHashes([]string{"card-1"}, []string{qty}, nil, nil, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !entries[0].HasQuantity || entries[0].Quantity != want {
			t.Errorf("%q reads as %d copies (has=%v), want %d", qty, entries[0].Quantity, entries[0].HasQuantity, want)
		}
	}
}

// A row with no note is unaffected, and a short notes list does not read past
// its end.
func TestLoadHashesToleratesMissingNotes(t *testing.T) {
	entries, err := loadHashes([]string{"card-1", "card-2"}, nil, nil, nil,
		[]string{"only one"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if entries[0].Notes != "only one" || entries[1].Notes != "" {
		t.Errorf("got %q and %q, want the note applied to the first row only",
			entries[0].Notes, entries[1].Notes)
	}
}

// The sections are the unpacked view: one per opened product, holding the
// cards that came out of that one and nothing else.
func TestUnpackedSectionsGatherEachProduct(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, _ := sealedProducts(t)
	if sealed == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}
	entries, _ := unpackSealed(backend(), []UploadEntry{{CardID: sealed, Quantity: 1, HasQuantity: true}})

	sections := buildUnpackedSections(entries, map[string]*unpackedTally{})
	if len(sections) != 1 {
		t.Fatalf("got %d sections, want one per opened product", len(sections))
	}
	if sections[0].Product.CardID != sealed {
		t.Errorf("the section is headed by %q, want the product %q",
			sections[0].Product.CardID, sealed)
	}
	if len(sections[0].Entries) != len(entries)-1 {
		t.Errorf("the section holds %d of the %d cards that came out",
			len(sections[0].Entries), len(entries)-1)
	}
	for _, entry := range sections[0].Entries {
		if entry.Unpacked {
			t.Error("the product is in its own section as one of the cards")
		}
		if entry.UnpackedFrom != sealed {
			t.Errorf("%s is filed under %q, want %q", entry.CardID, entry.UnpackedFrom, sealed)
		}
	}
}

// Sorting reorders the whole list and the categories split it in two, so the
// only thing holding a card to its box is the uuid it carries.
func TestUnpackedSectionsSurviveAReorder(t *testing.T) {
	first := UploadEntry{CardID: "boxA", Unpacked: true}
	second := UploadEntry{CardID: "boxB", Unpacked: true}
	scrambled := []UploadEntry{
		{CardID: "card2", UnpackedFrom: "boxB"},
		first,
		{CardID: "card1", UnpackedFrom: "boxA"},
		second,
		{CardID: "card3", UnpackedFrom: "boxA"},
	}

	sections := buildUnpackedSections(scrambled, map[string]*unpackedTally{})
	if len(sections) != 2 {
		t.Fatalf("got %d sections, want 2", len(sections))
	}
	// Ordered by the first mention, which is the sorted order the reader asked
	// for rather than the order the products were uploaded in.
	if sections[0].Product.CardID != "boxB" || sections[1].Product.CardID != "boxA" {
		t.Errorf("sections came out as %q then %q", sections[0].Product.CardID, sections[1].Product.CardID)
	}
	if len(sections[1].Entries) != 2 {
		t.Errorf("boxA kept %d of its 2 cards", len(sections[1].Entries))
	}
}

// A card in two precons is held once by each, so the merge has to stop
// collapsing across products - otherwise one of the two sections loses it.
func TestUnpackedSectionsKeepACardHeldByTwoProducts(t *testing.T) {
	merged := docparse.MergeIdenticalEntries([]UploadEntry{
		{CardID: "boxA", Unpacked: true},
		{CardID: "staple", UnpackedFrom: "boxA", Quantity: 1, HasQuantity: true},
		{CardID: "boxB", Unpacked: true},
		{CardID: "staple", UnpackedFrom: "boxB", Quantity: 1, HasQuantity: true},
	})

	sections := buildUnpackedSections(merged, map[string]*unpackedTally{})
	if len(sections) != 2 {
		t.Fatalf("got %d sections, want 2", len(sections))
	}
	for _, section := range sections {
		if len(section.Entries) != 1 {
			t.Fatalf("%s holds %d cards, want the one staple",
				section.Product.CardID, len(section.Entries))
		}
		if got := section.Entries[0].Quantity; got != 1 {
			t.Errorf("%s holds %d of the staple, want 1", section.Product.CardID, got)
		}
	}

	// The same card twice over is still merged when it came out of the same
	// box, which is the behaviour every other upload relies on.
	same := docparse.MergeIdenticalEntries([]UploadEntry{
		{CardID: "staple", UnpackedFrom: "boxA", Quantity: 1, HasQuantity: true},
		{CardID: "staple", UnpackedFrom: "boxA", Quantity: 1, HasQuantity: true},
	})
	if len(same) != 1 || same[0].Quantity != 2 {
		t.Errorf("two of a card from one box came out as %d rows", len(same))
	}
}

// Get CSV splits an All view into two files, one per category. An unpacked
// list has no such seam - the split would be two requests for the same rows,
// the second cancelling the first mid-download, which is how the export came
// back as the uploader page instead of a file.
func TestUnpackedResultsExportAsOneFile(t *testing.T) {
	view, tabs, all := resultView(2, true, true, false)
	if view != "singles" {
		t.Errorf("an unpacked list opens on %q, want the one view it has", view)
	}
	if all {
		t.Error("an unpacked list offers an All tab, which splits the export in two")
	}
	if tabs {
		t.Error("an unpacked list offers a bar to switch between sections it does not have")
	}

	// Every other list decides as it always did.
	for _, tt := range []struct {
		name                      string
		singles, sealed, notFound bool
		wantView                  string
		wantTabs, wantAll         bool
	}{
		{"both", true, true, false, "all", true, true},
		{"singles and strays", true, false, true, "singles", true, false},
		{"sealed only", false, true, false, "sealed", false, false},
		{"nothing matched", false, false, true, "notfound", false, false},
	} {
		view, tabs, all := resultView(0, tt.singles, tt.sealed, tt.notFound)
		if view != tt.wantView || tabs != tt.wantTabs || all != tt.wantAll {
			t.Errorf("%s: got (%q, tabs=%v, all=%v), want (%q, tabs=%v, all=%v)",
				tt.name, view, tabs, all, tt.wantView, tt.wantTabs, tt.wantAll)
		}
	}
}

// The row list travels as one form value. Five parallel arrays cost five
// values a row, and the form parser counts values: it stops at 10,000 and
// hands back an empty form rather than a short one.
func TestSplitRowsUnpacksTheRowList(t *testing.T) {
	hashes, qtys, cond, prices, notes, from, fromQtys, cut := splitRows(
		"uuid-a\t2\tNM\t1.50\tA Precon\tbox-a\t2\n" +
			"uuid-b\t1\t\t0\t\t\t\n" +
			"\n" +
			"uuid-c\t3\tSP\t9.99\tAnother Precon\tbox-b\t1\n")

	if len(hashes) != 3 {
		t.Fatalf("got %d rows, want 3 (the empty line is not one)", len(hashes))
	}
	if cut {
		t.Error("three rows came back as cut")
	}
	if hashes[0] != "uuid-a" || qtys[0] != "2" || cond[0] != "NM" ||
		prices[0] != "1.50" || notes[0] != "A Precon" {
		t.Errorf("first row came back as %q %q %q %q %q",
			hashes[0], qtys[0], cond[0], prices[0], notes[0])
	}
	if notes[1] != "" || cond[1] != "" {
		t.Errorf("a row with empty fields came back as %q %q", cond[1], notes[1])
	}
	if hashes[2] != "uuid-c" || notes[2] != "Another Precon" {
		t.Errorf("the row after the empty line is %q from %q", hashes[2], notes[2])
	}
	if from[0] != "box-a" || fromQtys[0] != "2" || from[1] != "" || from[2] != "box-b" {
		t.Errorf("provenance came back as %v x%v", from, fromQtys)
	}

	// A row that lost its trailing fields keeps the ones it has, which is how
	// a column can be added without breaking a page that predates it.
	hashes, qtys, cond, prices, notes, from, fromQtys, _ = splitRows("uuid-d\t1\n")
	if len(hashes) != 1 || hashes[0] != "uuid-d" || qtys[0] != "1" || cond[0] != "" ||
		prices[0] != "" || notes[0] != "" || from[0] != "" || fromQtys[0] != "" {
		t.Errorf("a short row came back as %v %v %v %v %v %v %v",
			hashes, qtys, cond, prices, notes, from, fromQtys)
	}
}

// The packed rows stop at maxPackedRows and say so: only the body cap
// bounded them before, and the hash path cuts nothing on its own.
func TestSplitRowsStopsAtTheRowCap(t *testing.T) {
	packed := strings.Repeat("uuid\t1\n", maxPackedRows+5)
	hashes, qtys, cond, prices, notes, from, fromQtys, cut := splitRows(packed)
	if !cut {
		t.Error("the cut rows did not say so")
	}
	if _, _, _, _, _, _, _, cut := splitRows(strings.Repeat("uuid\t1\n", maxPackedRows)); cut {
		t.Error("rows that fit exactly came back as cut")
	}
	for name, got := range map[string][]string{
		"hashes": hashes, "qtys": qtys, "cond": cond, "prices": prices,
		"notes": notes, "from": from, "fromQtys": fromQtys,
	} {
		if len(got) != maxPackedRows {
			t.Errorf("%s: got %d rows, want %d", name, len(got), maxPackedRows)
		}
	}
}

// End to end, at a size the old shape could not post: a few opened precons is
// well past 2,000 rows, and what came back then was the uploader page.
func TestExportPostsAListPastTheFormLimit(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Upload")
	}

	// 2,500 rows: under the old five-a-row ceiling of 2,000, over it in values.
	uuids := backend().GetUUIDs()
	var packed strings.Builder
	for i := 0; i < 2500; i++ {
		fmt.Fprintf(&packed, "%s\t1\t\t0\tA Precon\n", uuids[i%len(uuids)])
	}

	form := url.Values{}
	form.Set("mode", "false")
	form.Set("download", "true")
	form.Set("rows", packed.String())

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)

	if got := rec.Header().Get("Content-Type"); got != "text/csv" {
		t.Fatalf("a 2500-row export came back as %q, want a file", got)
	}
	if strings.Contains(rec.Body.String(), "<html") {
		t.Error("the export came back as a page, which is what an empty form looks like")
	}
}

// The page posts back only the cards, so the boxes they came out of are built
// again from what the cards say: without that a reload, a printing picked or
// an export flattened the sections into one list.
func TestOpenedProductsComeBackFromTheirContents(t *testing.T) {
	restored := restoreOpenedProducts([]UploadEntry{
		{CardID: "card-1", UnpackedFrom: "box-a", UnpackedQuantity: 2, Quantity: 2, HasQuantity: true},
		{CardID: "card-2", UnpackedFrom: "box-a", UnpackedQuantity: 2, Quantity: 2, HasQuantity: true},
		{CardID: "card-3", UnpackedFrom: "box-b", UnpackedQuantity: 1, Quantity: 1, HasQuantity: true},
		{CardID: "loose", Quantity: 1, HasQuantity: true},
	})

	sections := buildUnpackedSections(restored, map[string]*unpackedTally{})
	if len(sections) != 2 {
		t.Fatalf("got %d sections back, want the two boxes", len(sections))
	}
	if sections[0].Product.CardID != "box-a" || !sections[0].Product.Unpacked {
		t.Errorf("the first section is headed by %q (unpacked=%v)",
			sections[0].Product.CardID, sections[0].Product.Unpacked)
	}
	// Two of a box is what its contents were priced against, so the row that
	// comes back has to say two as well.
	if got := sections[0].Product.Quantity; got != 2 {
		t.Errorf("box-a came back as %d, want the 2 that were opened", got)
	}
	if got := sections[1].Product.Quantity; got != 1 {
		t.Errorf("box-b came back as %d, want 1", got)
	}
	if len(sections[0].Entries) != 2 || len(sections[1].Entries) != 1 {
		t.Errorf("the sections hold %d and %d cards, want 2 and 1",
			len(sections[0].Entries), len(sections[1].Entries))
	}

	// A product already in the list is not doubled by rebuilding it.
	again := restoreOpenedProducts(restored)
	if len(again) != len(restored) {
		t.Errorf("rebuilding twice turned %d rows into %d", len(restored), len(again))
	}
}

// The boxes head the page; a file is a list of cards to buy, sell or price,
// and the box beside its own contents would be counted twice by anyone adding
// the column up.
func TestExportsLeaveTheOpenedProductsBehind(t *testing.T) {
	entries := []UploadEntry{
		{CardID: "box-a", Unpacked: true, Quantity: 1, HasQuantity: true},
		{CardID: "card-1", UnpackedFrom: "box-a", Quantity: 1, HasQuantity: true},
	}

	out := withoutOpenedProducts(entries)
	if len(out) != 1 || out[0].CardID != "card-1" {
		t.Errorf("the export carries %d rows: %v", len(out), out)
	}
}

// The whole round trip: a page of unpacked results posts itself back and comes
// back as sections rather than as one flat list of cards.
func TestUnpackedPageSurvivesItsOwnRoundTrip(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, _ := sealedProducts(t)
	if sealed == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Upload")
	}

	// What the page holds after an unpack, and what it posts back: the cards,
	// each naming the product it came out of. The products are not rows.
	entries, _ := unpackSealed(backend(), []UploadEntry{{CardID: sealed, Quantity: 2, HasQuantity: true}})
	var packed strings.Builder
	for _, entry := range entries {
		if entry.Unpacked {
			continue
		}
		fmt.Fprintf(&packed, "%s\t%d\t\t0\t%s\t%s\t%d\n", entry.CardID, entry.Quantity,
			entry.Notes, entry.UnpackedFrom, entry.UnpackedQuantity)
	}

	form := url.Values{}
	form.Set("mode", "false")
	form.Set("rows", packed.String())

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)

	out := rec.Body.String()
	if !strings.Contains(out, "ures-block-unpacked") {
		t.Fatal("the page came back flattened, with no section for the product it opened")
	}
	product := mustCard(t, sealed)
	if !strings.Contains(out, product.Name) {
		t.Error("the rebuilt section is not headed by the product")
	}
}

// Opening stops at the posted rows' own cap: a list of precons each opening
// into its whole decklist would otherwise grow without bound.
func TestUnpackSealedStopsAtTheRowCap(t *testing.T) {
	skipWithoutDatastore(t)
	product, _ := sealedProducts(t)
	if product == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}
	co, err := backend().GetUUID(product)
	if err != nil {
		t.Fatal(err)
	}
	picks, err := sealed.ProductDecklist(backend(), co.SetCode, co.UUID)
	if err != nil || len(picks) == 0 {
		t.Fatalf("no decklist for %s: %v", product, err)
	}

	entries := make([]UploadEntry, maxPackedRows/(1+len(picks))+2)
	for i := range entries {
		entries[i] = UploadEntry{CardID: product, Quantity: 1, HasQuantity: true}
	}
	out, cut := unpackSealed(backend(), entries)
	if !cut {
		t.Error("a list opening past the cap did not say it was cut")
	}
	if len(out) > maxPackedRows {
		t.Errorf("opened into %d rows, past the cap of %d", len(out), maxPackedRows)
	}

	_, cut = unpackSealed(backend(), entries[:1])
	if cut {
		t.Error("one product said it was cut")
	}
}

// tcgShelf is one TCGplayer seller, keyed by uuid with each offer's SKU
// and condition - the shape the scrapers publish. Entries are
// {uuid, sku, condition}.
func tcgShelf(shorthand string, entries [][3]string) mtgban.Seller {
	inv := mtgban.InventoryRecord{}
	for _, entry := range entries {
		inv.Add(entry[0], &mtgban.InventoryEntry{InstanceID: entry[1], Conditions: mtgban.Condition(entry[2]), Price: 1})
	}
	return mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{
		Name: shorthand, Shorthand: shorthand, MetadataOnly: true,
	})
}

// The SKU index is built with the TCGplayer sellers it describes and read
// off the published snapshot: a buylist publish carries it across as it is,
// and an upload resolves from the one published, not from a walk of its own.
func TestUploadResolvesTCGSKUFromThePublishedSnapshot(t *testing.T) {
	quietUploadLog(t)
	b := fixtureBackend("FIXTURETCG", "Fixture TCGplayer", "2020-01-01", [][2]string{
		{"Fixture TCGplayer Card", "1"},
	})

	sellers := []mtgban.Seller{tcgShelf("TCGPlayer", [][3]string{{"FIXTURETCG-1", "7001", "SP"}})}
	withPrices(t, sellers, currentPrices().vendors)

	// A mark a rebuild would not carry, so "was it rebuilt" is answerable
	// without timing anything. It is published as a snapshot of its own:
	// nothing in a published value is changed in place.
	marked := *currentPrices()
	marked.tcgSKUs = maps.Clone(marked.tcgSKUs)
	marked.tcgSKUs["sentinel"] = tcgskuparser.SKU{UUID: "kept", Condition: "HP"}
	testSite.pricesPtr.Store(&marked)

	// A buylist-only publish, the way a buylist load does it: the sellers,
	// and the index, are carried across. The withPrices above restores it.
	vendor := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Name: "CK", Shorthand: "CK"})
	vendors := []mtgban.Vendor{vendor}
	testSite.pricesPtr.Store(withVendors(currentPrices(), vendors))
	if got := currentPrices().tcgSKUs.Resolve("sentinel"); got != "kept" {
		t.Errorf("a buylist publish rebuilt the index: sentinel = %q", got)
	}

	parser := newUploadParser(b, currentPrices())
	if got := parser.TCGSkuToUUID("sentinel"); got != "kept" {
		t.Errorf("the parser resolves from an index of its own, not the published one: %q", got)
	}
	if got := parser.TCGSkuToCondition("sentinel"); got != "HP" {
		t.Errorf("the parser's condition comes from an index of its own: %q", got)
	}

	entries, err := loadCsv(parser, strings.NewReader("Set,TCGplayer Id\nFixture TCGplayer,7001\n"), ',', uploadRowLimit)
	if err != nil {
		t.Fatalf("loadCsv: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	if entries[0].CardID != "FIXTURETCG-1" {
		t.Errorf("CardID = %q, want FIXTURETCG-1 (MismatchError %v)", entries[0].CardID, entries[0].MismatchError)
	}
	if entries[0].OriginalCondition != "SP" {
		t.Errorf("OriginalCondition = %q, want SP from the SKU", entries[0].OriginalCondition)
	}
}

// A TCGplayer SKU names one finish, whatever the row's condition says: an
// etched SKU of a printing also sold foil stays etched, and a foil SKU
// stays foil with no "Foil" beside it.
func TestUploadTCGSKUKeepsItsFinish(t *testing.T) {
	skipWithoutDatastore(t)
	quietUploadLog(t)

	const darkRitual = "3dc7594d-7284-57ad-ac69-6df7721f55d5"
	rows := []struct{ sku, uuid string }{
		{"4637526", "aa96aa16-62a1-5296-a061-acc38bb24417"}, // CMR 575, etched only
		{"4842041", darkRitual + "_e"},
		{"4841386", "440af151-df38-5152-979d-84009ab7e1a7_e"},
		{"4789059", "54146218-c228-5e3f-b7de-58fe8df5aabd_e"},
		{"4842046", darkRitual + "_f"},
		{"4881823", darkRitual},
		{"4842047", darkRitual + "_f"}, // no "Foil" in its condition
	}
	skus := map[string]string{}
	for i, row := range rows {
		row.uuid = magic.CurrentID(backend(), row.uuid)
		rows[i] = row
		if _, err := backend().GetUUID(row.uuid); err != nil {
			t.Skipf("%s not in the local datastore", row.uuid)
		}
		skus[row.sku] = row.uuid
	}
	parser := newUploadParser(backend(), currentPrices())
	parser.TCGSkuToUUID = func(sku string) string { return skus[sku] }

	body := "TCGplayer Id,Product Line,Set Name,Product Name,Title,Number,Rarity,Condition,TCG Market Price,TCG Direct Low,TCG Low Price With Shipping,TCG Low Price,Total Quantity,Add to Quantity,TCG Marketplace Price,Photo URL\n" +
		`4637526,Magic,Commander Legends,"Rograkh, Son of Rohgahh (Foil Etched)",,575,U,Near Mint Foil,21.45,23.49,21.5,21.5,1,0,23.5,` + "\n" +
		`4842041,Magic,Strixhaven: Mystical Archive,Dark Ritual (JP Alternate Art) (Foil Etched),,89,R,Near Mint Foil,51,55.1,49.02,49.02,1,0,54,` + "\n" +
		`4841386,Magic,Strixhaven: Mystical Archive,Lightning Bolt (JP Alternate Art) (Foil Etched),,105,R,Near Mint Foil,15.47,15,14.97,14.97,1,0,16.9,` + "\n" +
		`4789059,Magic,Strixhaven: Mystical Archive,Swords to Plowshares (JP Alternate Art) (Foil Etched),,73,R,Near Mint Foil,25.38,25,25,23.73,1,0,27,` + "\n" +
		`4842046,Magic,Strixhaven: Mystical Archive,Dark Ritual (JP Alternate Art),,89,R,Near Mint Foil,1,1,1,1,1,0,1,` + "\n" +
		`4881823,Magic,Strixhaven: Mystical Archive,Dark Ritual (JP Alternate Art),,89,R,Near Mint,1,1,1,1,1,0,1,` + "\n" +
		`4842047,Magic,Strixhaven: Mystical Archive,Dark Ritual (JP Alternate Art),,89,R,Lightly Played,1,1,1,1,1,0,1,` + "\n"
	entries, err := loadCsv(parser, strings.NewReader(body), ',', uploadRowLimit)
	if err != nil {
		t.Fatalf("loadCsv: %v", err)
	}
	if len(entries) != len(rows) {
		t.Fatalf("got %d entries, want %d", len(entries), len(rows))
	}
	for i, entry := range entries {
		if entry.CardID != rows[i].uuid {
			t.Errorf("SKU %s: CardID = %q, want %q (MismatchError %v)", rows[i].sku, entry.CardID, rows[i].uuid, entry.MismatchError)
		}
	}
}
