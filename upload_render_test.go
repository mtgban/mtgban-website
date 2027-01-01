package main

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mtgban/go-mtgban/matcher/sealed"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/bulkrates"
	"github.com/mtgban/mtgban-website/internal/tmplparse"
	"github.com/mtgban/mtgban-website/internal/uploadsort"
)

// Every optimizer row another store offers for gets a Move to button and an
// empty menu the script fills from the row, at retail as on a buylist, and
// on a buylist every row does; a moved row is marked with the store it was
// moved to. The button is green where another store pays as much or
// more, or at retail asks as little or less. A row with no store to go to
// gets one hidden, for backpack.js to show, unless the page has no backpack.
func TestOptimizerMoveMenu(t *testing.T) {
	for _, buylist := range []bool{true, false} {
		out := renderUpload(t, PageVars{UploadVars: UploadVars{
			IsBuylist:    buylist,
			ScraperKeys:  []string{"CK", "SCG"},
			ResultPrices: map[string]map[string]float64{"aNM": {"CK": 5, "SCG": 4}, "b": {"CK": 2}, "c": {"CK": 3, "SCG": 1}, "d": {"CK": 2, "SCG": 2}},
			Optimized: map[string][]OptimizedUploadEntry{"CK": {
				{CardID: "a", Condition: "NM", Quantity: 1},
				{CardID: "b", Quantity: 1},
				{CardID: "c", Quantity: 1, Moved: true},
				{CardID: "d", Quantity: 1},
			}},
			OptimizedKeys:   []string{"CK"},
			OptimizedTotals: map[string]float64{"CK": 10},
		}})
		// On a buylist b can still go to Not bought; d's stores tie, and
		// c's SCG asks less but pays less
		buttons, packOnly, green, tip := 3, 1, 3, "&#10;Another store asks as little or less"
		moved := `title="Moved here by you` + tip + `"`
		if buylist {
			buttons, packOnly, green, tip = 4, 0, 1, "&#10;Another store pays as much or more"
			moved = `title="Moved here by you"`
		}
		if got := strings.Count(out, `class="opt-move-btn`) - packOnly; got != buttons {
			t.Errorf("buylist %v: %d buttons, want %d", buylist, got, buttons)
		}
		if got := strings.Count(out, `class="opt-move-btn" hidden data-pack-only popovertarget="opt-move-CK-1" title="Move to another backpack"`); got != packOnly {
			t.Errorf("buylist %v: %d hidden backpack buttons, want %d", buylist, got, packOnly)
		}
		if got := strings.Count(out, `class="opt-move-btn opt-move-no-loss"`); got != green {
			t.Errorf("buylist %v: %d green buttons, want %d", buylist, got, green)
		}
		if !strings.Contains(out, tip) {
			t.Errorf("buylist %v: no %q", buylist, tip)
		}
		for _, want := range []string{
			`data-opt-id="a" data-opt-cond="NM" data-move="SCG:4.00"`,
			`data-opt-id="b" data-opt-cond="" data-opt-price`,
			`data-opt-id="c" data-opt-cond="" class="opt-moved" data-opt-moved="CK" data-move="SCG:1.00"`,
			`popovertarget="opt-move-CK-0"`,
			`<div class="opt-move-menu" id="opt-move-CK-0" popover></div>`,
			moved,
			`<svg aria-hidden="true"><use href="#opt-move-icon"/></svg>`,
			`window.BAN_OPT_STORE_NAMES = `,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("buylist %v: no %s", buylist, want)
			}
		}
	}
}

// A card moved to Not bought is marked as moved there, with a Move to
// button that leads back out; a card no store buys has one only for
// backpack.js to show, and none on a page without the backpack.
func TestNotBoughtMoveMenu(t *testing.T) {
	vars := PageVars{UploadVars: UploadVars{
		IsBuylist:     true,
		ScraperKeys:   []string{"CK", "SCG"},
		UploadEntries: []UploadEntry{{CardID: "a"}, {CardID: "b"}},
		ResultPrices:  map[string]map[string]float64{"a": {"CK": 5}},
		NotBought: []LeftoverEntry{
			{CardID: "a", Quantity: 1, Moved: true, LoadedPrice: 4, LoadedIsMarket: true},
			{CardID: "b", Quantity: 1},
		},
	}}
	section := leftoverRows(renderUpload(t, vars), "opt-not-bought")
	if strings.Count(section, `class="opt-move-btn" popovertarget`) != 1 {
		t.Errorf("want a button on a alone: %s", section)
	}
	if strings.Count(section, `class="opt-move-btn" hidden data-pack-only popovertarget="opt-not-bought-move-1"`) != 1 {
		t.Errorf("want a hidden backpack button on b: %s", section)
	}
	vars.NoBackpack = true
	if got := strings.Count(leftoverRows(renderUpload(t, vars), "opt-not-bought"), `data-pack-only`); got != 0 {
		t.Errorf("%d backpack buttons on a page without the backpack, want 0", got)
	}
	for _, want := range []string{
		`data-opt-id="a" data-opt-cond="" class="opt-moved" data-opt-moved="-" data-move="CK:5.00"`,
		`data-opt-id="b" data-opt-cond="" data-k-name`,
		`popovertarget="opt-not-bought-move-0" title="Moved here by you"`,
		`data-k-cond="" data-share-price="4m"`,
	} {
		if !strings.Contains(section, want) {
			t.Errorf("no %s", want)
		}
	}
}

// CardConduit and Deckbox both name a card by an identifier only Magic cards
// carry, so the two exports are only worth offering where the site serves
// them. The exports that address a card by anything else stay.
func TestMagicOnlyExportsFollowTheGame(t *testing.T) {
	// The page names Deckbox in its help text too, as a file format it reads,
	// so the buttons are counted by the call each one makes rather than by
	// the destination's name.
	for _, page := range []struct {
		kind    string
		entries []UploadEntry
		submit  string
	}{
		{"form", nil, "submitForm"},
		{"results", []UploadEntry{{CardID: "", Quantity: 1, HasQuantity: true}}, "submitExport"},
	} {
		for _, magicOnly := range []bool{true, false} {
			out := renderUpload(t, PageVars{
				UploadVars: UploadVars{
					CanBuylist:       true,
					MagicOnlyExports: magicOnly,
					UploadEntries:    page.entries,
				},
			})

			want := 0
			if magicOnly {
				want = 1
			}
			for _, field := range []string{"estimate", "deckbox"} {
				button := page.submit + "('" + field + "'"
				count := strings.Count(out, button)
				if count != want {
					t.Errorf("%s page, MagicOnlyExports=%v: %s appears %d times, want %d",
						page.kind, magicOnly, button, count, want)
				}
			}

			for _, field := range []string{"download", "tcgplayer_csv"} {
				button := page.submit + "('" + field + "'"
				if !strings.Contains(out, button) {
					t.Errorf("%s page, MagicOnlyExports=%v: %s went missing too",
						page.kind, magicOnly, button)
				}
			}
		}
	}
}

// The offer link sits after the loaded price, whose click edits it, or among
// the Optimizer's icons, and only an http or https note becomes one, without
// its userinfo.
func TestOfferLinkBesideTheLoadedPrice(t *testing.T) {
	tmpl, err := template.New("upload.html").Funcs(funcMap).ParseFiles("templates/upload.html")
	if err != nil {
		t.Fatalf("parsing upload.html: %v", err)
	}
	const offer = "https://www.cardmarket.com/en/Magic/Users/Someone/Offers/Singles?name=Abu"
	for _, tc := range []struct{ note, want string }{
		{offer, `href="https://www.cardmarket.com/en/Magic/Users/Someone/Offers/Singles?name=Abu"`},
		{"https://user:pass@example.com/offer", `href="https://example.com/offer"`},
		{"", ""},
		{"bought at the shop", ""},
		{"javascript:alert(1)", ""},
		{"ftp://example.com/offer", ""},
	} {
		var b bytes.Buffer
		err := tmpl.ExecuteTemplate(&b, "offer-link", map[string]any{"Notes": tc.note, "Opt": true})
		if err != nil {
			t.Fatalf("rendering offer-link: %v", err)
		}
		got := b.String()
		if tc.want == "" {
			if got != "" {
				t.Errorf("note %q became a link: %s", tc.note, got)
			}
			continue
		}
		if !strings.Contains(got, tc.want) || !strings.Contains(got, `data-track="ui.optimizer" data-track-value="offer_link"`) {
			t.Errorf("note %q: want %s in %s", tc.note, tc.want, got)
		}
		if strings.Contains(got, "pass@") {
			t.Errorf("note %q kept its userinfo: %s", tc.note, got)
		}
	}

	// Outside the Optimizer it counts as a Results action.
	var b bytes.Buffer
	if err := tmpl.ExecuteTemplate(&b, "offer-link", map[string]any{"Notes": offer}); err != nil {
		t.Fatalf("rendering offer-link: %v", err)
	}
	if !strings.Contains(b.String(), `data-track="ui.upload.result"`) {
		t.Errorf("a Results offer link is not counted as one: %s", b.String())
	}

	// Results and the not-found rows draw it after the price, and each
	// Optimizer loaded cell among its icons, never in the Offer column.
	page, err := os.ReadFile("templates/upload.html")
	if err != nil {
		t.Fatalf("reading upload.html: %v", err)
	}
	if n := strings.Count(string(page), `{{template "offer-link"`); n != 4 {
		t.Errorf("offer-link is drawn in %d places, want 4", n)
	}
	for _, cell := range regexp.MustCompile(`<td class="opt-loaded".*?</td>`).FindAllString(string(page), -1) {
		icons := regexp.MustCompile(`<span class="opt-icons">.*`).FindString(cell)
		if !strings.Contains(icons, "offer-link") || !strings.Contains(icons, "opt-altlink") {
			t.Errorf("an Optimizer loaded cell keeps the offer link or its 🔗 out of its icons: %s", cell)
		}
	}
	for _, cell := range regexp.MustCompile(`<td class="opt-offer".*?</td>`).FindAllString(string(page), -1) {
		if strings.Contains(cell, "offer-link") {
			t.Errorf("an Optimizer offer cell draws the offer link: %s", cell)
		}
	}
}

// A leftover keeps its offer link when the list's prices are ignored, the
// only way back to an offer no store's Offer cell links.
func TestLeftoverOfferLinkWithPricesIgnored(t *testing.T) {
	const offer = "https://www.cardmarket.com/en/Magic/Users/Someone/Offers/Singles?name=Abu"
	for _, ignore := range []bool{false, true} {
		out := renderUpload(t, PageVars{UploadVars: UploadVars{
			IgnorePrices:  ignore,
			UploadEntries: []UploadEntry{{CardID: "a"}},
			NotBought:     []LeftoverEntry{{CardID: "a", Quantity: 1, Loaded: 2, Notes: offer}},
		}})
		section := leftoverRows(out, "opt-not-bought")
		if !strings.Contains(section, `class="ures-offer-link" href="`+offer) {
			t.Errorf("IgnorePrices %v: the leftover has no offer link: %s", ignore, section)
		}
	}
}

// Every results row holds a grade, empty for a row with no condition or one
// the settings ignore, so a condition picked for it reaches its Optimizer
// row, the key of its move; its data-cond and cell keep the loaded grade.
func TestResultsRowGrade(t *testing.T) {
	for _, tc := range []struct {
		entry UploadEntry
		want  []string
	}{
		{UploadEntry{CardID: "a"}, []string{` data-grade=""`, ` data-cond=""`}},
		{UploadEntry{CardID: "a", OriginalCondition: mtgban.SP}, []string{` data-grade="SP"`, ` data-cond="SP"`, `title="Change the condition">SP</button>`}},
		{UploadEntry{CardID: "a", IgnoredCondition: mtgban.SP}, []string{` data-grade=""`, ` data-cond="SP"`, `data-k-cond="` + strconv.Itoa(slices.Index(mtgban.FullGradeTags, mtgban.SP)) + `"`, `class="ures-edit-btn cond-badge ignored" data-edit="cond" title="SP (ignored)">SP</button>`}},
	} {
		entries := []UploadEntry{tc.entry}
		out := renderUpload(t, PageVars{UploadVars: UploadVars{UploadEntries: entries, SinglesEntries: entries}})
		row := regexp.MustCompile(`(?s)<tr data-hash="a".*?</tr>`).FindString(out)
		for _, want := range tc.want {
			if !strings.Contains(row, want) {
				t.Errorf("%+v: row lacks %s", tc.entry, want)
			}
		}
	}
}

// A row loaded at its file's market price posts that price back with an "m"
// after it, which is how loadHashes knows it is not the owner's.
func TestResultsRowMarksAMarketPrice(t *testing.T) {
	for want, market := range map[string]bool{`data-price="9.99m"`: true, `data-price="9.99"`: false} {
		entries := []UploadEntry{{CardID: "a", OriginalPrice: 9.99, PriceIsMarket: market}}
		out := renderUpload(t, PageVars{UploadVars: UploadVars{UploadEntries: entries, SinglesEntries: entries}})
		row := regexp.MustCompile(`<tr data-hash="a"[^>]*>`).FindString(out)
		if !strings.Contains(row, want) {
			t.Errorf("PriceIsMarket %v: row %q lacks %s", market, row, want)
		}
	}
}

// A row whose source gave no quantity shows the one copy it is priced as,
// and so does one whose card was not found.
func TestResultsRowQuantity(t *testing.T) {
	entries := []UploadEntry{{CardID: "a"}, {CardID: "b", Quantity: 3, HasQuantity: true}}
	out := renderUpload(t, PageVars{UploadVars: UploadVars{UploadEntries: entries, SinglesEntries: entries}})
	for id, want := range map[string]string{"a": "1", "b": "3"} {
		row := regexp.MustCompile(`(?s)<tr data-hash="` + id + `".*?</tr>`).FindString(out)
		if !strings.Contains(row, `title="Change the copies">`+want+`</button>`) {
			t.Errorf("row %s does not show %s", id, want)
		}
	}

	lost := []UploadEntry{{MismatchError: errors.New("no such card")}, {MismatchError: errors.New("no such card"), Quantity: 3, HasQuantity: true}}
	out = renderUpload(t, PageVars{UploadVars: UploadVars{UploadEntries: lost, NotFoundEntries: lost}})
	var got []string
	for _, cell := range regexp.MustCompile(`style="text-align:center" data-label="Qty">(\d+)</td>`).FindAllStringSubmatch(out, -1) {
		got = append(got, cell[1])
	}
	if !slices.Equal(got, []string{"1", "3"}) {
		t.Errorf("cards not found show quantities %v, want 1 and 3", got)
	}
}

// TestOptimizerShareButton draws the share button of a store, Not bought
// and Filtered out for a reader who may share, and their rows carry what
// the button sends, each with the box that picks it; the backpack's buttons
// are drawn for every reader, for backpack.js to show.
func TestOptimizerShareButton(t *testing.T) {
	for _, canShare := range []bool{true, false} {
		out := renderUpload(t, PageVars{UploadVars: UploadVars{
			CanShare:            canShare,
			UploadEntries:       []UploadEntry{{CardID: "a"}, {CardID: "b"}, {CardID: "c"}},
			Optimized:           map[string][]OptimizedUploadEntry{"CK": {{CardID: "a", Quantity: 2, LoadedPrice: 3.5, LoadedCondition: mtgban.SP}}},
			OptimizedKeys:       []string{"CK"},
			OptimizedTotals:     map[string]float64{"CK": 1},
			OptimizedQuantities: map[string]int{"CK": 2},
			NotBought:           []LeftoverEntry{{CardID: "b", Quantity: 1, LoadedPrice: 1.5, LoadedCondition: mtgban.MP}},
			FilteredOut:         []LeftoverEntry{{CardID: "c", Quantity: 3, Store: "CK", Price: 1, LoadedPrice: 2}},
		}})
		want := 0
		if canShare {
			want = 3
		}
		if got := strings.Count(out, `class="opt-btn opt-share-btn"`); got != want {
			t.Errorf("CanShare %v: %d buttons drawn, want %d", canShare, got, want)
		}
		if got := strings.Count(out, `class="opt-btn pack-add-btn"`); got != 3 {
			t.Errorf("CanShare %v: %d backpack buttons drawn, want 3", canShare, got)
		}
		for _, w := range []string{
			`data-share-price="3.5" data-share-cond="SP"`,
			`data-share-price="1.5" data-share-cond="MP" data-load-qty="1"`,
			`data-share-price="2" data-share-cond="" data-load-qty="3"`,
		} {
			if !strings.Contains(out, w) {
				t.Errorf("CanShare %v: no row carries %s", canShare, w)
			}
		}
		for _, id := range []string{"opt-not-bought", "opt-filtered-out"} {
			if !strings.Contains(leftoverRows(out, id), `class="opt-row-check"`) {
				t.Errorf("CanShare %v: %s rows have no box", canShare, id)
			}
		}
	}
}

// TestOptimizerMarksMarketPrice marks a row's loaded price that is the
// file's market price, as a result row's is.
func TestOptimizerMarksMarketPrice(t *testing.T) {
	out := renderUpload(t, PageVars{UploadVars: UploadVars{
		Optimized:           map[string][]OptimizedUploadEntry{"CK": {{CardID: "a", Quantity: 2, LoadedPrice: 3.5, LoadedIsMarket: true}}},
		OptimizedKeys:       []string{"CK"},
		OptimizedTotals:     map[string]float64{"CK": 1},
		OptimizedQuantities: map[string]int{"CK": 2},
	}})
	if !strings.Contains(out, `data-share-price="3.5m"`) {
		t.Error("the row does not mark its loaded price as the market's")
	}
}

// TestOptimizerCardCount spells a split's card count, singular for one, and
// adds the copies only where they differ from it.
func TestOptimizerCardCount(t *testing.T) {
	for _, tc := range []struct {
		entries []OptimizedUploadEntry
		qty     int
		want    string
	}{
		{[]OptimizedUploadEntry{{CardID: "a", Quantity: 1}}, 1, `<span class="opt-count">1 card</span>`},
		{[]OptimizedUploadEntry{{CardID: "a", Quantity: 4}}, 4, `<span class="opt-count">1 card (4 total)</span>`},
		{[]OptimizedUploadEntry{{CardID: "a", Quantity: 1}, {CardID: "b", Quantity: 1}}, 2, `<span class="opt-count">2 cards</span>`},
	} {
		out := renderUpload(t, PageVars{UploadVars: UploadVars{
			Optimized:           map[string][]OptimizedUploadEntry{"CK": tc.entries},
			OptimizedKeys:       []string{"CK"},
			OptimizedTotals:     map[string]float64{"CK": 1},
			OptimizedQuantities: map[string]int{"CK": tc.qty},
		}})
		if !strings.Contains(out, tc.want) {
			t.Errorf("no %s", tc.want)
		}
	}
}

// TestOptimizerTCGRemoveForm posts each row's copies to take off, in the
// condition it was loaded in, even one the settings ignore, at its own price.
func TestOptimizerTCGRemoveForm(t *testing.T) {
	out := renderUpload(t, PageVars{UploadVars: UploadVars{
		Optimized: map[string][]OptimizedUploadEntry{"CK": {
			{CardID: "a", Quantity: 3, Price: 1.5, LoadedPrice: 9.99, LoadedCondition: "SP"},
		}},
		OptimizedKeys:   []string{"CK"},
		OptimizedTotals: map[string]float64{"CK": 1},
	}})
	for _, want := range []string{
		`name="TCGhashesQtys" value="-3"`,
		`name="TCGhashesCond" value="SP"`,
		`name="TCGhashesPrice" value="9.99"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %s", want)
		}
	}
}

// TestOptimizerBuyLimit marks a row with what its store's buylist takes of the
// card, and shows it where the row has more copies, or the line's copies where
// the limit sent some to another store.
func TestOptimizerBuyLimit(t *testing.T) {
	for _, tc := range []struct {
		qty, limit, line     int
		marked, shown, split bool
	}{{12, 8, 12, true, true, false}, {8, 8, 8, true, false, false}, {8, 8, 12, true, false, true}, {12, 0, 12, false, false, false}} {
		out := renderUpload(t, PageVars{UploadVars: UploadVars{
			IsBuylist: true,
			Optimized: map[string][]OptimizedUploadEntry{"CK": {
				{CardID: "a", Condition: "NM", Quantity: tc.qty, LineQty: tc.line, BuyLimit: tc.limit, OfferID: "77"},
			}},
			OptimizedKeys:   []string{"CK"},
			OptimizedTotals: map[string]float64{"CK": 1},
		}})
		if got := strings.Contains(out, `data-load-limit="8" data-load-offer="77"`); got != tc.marked {
			t.Errorf("%d of %d: limit on the row %v, want %v", tc.qty, tc.limit, got, tc.marked)
		}
		if got := strings.Contains(out, `buys up to 8">max 8</span>`); got != tc.shown {
			t.Errorf("%d of %d: limit shown %v, want %v", tc.qty, tc.limit, got, tc.shown)
		}
		if got := strings.Contains(out, `elsewhere">of 12</span>`); got != tc.split {
			t.Errorf("%d of a line of %d: line shown %v, want %v", tc.qty, tc.line, got, tc.split)
		}
	}
}

// TestOptimizerIntroCountsFilteredOut names the cards the filters dropped
// beside the maximum, linked to their section, and nothing when none were.
func TestOptimizerIntroCountsFilteredOut(t *testing.T) {
	link := `<a href="#opt-filtered-out" data-track="ui.optimizer" data-track-value="toc_jump">`
	for _, tc := range []struct {
		filtered []LeftoverEntry
		want     string
	}{
		{nil, ""},
		{[]LeftoverEntry{{CardID: "b", Quantity: 1}}, link + "1 card filtered out</a>"},
		{[]LeftoverEntry{{CardID: "b", Quantity: 1}, {CardID: "c", Quantity: 3}}, link + "2 cards filtered out</a>"},
	} {
		out := renderUpload(t, PageVars{UploadVars: UploadVars{
			Optimized:           map[string][]OptimizedUploadEntry{"CK": {{CardID: "a", Quantity: 1}}},
			OptimizedKeys:       []string{"CK"},
			OptimizedTotals:     map[string]float64{"CK": 1},
			OptimizedQuantities: map[string]int{"CK": 1},
			FilteredOut:         tc.filtered,
		}})
		_, intro, _ := strings.Cut(out, `<p class="opt-intro">`)
		intro, _, _ = strings.Cut(intro, "</p>")
		if tc.want == "" && strings.Contains(intro, "filtered out") {
			t.Errorf("no cards filtered out, yet the intro reads %q", intro)
		}
		if tc.want != "" && !strings.Contains(intro, tc.want) {
			t.Errorf("%d filtered out: the intro reads %q, want %s", len(tc.filtered), intro, tc.want)
		}
	}
}

// TestOptimizerSortsSetsByEdition sorts the Set column on the edition's
// name and then the card's, not on the set code the cell shows first.
func TestOptimizerSortsSetsByEdition(t *testing.T) {
	out := renderUpload(t, PageVars{
		Metadata: cardMetadata{"a": {Name: "Counterspell", Edition: "Seventh Edition", SetCode: "7ED"}},
		UploadVars: UploadVars{
			Optimized:     map[string][]OptimizedUploadEntry{"CK": {{CardID: "a", Quantity: 1}}},
			OptimizedKeys: []string{"CK"},
		},
	})
	want := `<td class="opt-set" data-sort="Seventh Edition&#9;Counterspell">`
	if !strings.Contains(out, want) {
		t.Errorf("no %s", want)
	}
}

// TestOptimizerShowsTheLoadedQuantity puts the grade and quantity beside
// the loaded price, with no price too, and sorts the cell on the price alone;
// a grade the settings ignore shows dimmed, said in the tooltip.
func TestOptimizerShowsTheLoadedQuantity(t *testing.T) {
	for _, tc := range []struct {
		entry OptimizedUploadEntry
		want  string
	}{
		{OptimizedUploadEntry{CardID: "a", Price: 5, Quantity: 3}, `<td class="opt-loaded" data-sort="5.00">`},
		{OptimizedUploadEntry{CardID: "a", Price: 5, Quantity: 3}, `5.00</button></span><button type="button" class="ures-edit-btn opt-cond-btn" data-edit="cond" title="Change the condition">NM</button><span class="loaded-qty"><button type="button" class="ures-edit-btn opt-qty-btn" data-edit="qty" title="Change the copies in your list">&times;3</button></span>`},
		{OptimizedUploadEntry{CardID: "a", Quantity: 4}, `<span class="loaded"></span><button type="button" class="ures-edit-btn opt-cond-btn" data-edit="cond" title="Change the condition">NM</button><span class="loaded-qty"><button type="button" class="ures-edit-btn opt-qty-btn" data-edit="qty" title="Change the copies in your list">&times;4</button></span>`},
		{OptimizedUploadEntry{CardID: "a"}, `<span class="loaded"></span><button type="button" class="ures-edit-btn opt-cond-btn" data-edit="cond" title="Change the condition">NM</button><span class="loaded-qty"></span>`},
		{OptimizedUploadEntry{CardID: "a", LoadedCondition: mtgban.SP}, `<button type="button" class="ures-edit-btn opt-cond-btn ignored" data-edit="cond" title="SP (ignored)">SP</button>`},
		{OptimizedUploadEntry{CardID: "a", Condition: mtgban.MP, LoadedCondition: mtgban.MP}, `<button type="button" class="ures-edit-btn opt-cond-btn" data-edit="cond" title="Change the condition">MP</button>`},
	} {
		out := renderUpload(t, PageVars{UploadVars: UploadVars{
			Optimized:     map[string][]OptimizedUploadEntry{"CK": {tc.entry}},
			OptimizedKeys: []string{"CK"},
		}})
		if !strings.Contains(out, tc.want) {
			t.Errorf("%+v: no %s", tc.entry, tc.want)
		}
	}
}

// A Not bought row names a grade other than NM after the card, and its card
// view's note names every grade; a grade the settings ignored in pricing is
// marked, with its tooltip.
func TestLeftoverRowGrade(t *testing.T) {
	for _, tc := range []struct {
		entry LeftoverEntry
		want  []string
	}{
		{LeftoverEntry{CardID: "a", Condition: mtgban.SP, LoadedCondition: mtgban.SP}, []string{`</a> (SP)</div>`, `<span class="opt-cond-note">SP</span>`}},
		{LeftoverEntry{CardID: "a", LoadedCondition: mtgban.SP}, []string{`</a> <span class="cond-ignored" title="SP (ignored)">(SP)</span></div>`, `<span class="opt-cond-note ignored" title="SP (ignored)">SP</span>`}},
		{LeftoverEntry{CardID: "a", LoadedCondition: mtgban.NM}, []string{`</a> </div>`, `<span class="opt-cond-note ignored" title="NM (ignored)">NM</span>`}},
		{LeftoverEntry{CardID: "a"}, []string{`</a> </div>`, `<span class="opt-cond-note">NM</span>`}},
	} {
		out := renderUpload(t, PageVars{UploadVars: UploadVars{
			UploadEntries: []UploadEntry{{CardID: "a"}},
			NotBought:     []LeftoverEntry{tc.entry},
		}})
		section := regexp.MustCompile(`\s+`).ReplaceAllString(leftoverRows(out, "opt-not-bought"), " ")
		for _, want := range tc.want {
			if !strings.Contains(section, want) {
				t.Errorf("%+v: no %s in %s", tc.entry, want, section)
			}
		}
	}
}

// TestOptimizerRowsCarryTheCondition marks each row with its condition,
// which the backpack takes copies by.
func TestOptimizerRowsCarryTheCondition(t *testing.T) {
	out := renderUpload(t, PageVars{UploadVars: UploadVars{
		Optimized:     map[string][]OptimizedUploadEntry{"CK": {{CardID: "a", Condition: "SP"}, {CardID: "b"}}},
		OptimizedKeys: []string{"CK"},
	}})
	for _, want := range []string{`data-opt-id="a" data-opt-cond="SP"`, `data-opt-id="b" data-opt-cond=""`} {
		if !strings.Contains(out, want) {
			t.Errorf("no %s", want)
		}
	}
}

// TestUploadRowsCarryTheirSortKeys writes each row's tie-breaker keys and,
// where the sorting setting grouped it, its tie group.
func TestUploadRowsCarryTheirSortKeys(t *testing.T) {
	keys := map[string]uploadsort.Keys{"a": {Name: "counterspell", Set: "1999-04-11 seventh edition", Release: "1999-04-11", Number: "67", Finish: "0 nonfoil", Color: "1.01", Rarity: "3", TCGLow: "1.50"}}
	want := `data-k-name="counterspell" data-k-set="1999-04-11 seventh edition" data-k-release="1999-04-11" data-k-number="67" data-k-finish="0 nonfoil" data-k-color="1.01" data-k-rarity="3" data-k-tcglow="1.50"`
	out := renderUpload(t, PageVars{
		Metadata: cardMetadata{"a": {Name: "Counterspell"}, "b": {Name: "Opt"}},
		UploadVars: UploadVars{
			SortKeys:       keys,
			SinglesEntries: []UploadEntry{{CardID: "a", OriginalCondition: "SP", SortLead: 2}, {CardID: "b"}},
			Optimized:      map[string][]OptimizedUploadEntry{"CK": {{CardID: "a", Condition: "SP", SortLead: 3}, {CardID: "b"}}},
			OptimizedKeys:  []string{"CK"},
		},
	})
	for _, w := range []string{
		`data-opt-id="a"`, want + ` data-k-cond="1" data-k-lead="3"`,
		`data-hash="a"`, `data-k-cond="1" data-k-lead="2"`,
	} {
		if !strings.Contains(out, w) {
			t.Errorf("no %s", w)
		}
	}
	if strings.Count(out, "data-k-lead=") != 2 {
		t.Errorf("%d rows carry a tie group, want the 2 grouped ones", strings.Count(out, "data-k-lead="))
	}
}

// TestNotBoughtAlertBell draws a price alert bell on each Not bought row,
// on the buylist side at the row's condition and copies, with the dialog it opens, for a reader whose tier
// has alerts; Filtered out rows never get one.
func TestNotBoughtAlertBell(t *testing.T) {
	for _, can := range []bool{false, true} {
		out := renderUpload(t, PageVars{CanAlerts: can, UploadVars: UploadVars{
			UploadEntries: []UploadEntry{{CardID: "a"}, {CardID: "b"}},
			NotBought:     []LeftoverEntry{{CardID: "a", Condition: "SP", Quantity: 3}},
			FilteredOut:   []LeftoverEntry{{CardID: "b", Quantity: 1, Store: "ZZW", Price: 1}},
		}})
		bell := strings.Contains(leftoverRows(out, "opt-not-bought"), `class="opt-move-btn opt-alert-btn alert-link" data-card-id="a" data-side="buylist" data-cond="SP" data-qty="3"`)
		modal := strings.Contains(out, `id="alert-modal"`)
		if bell != can || modal != can {
			t.Errorf("CanAlerts %v: bell %v, dialog %v", can, bell, modal)
		}
		if strings.Contains(leftoverRows(out, "opt-filtered-out"), "opt-alert-btn") {
			t.Errorf("CanAlerts %v: a Filtered out row has a bell", can)
		}
	}
}

// TestResultsStoreColumnsMove marks the columns of the stores the list was
// priced against as draggable, with an × while another would be left, and
// leaves the custom buylist's column and a reader who may not change stores
// without either. The reload form carries a dragged order on.
func TestResultsStoreColumnsMove(t *testing.T) {
	vars := func(canChange bool, picked ...string) PageVars {
		return PageVars{UploadVars: UploadVars{
			CanChangeStores: canChange,
			EnabledSellers:  picked,
			ScraperKeys:     []string{"CK", "SCG", "custom"},
			UploadEntries:   []UploadEntry{{CardID: "a"}},
			SinglesEntries:  []UploadEntry{{CardID: "a"}},
			StoreOrder:      []string{"SCG", "CK"},
		}}
	}
	drop := `<button type="button" class="ures-store-drop"`
	out := renderUpload(t, vars(true, "CK", "SCG"))
	for _, w := range []string{
		`data-store="CK" data-store-kind="singles" draggable="true">`,
		`data-store="SCG" data-store-kind="singles" draggable="true">`,
		`<input type="hidden" name="stores" value="SCG"><input type="hidden" name="stores" value="CK">`,
	} {
		if !strings.Contains(out, w) {
			t.Errorf("no %s", w)
		}
	}
	if strings.Contains(out, `data-store="custom"`) {
		t.Error("the custom buylist's column moves")
	}
	if n := strings.Count(out, drop); n != 2 {
		t.Errorf("%d columns drop, want 2", n)
	}
	if out := renderUpload(t, vars(true, "CK")); strings.Count(out, drop) != 0 {
		t.Error("the one store left drops")
	}
	if out := renderUpload(t, vars(false, "CK", "SCG")); strings.Contains(out, `data-store-kind=`) || strings.Count(out, drop) != 0 {
		t.Error("columns move for a reader who may not change stores")
	}
}

// resultsTable renders the results table for one card priced at two stores.
func resultsTable(t *testing.T, buylist bool, loaded float64, prices map[string]float64) string {
	t.Helper()
	tmpl, err := template.New("upload.html").Funcs(funcMap).ParseFiles("templates/upload.html")
	if err != nil {
		t.Fatalf("parsing upload.html: %v", err)
	}
	const id = "card-1"
	root := PageVars{
		UploadVars: UploadVars{
			IsBuylist:    buylist,
			ResultPrices: map[string]map[string]float64{id + "NM": prices},
		},
		Metadata: map[string]GenericCard{id: {Name: "Test Card"}},
	}
	var b bytes.Buffer
	err = tmpl.ExecuteTemplate(&b, "ures-results-table", map[string]any{
		"Entries":   []UploadEntry{{CardID: id, OriginalCondition: "NM", OriginalPrice: loaded, Quantity: 1}},
		"StoreKeys": []string{"LOW", "HIGH"},
		"Quantity":  1,
		"Noun":      "card",
		"Root":      root,
	})
	if err != nil {
		t.Fatalf("rendering the results table: %v", err)
	}
	return b.String()
}

// A row the list came with no price for sorts as missing, last whichever
// way the Your Price column is sorted, as the store columns' empty cells
// do; a priced row sorts by its price.
func TestUploadYourPriceSortsUnpricedLast(t *testing.T) {
	tmpl, err := template.New("upload.html").Funcs(funcMap).ParseFiles("templates/upload.html")
	if err != nil {
		t.Fatalf("parsing upload.html: %v", err)
	}
	for _, table := range []string{"ures-results-table", "ures-notfound-table"} {
		for _, tc := range []struct {
			loaded float64
			want   string
		}{
			{0, `<td class="ures-price pc-key ures-yours" data-label="Your Price" data-sort="">`},
			{7.5, `<td class="ures-price pc-key ures-yours" data-label="Your Price" data-sort="7.50">`},
		} {
			var b bytes.Buffer
			err = tmpl.ExecuteTemplate(&b, table, map[string]any{
				"Entries":   []UploadEntry{{CardID: "card-1", OriginalCondition: "NM", OriginalPrice: tc.loaded, Quantity: 1}},
				"StoreKeys": []string{},
				"Quantity":  1,
				"Noun":      "card",
				"Root":      PageVars{Metadata: map[string]GenericCard{"card-1": {Name: "Test Card"}}},
			})
			if err != nil {
				t.Fatalf("%s: %v", table, err)
			}
			if !strings.Contains(b.String(), tc.want) {
				t.Errorf("%s, loaded %v: no %s", table, tc.loaded, tc.want)
			}
		}
	}
}

// A store with no price for the card is marked, for a phone to leave out,
// and a priced one is not; so are a store's totals.
func TestUploadResultsMarkUnpricedStores(t *testing.T) {
	marked := regexp.MustCompile(`class="ures-price[^"]* none" data-label="[^"]*" data-sort=""`)
	priced := regexp.MustCompile(`class="ures-price[^"]* none" data-label="[^"]*" data-sort="[^"]+"`)
	for _, tc := range []struct {
		name   string
		prices map[string]float64
		want   int
	}{
		{"both priced", map[string]float64{"LOW": 8, "HIGH": 12}, 0},
		{"one unpriced", map[string]float64{"HIGH": 12}, 1},
		{"none priced", map[string]float64{}, 2},
	} {
		out := resultsTable(t, true, 0, tc.prices)
		n := len(marked.FindAllString(out, -1))
		if n != tc.want {
			t.Errorf("%s: %d cells marked, want %d", tc.name, n, tc.want)
		}
		if priced.MatchString(out) {
			t.Errorf("%s: a priced cell is marked", tc.name)
		}
		// resultsTable passes no totals, so the row's two are both zero
		n = strings.Count(out, `class="ures-price none" style=`)
		if n != 2 {
			t.Errorf("%s: %d of the totals row's cells marked, want 2", tc.name, n)
		}
	}

	tmpl, err := template.New("upload.html").Funcs(funcMap).ParseFiles("templates/upload.html")
	if err != nil {
		t.Fatalf("parsing upload.html: %v", err)
	}
	totals := map[string]float64{"HIGH": 12}
	for strip, data := range map[string]map[string]any{
		"ures-cat-strip": {
			"CountLabel": "Cards",
			"Quantity":   1,
			"StoreKeys":  []string{"LOW", "HIGH"},
			"Root":       PageVars{UploadVars: UploadVars{TotalEntries: totals}},
		},
		"ures-unpacked-strip": {
			"Section":   UnpackedSection{Quantity: 1, Totals: totals},
			"StoreKeys": []string{"LOW", "HIGH"},
			"Root":      PageVars{},
		},
	} {
		var b bytes.Buffer
		err = tmpl.ExecuteTemplate(&b, strip, data)
		if err != nil {
			t.Fatalf("rendering %s: %v", strip, err)
		}
		n := strings.Count(b.String(), `class="res-summary-stat none"`)
		if n != 1 {
			t.Errorf("%s: %d totals marked, want 1", strip, n)
		}
	}
}

// renderUpload runs the upload page the way the server does, so the action is
// exercised rather than only parsed.
func renderUpload(t *testing.T, pageVars PageVars) string {
	// The cart buttons and Move to lists fillUploadResults hands the page
	pageVars.fillCarts(currentPrices(), pageVars.ScraperKeys)
	t.Helper()
	baseName, files := renderTemplateFiles("upload.html", false)
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatalf("parsing upload.html: %v", err)
	}
	pageVars.UserNav = &NavElem{}
	var b bytes.Buffer
	if err := tmpl.ExecuteTemplate(&b, baseName, pageVars); err != nil {
		t.Fatalf("rendering upload.html: %v", err)
	}
	return b.String()
}

// The offer carries no list with it: the rows are read off the page when it is
// taken, so a reader who never asks pays nothing for it.
func TestUnpackActionShipsNoList(t *testing.T) {
	skipWithoutDatastore(t)
	productUUID, _ := sealedProducts(t)
	if productUUID == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}
	entries := []UploadEntry{{CardID: productUUID, Quantity: 1, HasQuantity: true}}

	out := renderUpload(t, PageVars{
		UploadVars: UploadVars{
			UploadEntries: entries,
			UnpackSealed:  unpackableSealed(backend(), entries),
		},
	})

	if !strings.Contains(out, `onclick="window.runUnpack && runUnpack()"`) {
		t.Fatal("the unpack action is missing from a result holding a sealed product")
	}
	if !strings.Contains(out, `id="res_unpack"`) {
		t.Error("the form has no field to carry the request")
	}

	// Whatever the deck holds, none of it is in the page.
	picks, err := sealed.ProductDecklist(backend(), mustCard(t, productUUID).SetCode, productUUID)
	if err == nil && len(picks) > 0 {
		if strings.Contains(out, `value="`+picks[0]+`"`) {
			t.Error("the page carries the unpacked contents, which is what asking on demand avoids")
		}
	}
}

// Nothing to open, nothing to offer.
func TestUnpackActionAbsentWithoutSealed(t *testing.T) {
	skipWithoutDatastore(t)
	entries := []UploadEntry{{CardID: backend().GetUUIDs()[0], Quantity: 1, HasQuantity: true}}
	out := renderUpload(t, PageVars{
		UploadVars: UploadVars{
			UploadEntries: entries,
			UnpackSealed:  unpackableSealed(backend(), entries),
		},
	})
	if strings.Contains(out, `onclick="window.runUnpack && runUnpack()"`) {
		t.Error("an upload with no sealed rows still offered to unpack them")
	}
}

// The choice lives in the settings and reaches the upload: the toggle
// writes the cookie, and the form reads it back as the field the
// handler looks for. The toggle itself lives in the settings modal body,
// not the upload page's own markup.
func TestUnpackIsOfferedInTheSettings(t *testing.T) {
	signingEnabled(t, true)
	keepScrapers(t)

	body := fetchSettingsModal(t, grantSig(t, "Upload"))
	if !strings.Contains(body, `data-misc="unpack"`) {
		t.Fatal("the settings offer no way to unpack a list on upload")
	}

	out := renderUpload(t, PageVars{})
	script := loadedScript(t, out, "upload-options.js")
	if !strings.Contains(script, `opts.indexOf('unpack') >= 0`) {
		t.Error("the setting is never read back into the upload form")
	}
	if !strings.Contains(script, `add('unpack', 'true')`) {
		t.Error("the setting never reaches the handler as a field")
	}
	// The results page has its own field, set by the action; the setting must
	// not speak over a click that already said what it wanted.
	if !strings.Contains(script, `!form.querySelector('[name="unpack"]')`) {
		t.Error("the setting overrides the field the results page carries")
	}
}

// The page reads a box at a time: a section headed by the product, footed by
// what its own contents come to, and never by the page's totals.
func TestUnpackedResultsRenderASectionPerProduct(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, _ := sealedProducts(t)
	if sealed == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}
	product := mustCard(t, sealed)
	entries, _ := unpackSealed(backend(), []UploadEntry{{CardID: sealed, Quantity: 1, HasQuantity: true}})

	pageVars := PageVars{
		UploadVars: UploadVars{
			UploadEntries: entries,
			UnpackedFrom:  1,
			TotalEntries:  map[string]float64{"TCGLow": 999},
			ResultPrices:  map[string]map[string]float64{},
			MissingCounts: map[string]int{},
			MissingPrices: map[string]float64{},
			IndexKeys:     []string{"TCGLow"},
		},
		Metadata: map[string]GenericCard{},
	}
	for _, entry := range entries {
		pageVars.Metadata[entry.CardID] = uuid2card(backend(), currentPrices(), entry.CardID, false, nil)
	}
	pageVars.SealedIndexKeys = []string{"TCGLowEV"}
	pageVars.UnpackedSections = []UnpackedSection{{
		Product:      entries[0],
		Entries:      entries[1:],
		Quantity:     len(entries) - 1,
		Contents:     63,
		ProductPrice: 40,
		Totals:       map[string]float64{"TCGLow": 63},
		Missing:      map[string]int{},
		ProductIndex: map[string]float64{"TCGLowEV": 52},
	}}

	out := renderUpload(t, pageVars)

	if !strings.Contains(out, "ures-block-unpacked") {
		t.Fatal("the results carry no section for the opened product")
	}
	if !strings.Contains(out, product.Name) {
		t.Error("the section is not headed by the product it opened")
	}
	// The comparison the view exists for, and the section's own totals rather
	// than the page's.
	if !strings.Contains(out, "Sealed") || !strings.Contains(out, "Opened") {
		t.Error("the section does not weigh the box against its contents")
	}
	if !strings.Contains(out, "$ 63.00") || !strings.Contains(out, "$ 40.00") {
		t.Error("the section shows neither what the box cost nor what came out")
	}
	if strings.Contains(out, "$ 999.00") {
		t.Error("the section is footed with the page's totals instead of its own")
	}
	// The box's own expected value, which is the other half of the reading:
	// what it is reckoned to hold, beside what this one actually did.
	if !strings.Contains(out, "$ 52.00") {
		t.Error("the section does not carry the product's expected value")
	}
	// The product heads its section, so it is not also a row inside one.
	if strings.Contains(out, `<tr data-hash="`+sealed+`"`) {
		t.Error("the opened product is still rendered as a row of its own contents")
	}
}

// A section holds what a box holds and is read against what that box is worth,
// so its rows are not the reader's to remove: the comparison would be left
// standing while one side of it stopped being the product's contents.
func TestUnpackedRowsCannotBeRemoved(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, _ := sealedProducts(t)
	if sealed == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}
	entries, _ := unpackSealed(backend(), []UploadEntry{{CardID: sealed, Quantity: 1, HasQuantity: true}})

	pageVars := PageVars{
		UploadVars: UploadVars{
			UploadEntries: entries,
			UnpackedFrom:  1,
			TotalEntries:  map[string]float64{},
			ResultPrices:  map[string]map[string]float64{},
			MissingCounts: map[string]int{},
			MissingPrices: map[string]float64{},
		},
		Metadata: map[string]GenericCard{},
	}
	for _, entry := range entries {
		pageVars.Metadata[entry.CardID] = uuid2card(backend(), currentPrices(), entry.CardID, false, nil)
	}
	pageVars.UnpackedSections = []UnpackedSection{{
		Product:  entries[0],
		Entries:  entries[1:],
		Quantity: len(entries) - 1,
		Totals:   map[string]float64{},
		Missing:  map[string]int{},
	}}

	if out := renderUpload(t, pageVars); strings.Contains(out, "toggleRemoveRow(this)") {
		t.Error("an unpacked section offers to remove the cards that came out of the box")
	}

	// Every other list keeps the button: this is the unpacked view's rule, not
	// a new rule for the results.
	flat := PageVars{
		UploadVars: UploadVars{
			UploadEntries:     entries[1:],
			SinglesEntries:    entries[1:],
			DefaultResultView: "singles",
			TotalEntries:      map[string]float64{},
			ResultPrices:      map[string]map[string]float64{},
			MissingCounts:     map[string]int{},
			MissingPrices:     map[string]float64{},
		},
		Metadata: pageVars.Metadata,
	}
	if out := renderUpload(t, flat); !strings.Contains(out, "toggleRemoveRow(this)") {
		t.Error("an ordinary result no longer offers to remove a row")
	}
}

// Unpacking is asked in order to read what is inside these products, so the
// page it lands on is the one that shows them. The optimizer answers what to
// buy and where, which is a different question, and a standing preference for
// it does not carry here.
func TestUnpackedResultsIgnoreTheOptimizerPreference(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, _ := sealedProducts(t)
	if sealed == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}
	entries, _ := unpackSealed(backend(), []UploadEntry{{CardID: sealed, Quantity: 1, HasQuantity: true}})

	pageVars := PageVars{
		UploadVars: UploadVars{
			UploadEntries: entries,
			UnpackedFrom:  1,
			TotalEntries:  map[string]float64{},
			ResultPrices:  map[string]map[string]float64{},
			MissingCounts: map[string]int{},
			MissingPrices: map[string]float64{},
		},
		Metadata: map[string]GenericCard{},
	}
	for _, entry := range entries {
		pageVars.Metadata[entry.CardID] = uuid2card(backend(), currentPrices(), entry.CardID, false, nil)
	}
	pageVars.UnpackedSections = []UnpackedSection{{
		Product:  entries[0],
		Entries:  entries[1:],
		Quantity: len(entries) - 1,
		Totals:   map[string]float64{},
		Missing:  map[string]int{},
	}}

	out := renderUpload(t, pageVars)
	if strings.Contains(out, "opts.indexOf('noresults')") || !strings.Contains(out, "sessionStorage.getItem('uploadResView') : 'results';") {
		t.Error("an unpacked page still follows the preference for the optimizer")
	}

	// Every other result keeps the preference it was given.
	flat := pageVars
	flat.UnpackedSections = nil
	flat.UnpackedFrom = 0
	flat.SinglesEntries = entries[1:]
	if out := renderUpload(t, flat); !strings.Contains(out, "opts.indexOf('noresults')") {
		t.Error("an ordinary result no longer follows the preference")
	}
}

// The send buttons name the section's store in a form the registry accepts.
func TestOptimizerSendButtonsNameTheirStore(t *testing.T) {
	out := renderUpload(t, PageVars{UploadVars: UploadVars{
		IsBuylist:       true,
		Optimized:       map[string][]OptimizedUploadEntry{"CK": {{CardID: "card-a", Quantity: 2}}},
		OptimizedKeys:   []string{"CK"},
		OptimizedTotals: map[string]float64{"CK": 1},
	}})
	for _, value := range []string{"sellcart", "csv", "tcg_csv"} {
		want := `data-track="ui.optimizer.send" data-track-value="` + value + `" data-track-scope="CK"`
		if !strings.Contains(out, want) {
			t.Errorf("no send button with %s", want)
		}
	}
}

// The switch offers the side the results are not on, and says so in the label:
// a button reading "Buylist" on a buylist page is the mode you are already in.
func TestModeSwitchOffersTheOtherSide(t *testing.T) {
	for _, tc := range []struct {
		buylist bool
		offers  string
		hides   string
	}{
		{false, "Switch to Buylist", "Switch to Retail"},
		{true, "Switch to Retail", "Switch to Buylist"},
	} {
		out := renderUpload(t, PageVars{
			UploadVars: UploadVars{
				UploadEntries: []UploadEntry{{CardID: "card-1"}},
				IsBuylist:     tc.buylist,
				CanBuylist:    true,
			},
		})
		if !strings.Contains(out, tc.offers) {
			t.Errorf("buylist=%v: the results do not offer %q", tc.buylist, tc.offers)
		}
		if strings.Contains(out, tc.hides) {
			t.Errorf("buylist=%v: the results offer %q, which is the mode they are in", tc.buylist, tc.hides)
		}
		if !strings.Contains(out, `onclick="window.switchUploadMode && switchUploadMode()"`) {
			t.Errorf("buylist=%v: the switch has no action behind it", tc.buylist)
		}
		// The field the action flips, and the value the page came back as.
		want := fmt.Sprintf(`id="res_mode" name="mode" value="%v"`, tc.buylist)
		if !strings.Contains(out, want) {
			t.Errorf("buylist=%v: the form does not carry %s", tc.buylist, want)
		}
	}
}

// Flipping sides costs no upload because it costs no page weight either: the
// rows are read off the results when the switch is taken, the way the exports
// read them, so the page ships no second copy of the list to carry them.
func TestModeSwitchShipsNoSecondCopyOfTheList(t *testing.T) {
	cards := twoCards(t)

	var entries []UploadEntry
	for _, card := range cards {
		entries = append(entries, UploadEntry{CardID: card, Quantity: 1, HasQuantity: true})
	}
	out := renderUpload(t, PageVars{UploadVars: UploadVars{UploadEntries: entries, CanBuylist: true}})

	for _, card := range cards {
		if strings.Count(out, card) > 1 {
			t.Errorf("%s appears %d times: once is the row itself, more is a copy to post back",
				card, strings.Count(out, card))
		}
	}
}

// Without the grant there is no switch to take, so its place says what taking
// it would show rather than going quiet about it.
func TestModeSwitchUpsellsWithoutTheGrant(t *testing.T) {
	out := renderUpload(t, PageVars{
		UploadVars: UploadVars{
			UploadEntries: []UploadEntry{{CardID: "card-1"}},
			CanBuylist:    false,
		},
	})

	if strings.Contains(out, `onclick="window.switchUploadMode && switchUploadMode()"`) {
		t.Error("the results offer a switch to a mode the reader cannot have")
	}
	if !strings.Contains(out, "res-mode-upsell") {
		t.Fatal("the switch is gone and nothing stands in its place")
	}
	if !strings.Contains(out, "Legacy tier") {
		t.Error("the upsell does not say what buylist mode takes")
	}
	if !strings.Contains(out, "patreon.com/MTGBAN") {
		t.Error("the upsell does not say where to get it")
	}
}

// The card view's button and script serve the Results as well as the
// Optimizer, so a list with no Optimizer tab still has them.
func TestResultsCardViewWithoutTheOptimizer(t *testing.T) {
	for _, tc := range []struct {
		name      string
		optimized map[string][]OptimizedUploadEntry
	}{
		{"results only", nil},
		{"with the optimizer", map[string][]OptimizedUploadEntry{"CK": {{CardID: "card-1"}}}},
	} {
		out := renderUpload(t, PageVars{
			UploadVars: UploadVars{
				UploadEntries: []UploadEntry{{CardID: "card-1"}},
				Optimized:     tc.optimized,
			},
		})
		if n := strings.Count(out, "res-view-btn"); n != 1 {
			t.Errorf("%s: %d view buttons, want 1", tc.name, n)
		}
		if n := strings.Count(out, "/js/upload-view.js"); n != 1 {
			t.Errorf("%s: upload-view.js loaded %d times, want 1", tc.name, n)
		}
	}
}

// An icon fetched from a cdn cannot be on the page in the first frame: the
// button paints bare and then widens around the icon when the library lands.
// The ones this page draws as it loads are in the markup it serves, so there
// is nothing to wait for and nothing to shift.
func TestResultIconsDoNotWaitOnALibrary(t *testing.T) {
	for _, tc := range []struct {
		name       string
		pageVars   PageVars
		drawn      []string
		notWaiting []string
	}{
		{
			name: "the switch, and the actions beside it",
			pageVars: PageVars{
				UploadVars: UploadVars{
					UploadEntries: []UploadEntry{{CardID: "card-1"}},
					CanBuylist:    true,
					CanShare:      true,
					UnpackSealed:  1,
				},
			},
			drawn:      []string{"arrow-left-right", "share-2", "package-open"},
			notWaiting: []string{"arrow-left-right", "share-2", "package-open"},
		},
		{
			name: "the upsell that stands in the switch's place",
			pageVars: PageVars{
				UploadVars: UploadVars{
					UploadEntries: []UploadEntry{{CardID: "card-1"}},
					CanBuylist:    false,
				},
			},
			drawn:      []string{"lock"},
			notWaiting: []string{"lock"},
		},
	} {
		out := renderUpload(t, tc.pageVars)
		for _, icon := range tc.drawn {
			if !strings.Contains(out, `<svg class="lucide lucide-`+icon+`"`) {
				t.Errorf("%s: %s is not drawn into the page", tc.name, icon)
			}
		}
		for _, icon := range tc.notWaiting {
			if strings.Contains(out, `data-lucide="`+icon+`"`) {
				t.Errorf("%s: %s is left for the library to fill in", tc.name, icon)
			}
		}
	}
}

// A bulk row names the shelf for its store, links its offer to it, shows a
// boxed rate as the box's price, sorts by the price a card, can be moved to
// Not bought, and keeps the alert bell a Not bought row has.
func TestUploadBulkRender(t *testing.T) {
	lot := bulkrates.Tier{Name: "1000 Bulk Commons/Uncommons", Price: 3, Lot: 1000, Link: "https://example.com/bulk"}
	out := renderUpload(t, PageVars{CanAlerts: true, UploadVars: UploadVars{
		IsBuylist:     true,
		ScraperKeys:   []string{"CK"},
		UploadEntries: []UploadEntry{{CardID: "a"}},
		FilteredOut:   []LeftoverEntry{{CardID: "a", Quantity: 1, Bulk: lot, Price: lot.Each()}},
	}})
	section := leftoverRows(out, "opt-filtered-out")
	for _, want := range []string{
		`<span title="1000 Bulk Commons/Uncommons">CSI Bulk</span>`,
		`data-sort="0.0030"><span class="offer">$ <a href="https://example.com/bulk" target="_blank" rel="noopener" title="1000 Bulk Commons/Uncommons" data-track="ui.optimizer" data-track-value="bulk_link">3.00 / 1000</a>`,
		`class="opt-move-btn"`,
		`class="opt-move-btn opt-alert-btn alert-link" data-card-id="a" data-side="buylist"`,
	} {
		if !strings.Contains(section, want) {
			t.Errorf("no %s in %s", want, section)
		}
	}
	if strings.Contains(section, "/go/b/") {
		t.Errorf("a bulk row links through a store: %s", section)
	}
}

// greenCells answers which stores' prices came out green.
func greenCells(t *testing.T, buylist bool, loaded float64, prices map[string]float64) []string {
	t.Helper()
	var green []string
	for _, m := range regexp.MustCompile(`class="ures-price best(?: pc-key)?" data-label="[^"]*" data-sort="[^"]*">\s*<a href="[^"]*/(\w+)/card-1"`).FindAllStringSubmatch(resultsTable(t, buylist, loaded, prices), -1) {
		green = append(green, m[1])
	}
	return green
}

// Green is what the legend says: a buylist offer above the price the list
// came with. A list with no prices, a ManaBox deck for one, has nothing to
// compare with and shows no green.
func TestUploadResultsGreenFollowsTheLegend(t *testing.T) {
	prices := map[string]float64{"LOW": 8, "HIGH": 12}
	for _, tc := range []struct {
		name    string
		buylist bool
		loaded  float64
		want    []string
	}{
		{"buylist above the loaded price", true, 10, []string{"HIGH"}},
		{"buylist, both stores above", true, 5, []string{"LOW", "HIGH"}},
		// Equal is not above.
		{"buylist at the loaded price", true, 12, nil},
		{"buylist with no loaded price", true, 0, nil},
		{"retail", false, 10, nil},
	} {
		got := greenCells(t, tc.buylist, tc.loaded, prices)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: green %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A phone's card shows one store beside your price: the most a buylist
// pays, or the least a store asks, and never a store with no price.
func TestUploadPhoneCardBestStore(t *testing.T) {
	key := regexp.MustCompile(`class="ures-price[^"]* pc-key" data-label="[^"]*" data-sort="[^"]*">\s*<a href="[^"]*/(\w+)/card-1"`)
	for _, tc := range []struct {
		name    string
		buylist bool
		prices  map[string]float64
		want    []string
	}{
		{"buylist", true, map[string]float64{"LOW": 8, "HIGH": 12}, []string{"HIGH"}},
		{"retail", false, map[string]float64{"LOW": 8, "HIGH": 12}, []string{"LOW"}},
		{"retail, one store unpriced", false, map[string]float64{"HIGH": 12}, []string{"HIGH"}},
		{"no store priced", true, map[string]float64{}, nil},
	} {
		var got []string
		for _, m := range key.FindAllStringSubmatch(resultsTable(t, tc.buylist, 10, tc.prices), -1) {
			got = append(got, m[1])
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: card shows %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A linked price must be visibly a link. It keeps the column's own colour
// on purpose - a row of blue numbers reads as a different kind of figure -
// and the site's anchors carry no underline of their own, so without a
// rule here the link is indistinguishable from plain text.
func TestALinkedPriceLooksLikeOne(t *testing.T) {
	sheet, err := os.ReadFile("css/upload.css")
	if err != nil {
		t.Fatalf("reading the stylesheet: %v", err)
	}

	rule := regexp.MustCompile(`(?s)\.ures-price a[^{]*\{(.*?)\}`).FindStringSubmatch(string(sheet))
	if rule == nil {
		t.Fatal("nothing styles a linked price")
	}
	// The underline itself, and not merely a word: text-underline-offset
	// and text-decoration-color both say "underline" while drawing none
	// on their own.
	drawn := strings.Contains(rule[1], "text-decoration: underline") ||
		strings.Contains(rule[1], "text-decoration-line: underline")
	if !drawn {
		t.Error("a linked price is given no affordance, so it reads as plain text")
	}
}
