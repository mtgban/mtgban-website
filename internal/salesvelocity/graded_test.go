package salesvelocity

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
)

var gradedNow = time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)

func gradedMatch(productID int64, printing string) string {
	switch productID {
	case 1:
		return "charizard"
	case 2:
		return "pikachu"
	case 3:
		return "promo"
	case 4:
		return "pikachu5"
	case 5:
		return "hoopa"
	case 6:
		return "sheoldred"
	}
	return ""
}

func gradedNumbers(cardID string) catalogCard {
	switch cardID {
	case "charizard":
		return catalogCard{printedNumber: printedNumber{number: "4", total: "102"}}
	case "pikachu":
		return catalogCard{printedNumber: printedNumber{number: "9"}}
	case "pikachu5":
		return catalogCard{printedNumber: printedNumber{number: "5"}}
	case "hoopa":
		return catalogCard{printedNumber: printedNumber{number: "155"}, nonEnglish: true}
	case "sheoldred":
		return catalogCard{printedNumber: printedNumber{number: "107"}}
	}
	return catalogCard{}
}

func gradedSale(product int64, company string, grade float64, label string, days int, cents int64, title string) gradedRow {
	return gradedRow{
		ProductID: product,
		Printing:  "Holofoil",
		Company:   company,
		Grade:     grade,
		Label:     label,
		Cents:     cents,
		At:        gradedNow.AddDate(0, 0, -days),
		Source:    "ebay",
		ListingID: fmt.Sprintf("%d-%d-%d", product, days, cents),
		Title:     title,
	}
}

var psa10 = mtgban.Slab{Grader: "PSA", Score: 10}

func TestNumberDigits(t *testing.T) {
	for number, want := range map[string]string{
		"004/102": "4",
		"4":       "4",
		"GG48":    "48",
		"TG05":    "5",
		"177a":    "177",
		"SV049":   "49",
		"000":     "0",
		"PW":      "",
		"":        "",
	} {
		got := numberDigits(number)
		if got != want {
			t.Errorf("numberDigits(%q) = %q, want %q", number, got, want)
		}
	}
}

func TestTitleNumbers(t *testing.T) {
	for title, want := range map[string][]printedNumber{
		"Charizard 4/102 Base Set PSA 9":                  {{"4", "102"}},
		"Pokemon 2019 Charizard GX SV49/SV94 Shiny Vault": {{"49", "94"}},
		"Mew #GG10 / GG70 Crown Zenith PSA 10":            {{"10", "70"}},
		"Rayquaza Promos #177a /168 PSA 9":                {{"177", "168"}},
		"2003 Skyridge Moltres H20/144 PSA 9":             {{"20", "144"}},
		"Detective Pikachu Greninja Holo 9/28 PSA 9":      {{"9", "28"}},
		"Captain Pikachu PSA 10":                          nil,
		"Charizard 1999 Base Set Holo PSA 10/10":          nil,
		"Wartortle 151 PSA 10 Gem Mint 171/165":           {{"171", "165"}},
		"Umbreon Neo Discovery 13 BGS 9.5 9.5/9.5/9.5/10": nil,
		"Mega Charizard X EX #023 Promo 10/10/10 Subs":    nil,
		"TAG Gem Mint 10 Mewtwo GX SV59 RANK #8/51":       nil,
		"Galarian Moltres Zapdos Articuno 181/182/183":    {{"181", "182"}},
	} {
		got := titleNumbers(title)
		if !slices.Equal(got, want) {
			t.Errorf("titleNumbers(%q) = %q, want %q", title, got, want)
		}
	}
}

func TestCleanTitle(t *testing.T) {
	for title, want := range map[string]string{
		"Sold  Aug 5, 2025Poliwhirl 176/165 PSA 10 Gem MintOpens in a new window or tab":          "Poliwhirl 176/165 PSA 10 Gem Mint",
		"Sold  Oct 7, 20252022 Pokemon Pikachu PSA 9Opens in a new window or tabConsign with us!": "2022 Pokemon Pikachu PSA 9",
		"2002 Pokemon Legendary Collection Dark Wartortle #39 CGC 10 GEM MINT":                    "2002 Pokemon Legendary Collection Dark Wartortle #39 CGC 10 GEM MINT",
	} {
		got := cleanTitle(title)
		if got != want {
			t.Errorf("cleanTitle(%q) = %q, want %q", title, got, want)
		}
	}
}

func TestNamesNumber(t *testing.T) {
	cases := []struct {
		title, digits string
		want          bool
	}{
		{"Charizard 4/102 Base Set PSA 9", "4", true},
		{"Charizard #004 Base Set", "4", true},
		// The grade's digits are not the card's.
		{"Charizard Base Set PSA 4", "4", false},
		{"Charizard Base Set CGC 9.5", "9", false},
		{"Pikachu Gem Mint 10", "10", false},
		{"Charizard 1999 Base Set PSA 10", "4", false},
	}
	for _, c := range cases {
		got := namesNumber(c.title, c.digits)
		if got != c.want {
			t.Errorf("namesNumber(%q, %q) = %v, want %v", c.title, c.digits, got, c.want)
		}
	}
}

func TestGradedSlab(t *testing.T) {
	cases := []struct {
		company string
		grade   float64
		label   string
		want    mtgban.Slab
		listed  bool
	}{
		{"PSA", 10, "", psa10, true},
		{"CGC", 10, "gemMint", mtgban.Slab{Grader: "CGC", Score: 10}, true},
		{"CGC", 10, "pristine", mtgban.Slab{Grader: "CGC", Score: 10, Label: "Pristine"}, true},
		{"BGS", 10, "blackLabel", mtgban.Slab{Grader: "BGS", Score: 10, Label: "Black Label"}, true},
		{"BGS", 9.5, "", mtgban.Slab{Grader: "BGS", Score: 9.5}, true},
		{"tag", 8, "", mtgban.Slab{Grader: "TAG", Score: 8}, true},
		{"AIGRADING", 9.5, "", mtgban.Slab{Grader: "AiGrading", Score: 9.5}, true},
		{"sgc", 10, "", mtgban.Slab{Grader: "SGC", Score: 10}, true},
		// No group on the Graded page for these.
		{"ACE", 10, "", mtgban.Slab{}, false},
		{"PSA", 10, "someNewTier", mtgban.Slab{}, false},
		// A score off the 1-10 scale is no slab: Alt stores word grades down to 0.
		{"PSA", 0, "", mtgban.Slab{}, false},
		{"PSA", 0.5, "", mtgban.Slab{}, false},
		{"PSA", 11, "", mtgban.Slab{}, false},
		{"PSA", 1, "", mtgban.Slab{Grader: "PSA", Score: 1}, true},
	}
	// SGC is listed when go-mtgban's Graders names it (its ADR-0008), and not before.
	sgc := mtgban.Slab{Grader: "SGC", Score: 10}
	if !slices.Contains(mtgban.Graders(), "SGC") {
		sgc = mtgban.Slab{}
	}
	cases = append(cases, struct {
		company string
		grade   float64
		label   string
		want    mtgban.Slab
		listed  bool
	}{"SGC", 10, "", sgc, sgc.Grader != ""})
	for _, c := range cases {
		got, listed := gradedSlab(c.company, c.grade, c.label)
		if got != c.want || listed != c.listed {
			t.Errorf("gradedSlab(%q, %v, %q) = %+v, %v; want %+v, %v", c.company, c.grade, c.label, got, listed, c.want, c.listed)
		}
	}
}

func TestGradedBuilderKeepsNewest(t *testing.T) {
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	for i := range recentDepth + 5 {
		gb.add(gradedSale(1, "PSA", 10, "", i, int64(50000+i), "Charizard 4/102 Base Set PSA 10"))
	}

	grade := gb.snapshot().For("charizard").Grades[psa10]
	if grade == nil {
		t.Fatal("no PSA 10 sales kept")
	}
	if len(grade.Sales) != recentDepth {
		t.Fatalf("kept %d sales, want %d", len(grade.Sales), recentDepth)
	}
	for i := 1; i < len(grade.Sales); i++ {
		if grade.Sales[i].At > grade.Sales[i-1].At {
			t.Errorf("sale %d is newer than sale %d", i, i-1)
		}
	}
	if grade.Sales[0].Cents != 50000 {
		t.Errorf("newest sale at %d cents, want 50000", grade.Sales[0].Cents)
	}
	if gb.st.kept != recentDepth+5 {
		t.Errorf("counted %d sales kept, want every one read", gb.st.kept)
	}
}

func TestGradedBuilderDropsAnotherNumber(t *testing.T) {
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	gb.add(gradedSale(1, "PSA", 8, "", 1, 40000, "Charizard 4/102 Base Set PSA 8"))
	// Base Set 2's Charizard: the same digits over another total.
	gb.add(gradedSale(1, "PSA", 8, "", 2, 20000, "Charizard 4/130 Base Set 2 PSA 8"))
	gb.add(gradedSale(1, "PSA", 8, "", 4, 21000, "Charizard 11/108 Evolutions PSA 8"))
	// A title with no number is kept.
	gb.add(gradedSale(1, "PSA", 8, "", 3, 41000, "Charizard Base Set Holo PSA 8"))

	snap := gb.snapshot()
	grade := snap.For("charizard").Grades[mtgban.Slab{Grader: "PSA", Score: 8}]
	if grade == nil || len(grade.Sales) != 2 {
		t.Fatalf("kept %+v, want the two sales naming no other number", grade)
	}
	if gb.st.otherNumber != 2 {
		t.Errorf("dropped %d naming another number, want 2", gb.st.otherNumber)
	}
}

func TestGradedBuilderDropsCatchAllCard(t *testing.T) {
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	for i := range catchAllSales {
		title := "Captain Pikachu Gem Pack PSA 10"
		if i < 2 {
			title = "Pikachu World Collection 9 PSA 10"
		}
		gb.add(gradedSale(2, "PSA", 10, "", i, 10000, title))
	}
	// The day eBay's sold date prints is not the card's number.
	for i := range catchAllSales {
		gb.add(gradedSale(4, "PSA", 10, "", i, 10000, "Sold  Aug 5, 2025Captain Pikachu Gem Pack PSA 10Opens in a new window or tab"))
	}
	// Few sales: too few to judge, kept.
	for i := range 3 {
		gb.add(gradedSale(3, "PSA", 10, "", i, 10000, "Some Promo PSA 10"))
	}

	snap := gb.snapshot()
	if snap.For("pikachu") != nil {
		t.Error("kept a card whose titles rarely carry its number")
	}
	if snap.For("pikachu5") != nil {
		t.Error("read the sold date's day as the card's number")
	}
	if snap.For("promo") == nil {
		t.Error("dropped a card with no number to judge it by")
	}
	if gb.st.catchAllCards != 2 || gb.st.catchAllSales != 2*catchAllSales {
		t.Errorf("dropped %d sales on %d cards, want %d on 2", gb.st.catchAllSales, gb.st.catchAllCards, 2*catchAllSales)
	}
}

// SGC follows mtgban.Graders: where it lists SGC (go-mtgban ADR-0008) an SGC
// sale, ours or the source's, is kept under its own slab; before, it is
// counted with the other graders.
func TestGradedBuilderFollowsTheGradersForSGC(t *testing.T) {
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	gb.add(auctionSale(1, "SGC", 10, 4, 70000, "Charizard 4/102 Base Set SGC 10", "with_premium"))
	listed := slices.Contains(mtgban.Graders(), "SGC")
	kept := 0
	if card := gb.snapshot().For("charizard"); card != nil {
		kept = len(card.Grades[mtgban.Slab{Grader: "SGC", Score: 10}].Sales)
	}
	if listed && (kept != 1 || gb.st.ungraded != 0) {
		t.Errorf("SGC is a grader: kept %d, dropped %d as other graders; want 1, 0", kept, gb.st.ungraded)
	}
	if !listed && (kept != 0 || gb.st.ungraded != 1) {
		t.Errorf("SGC is no grader: kept %d, dropped %d as other graders; want 0, 1", kept, gb.st.ungraded)
	}
}

func TestGradedBuilderSkipsUnlistedAndUnmatched(t *testing.T) {
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	gb.add(gradedSale(9, "PSA", 10, "", 1, 10000, "Unknown card"))
	gb.add(gradedSale(1, "ACE", 10, "", 1, 10000, "Charizard 4/102 ACE 10"))
	gb.add(gradedSale(1, "PSA", 10, "", 1, 0, "Charizard 4/102 PSA 10"))

	snap := gb.snapshot()
	if len(snap.Cards) != 0 {
		t.Errorf("kept %d cards, want none", len(snap.Cards))
	}
	if gb.st.unmatched != 1 || gb.st.ungraded != 1 || gb.st.unpriced != 1 {
		t.Errorf("unmatched %d, ungraded %d, unpriced %d; want 1 each", gb.st.unmatched, gb.st.ungraded, gb.st.unpriced)
	}
	report := gb.st.report(0)
	if !strings.Contains(report, "1 unmatched, 1 of other graders or grades, 1 with no price or date") {
		t.Errorf("report %q does not name each drop", report)
	}
	gb.st.crawled = "newest matched sale: fanatics none"
	report = gb.st.report(0)
	if !strings.HasSuffix(report, "; newest matched sale: fanatics none") {
		t.Errorf("report %q does not end on the crawled line", report)
	}
}

func TestGradeSalesGroup(t *testing.T) {
	var sales []GradedSale
	for i := range RecentShown + 2 {
		sales = append(sales, GradedSale{At: uint32(gradedNow.AddDate(0, 0, -i).Unix()), Cents: 50000, ListingID: fmt.Sprint(i)})
	}
	sales[0] = GradedSale{At: uint32(gradedNow.Unix()), Cents: 51500, ListingID: "357409617632"}
	sales[1].Source, sales[1].ListingID = SourceFanatics, "fanatics:WEEKLY5559473"
	// A best offer's price is the ask: listed, not in the median.
	sales[2].BestOffer, sales[2].Cents = true, 999900
	// A hammer price is before the buyer's premium: listed, not in the median.
	sales[3].Hammer, sales[3].Cents = true, 100

	group := (&GradeSales{Sales: sales}).Group("PSA 10", gradedNow, currency.Display{}, "")
	if group.Grade != "PSA 10" || !group.Slab {
		t.Errorf("group %+v", group)
	}
	if group.Median != "500.00" || group.MedianLabel != "90d median" {
		t.Errorf("%s %q, want the 90d median 500.00", group.MedianLabel, group.Median)
	}
	if len(group.Shown) != RecentShown || len(group.More) != 2 {
		t.Errorf("shown %d, more %d; want %d, 2", len(group.Shown), len(group.More), RecentShown)
	}
	ebay, fanatics, offer := group.Shown[0], group.Shown[1], group.Shown[2]
	if ebay.Source != "eBay" || ebay.Link != "https://www.ebay.com/itm/357409617632?nordt=true" || ebay.Price != "515.00" || ebay.Date != "2026-11-26" {
		t.Errorf("eBay line %+v", ebay)
	}
	if fanatics.Source != "Fanatics" || fanatics.Link != "https://sales-history.fanaticscollect.com/items/WEEKLY5559473" {
		t.Errorf("Fanatics line %+v", fanatics)
	}
	if offer.Qty != "B.O." || offer.Note == "" || ebay.Qty != "" {
		t.Errorf("best offer marked %q, plain sale marked %q", offer.Qty, ebay.Qty)
	}

	allOffers := (&GradeSales{Sales: []GradedSale{{Cents: 100, BestOffer: true}}}).Group("CGC 10 Pristine", gradedNow, currency.Display{}, "")
	if allOffers.Median != "" {
		t.Errorf("median of best offers alone %q, want none", allOffers.Median)
	}
	allHammer := (&GradeSales{Sales: []GradedSale{{Cents: 100, Hammer: true}}}).Group("PSA 10", gradedNow, currency.Display{}, "")
	if allHammer.Median != "" {
		t.Errorf("median of hammer prices alone %q, want none", allHammer.Median)
	}
	allUnknown := (&GradeSales{Sales: []GradedSale{{Cents: 100, BasisUnknown: true}}}).Group("PSA 10", gradedNow, currency.Display{}, "")
	if allUnknown.Median != "" {
		t.Errorf("median of prices of unknown basis alone %q, want none", allUnknown.Median)
	}

	// Four paid sales in the last 90 days are too few for a median of their
	// own, a fifth sale of them a best offer: the newest old one counts too.
	var few []GradedSale
	for i, cents := range []uint32{60000, 50000, 99900, 40000, 30000} {
		few = append(few, GradedSale{At: uint32(gradedNow.AddDate(0, 0, -i).Unix()), Cents: cents, BestOffer: cents == 99900})
	}
	for i, cents := range []uint32{35000, 10000, 10000} {
		few = append(few, GradedSale{At: uint32(gradedNow.AddDate(0, 0, -91-i).Unix()), Cents: cents})
	}
	thin := (&GradeSales{Sales: few}).Group("PSA 10", gradedNow, currency.Display{}, "")
	if thin.Median != "400.00" || thin.MedianNote != "Median of the newest 5 paid sales" {
		t.Errorf("%q, %q, want 400.00 of the newest 5 paid sales", thin.Median, thin.MedianNote)
	}
}

func TestGradedLineMarks(t *testing.T) {
	hammer := gradedLine(GradedSale{At: uint32(gradedNow.Unix()), Cents: 100, Source: SourceGoldin, Ours: true, Hammer: true, ListingID: "1"}, currency.Display{}, "")
	if hammer.Icon != "gavel" || !strings.Contains(hammer.Note, "before buyer's premium") {
		t.Errorf("hammer price marked %q, %q; want gavel, before buyer's premium", hammer.Icon, hammer.Note)
	}
	unknown := gradedLine(GradedSale{At: uint32(gradedNow.Unix()), Cents: 100, Source: SourceAlt, Ours: true, BasisUnknown: true, ListingID: "1"}, currency.Display{}, "")
	if unknown.Icon != "circle-help" || !strings.Contains(unknown.Note, "does not say") {
		t.Errorf("price of unknown basis marked %q, %q; want circle-help, the house does not say", unknown.Icon, unknown.Note)
	}
	plain := gradedLine(GradedSale{At: uint32(gradedNow.Unix()), Cents: 100, Source: SourceGoldin, Ours: true, ListingID: "1"}, currency.Display{}, "")
	if plain.Qty != "" || plain.Icon != "" || plain.Note != "" {
		t.Errorf("price with the premium marked %q, %q, %q", plain.Qty, plain.Icon, plain.Note)
	}
}

// Our crawl's Fanatics sale id is Fanatics's own item id, the one
// pokemonpricetracker's listing ids carry after "fanatics:" and its sale
// URLs end with, so it links to the same page; the other houses have no
// lot page the site can build yet, and link nowhere.
func TestGradedLineLinks(t *testing.T) {
	cases := []struct {
		sale GradedSale
		want string
	}{
		{GradedSale{Source: SourceEBay, ListingID: "357409617632"}, "https://www.ebay.com/itm/357409617632?nordt=true"},
		{GradedSale{Source: SourceFanatics, ListingID: "fanatics:PREMIER7618"}, "https://sales-history.fanaticscollect.com/items/PREMIER7618"},
		{GradedSale{Source: SourceFanatics, Ours: true, ListingID: "WEEKLY6917095"}, "https://sales-history.fanaticscollect.com/items/WEEKLY6917095"},
		{GradedSale{Source: SourceGoldin, Ours: true, ListingID: "g1"}, ""},
		{GradedSale{Source: SourceAlt, Ours: true, ListingID: "a1"}, ""},
		{GradedSale{Source: SourceHeritage, Ours: true, ListingID: "h1"}, ""},
	}
	for _, c := range cases {
		line := gradedLine(c.sale, currency.Display{}, "")
		if line.Link != c.want || line.Source != c.sale.Source.String() || line.Source == "" {
			t.Errorf("%v %q: source %q, link %q; want %q", c.sale.Source, c.sale.ListingID, line.Source, line.Link, c.want)
		}
	}

	// A campaign id tags the eBay link alone.
	tagged := gradedLine(GradedSale{Source: SourceEBay, ListingID: "357409617632"}, currency.Display{}, "1234567890")
	want := "https://www.ebay.com/itm/357409617632?nordt=true&mkevt=1&mkcid=1&mkrid=711-53200-19255-0&campid=1234567890&toolid=10001"
	if tagged.Link != want || !tagged.Sponsored {
		t.Errorf("tagged eBay link %q, sponsored %v; want %q, sponsored", tagged.Link, tagged.Sponsored, want)
	}
	plain := gradedLine(GradedSale{Source: SourceEBay, ListingID: "357409617632"}, currency.Display{}, "")
	if plain.Sponsored {
		t.Error("an untagged eBay link is sponsored")
	}
	fanatics := gradedLine(GradedSale{Source: SourceFanatics, Ours: true, ListingID: "WEEKLY6917095"}, currency.Display{}, "1234567890")
	if fanatics.Link != "https://sales-history.fanaticscollect.com/items/WEEKLY6917095" || fanatics.Sponsored {
		t.Errorf("Fanatics link tagged: %q, sponsored %v", fanatics.Link, fanatics.Sponsored)
	}
}

func TestSourceCounts(t *testing.T) {
	cases := []struct {
		bySource [sourceCount]int
		want     string
	}{
		{[sourceCount]int{}, "|eBay|0|Fanatics|0"},
		{[sourceCount]int{SourceEBay: 1, SourceGoldin: 2}, "|eBay|1|Fanatics|0|Goldin|2"},
		// Alt and Goldin at zero write nothing; Heritage sold.
		{[sourceCount]int{SourceFanatics: 3, SourceHeritage: 1}, "|eBay|0|Fanatics|3|Heritage|1"},
	}
	for _, c := range cases {
		got := sourceCounts(c.bySource)
		if got != c.want {
			t.Errorf("sourceCounts(%v) = %q, want %q", c.bySource, got, c.want)
		}
	}
}

func TestSaleSource(t *testing.T) {
	for raw, want := range map[string]SaleSource{
		"ebay": SourceEBay, "fanatics": SourceFanatics, "goldin": SourceGoldin, "alt": SourceAlt, "heritage": SourceHeritage,
	} {
		got, ok := saleSource(raw)
		if got != want || !ok {
			t.Errorf("saleSource(%q) = %v, %v; want %v, true", raw, got, ok, want)
		}
	}
	for _, raw := range []string{"", "Fanatics", "sothebys"} {
		_, ok := saleSource(raw)
		if ok {
			t.Errorf("saleSource(%q) found a source, want none", raw)
		}
	}
	names := []string{SourceEBay.String(), SourceFanatics.String(), SourceGoldin.String(), SourceAlt.String(), SourceHeritage.String()}
	if !slices.Equal(names, []string{"eBay", "Fanatics", "Goldin", "Alt", "Heritage"}) {
		t.Errorf("source names %q", names)
	}
}

func TestGradedBuilderSources(t *testing.T) {
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	title := "Charizard 4/102 Base Set"
	ppt := gradedSale(1, "PSA", 10, "", 1, 10000, title)
	gb.add(ppt)
	ours := gradedSale(1, "PSA", 10, "", 2, 20000, title)
	ours.Source, ours.Ours, ours.Hammer = "goldin", true, true
	gb.add(ours)
	unknown := gradedSale(1, "PSA", 10, "", 3, 30000, title)
	unknown.Source = "sothebys"
	gb.add(unknown)

	card := gb.snapshot().For("charizard")
	sales := card.Grades[psa10].Sales
	if len(sales) != 2 {
		t.Fatalf("kept %d sales, want the two of known sources", len(sales))
	}
	if s := sales[0]; s.Source != SourceEBay || s.Ours || s.Hammer {
		t.Errorf("pokemonpricetracker sale %+v, want eBay, not ours, not hammer", s)
	}
	if s := sales[1]; s.Source != SourceGoldin || !s.Ours || !s.Hammer {
		t.Errorf("auction sale %+v, want Goldin, ours, hammer", s)
	}
	if card.BySource[SourceGoldin] != 1 || card.BySource[SourceEBay] != 1 {
		t.Errorf("by source %v, want one eBay and one Goldin", card.BySource)
	}
	if gb.st.unknownSource != 1 {
		t.Errorf("counted %d of unknown sources, want 1", gb.st.unknownSource)
	}
	if p := gb.st.problem(); !strings.Contains(p, "1 graded sales of an unknown source") {
		t.Errorf("problem %q does not count the unknown source", p)
	}
	if p := (gradedStats{}).problem(); p != "" {
		t.Errorf("problem %q with every source known, want none", p)
	}
}

func TestGradedVelocity(t *testing.T) {
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	title := "Charizard 4/102 Base Set"
	gb.add(gradedSale(1, "PSA", 10, "", 0, 200000, title))
	gb.add(gradedSale(1, "PSA", 9, "", 0, 80000, title))
	fanatics := gradedSale(1, "CGC", 10, "pristine", 3, 150000, title)
	fanatics.Source = "fanatics"
	gb.add(fanatics)
	// Out of the window: on record, not in the rate.
	gb.add(gradedSale(1, "PSA", 10, "", Window, 190000, title))
	card := gb.snapshot().For("charizard")
	if card.Sales != 3 || card.Days != 2 || card.BySource != [len(card.BySource)]int{SourceEBay: 2, SourceFanatics: 1} {
		t.Errorf("sales %d, days %d, by source %v; want 3, 2, eBay 2 and Fanatics 1", card.Sales, card.Days, card.BySource)
	}

	name := func(slab mtgban.Slab) string { return fmt.Sprintf("%s %g %s", slab.Grader, slab.Score, slab.Label) }
	rate, detail := card.Velocity(gradedNow, name, currency.Display{})
	if rate != "0.1/day" {
		t.Errorf("rate %q, want 0.1/day", rate)
	}
	// Today's pokemonpricetracker-only output, byte for byte.
	if want := "|sales|3|days|2/30\n|eBay|2|Fanatics|1\n\n|last sale|$ 2000.00 PSA 10  · Nov 26"; detail != want {
		t.Errorf("detail %q, want %q", detail, want)
	}

	// eBay and Fanatics always, another house only where it sold.
	houses := &GradedCard{
		Sales: 3, Days: 1, BySource: [len(card.BySource)]int{SourceEBay: 1, SourceGoldin: 2},
		Last: GradedSale{At: uint32(gradedNow.Unix()), Cents: 5000, Source: SourceGoldin, Hammer: true}, LastSlab: psa10,
	}
	_, detail = houses.Velocity(gradedNow, name, currency.Display{})
	// A hammer price is marked in words.
	if want := "|sales|3|days|1/30\n|eBay|1|Fanatics|0|Goldin|2\n\n|last sale|$ 50.00 PSA 10  · hammer · Nov 26"; detail != want {
		t.Errorf("detail %q, want %q", detail, want)
	}

	unknown := &GradedCard{Last: GradedSale{At: uint32(gradedNow.Unix()), Cents: 5000, Source: SourceAlt, BasisUnknown: true}, LastSlab: psa10}
	_, detail = unknown.Velocity(gradedNow, name, currency.Display{})
	if !strings.HasSuffix(detail, "|last sale|$ 50.00 PSA 10  · premium? · Nov 26") {
		t.Errorf("detail %q, want the last sale marked premium?", detail)
	}

	quiet := &GradedCard{Last: GradedSale{At: uint32(gradedNow.AddDate(-1, 0, 0).Unix()), Cents: 5000, BestOffer: true}, LastSlab: psa10}
	rate, detail = quiet.Velocity(gradedNow, name, currency.Display{})
	if rate != "0/day" || detail != "no sale in 30 days\n|last sale|$ 50.00 PSA 10  · offer · Nov 26, 2025" {
		t.Errorf("quiet card: rate %q, detail %q", rate, detail)
	}
	var none *GradedCard
	rate, detail = none.Velocity(gradedNow, name, currency.Display{})
	if rate != "" || detail != "" {
		t.Errorf("no card: rate %q, detail %q", rate, detail)
	}
}

func TestGradedTitleFilters(t *testing.T) {
	cases := []struct {
		title             string
		foreign, lot      bool
		guessed, contrary string
	}{
		{title: "Mega Tokyo's Pikachu 098/XY-P Japanese PSA 10", foreign: true},
		{title: "Pikachu 153 5th Anniversary CS Chinese PSA 10", foreign: true},
		{title: "Blastoise 1998 JPN Pikachu Records Promo BGS 7.5", foreign: true},
		{title: "Charizard 4/102 Base Set German PSA 9", foreign: true},
		{title: "Charizard 4/102 Base Set PSA 9"},
		{title: "Moltres Holo 2003 Skyridge PSA 9 Lot", lot: true},
		{title: "Charizard 3 pcs PSA 10", lot: true},
		// Single cards whose names read like lots.
		{title: "2023 POKEMON SVP PROMO #066 IRON BUNDLE PSA 10"},
		{title: "Prismatic Evolutions Costco Exclusive 8-Tin Bundle Leafeon #005 CGC 10"},
		{title: "PSA 10 Pikachu V-Union [Set of 4] SWSH Promo"},
		{title: "Lotad 70/108 PSA 10"},
		// A guessed printing the title names against.
		{title: "2002 Neo Destiny 1st Edition Holo Dark Crobat #2 PSA 7", guessed: "Unlimited Holofoil", contrary: "yes"},
		{title: "Meganium 11/111 Neo Genesis Holo 1st Edtition CGC 10", guessed: "1st Edition Holofoil"},
		{title: "Sabrina's Gastly 1ED 96/132 Gym Challenge CGC 9", guessed: "1st Edition"},
		{title: "Fossil Aerodactyl 1/62 Holo 1st PSA 8", guessed: "1st Edition Holofoil"},
		{title: "2000 POKEMON ROCKET #2 DARK ARBOK-HOLO PSA 7", guessed: "1st Edition Holofoil", contrary: "yes"},
		{title: "Gyarados Reverse Holo EX Holon Phantoms PSA 8", guessed: "Holofoil", contrary: "yes"},
		{title: "Gyarados Reverse Holo EX Holon Phantoms PSA 8", guessed: "Reverse Holofoil"},
		{title: "2026 Mega Promo First Partner Illustration S2 Grookey #52 CGC 9", guessed: "Holofoil"},
	}
	for _, c := range cases {
		if got := titleForeign.MatchString(c.title); got != c.foreign {
			t.Errorf("%q: another language %v, want %v", c.title, got, c.foreign)
		}
		if got := titleLot.MatchString(c.title); got != c.lot {
			t.Errorf("%q: lot %v, want %v", c.title, got, c.lot)
		}
		if c.guessed != "" {
			got := contradicts(c.title, c.guessed)
			if got != (c.contrary != "") {
				t.Errorf("%q against %q: contradicts %v", c.title, c.guessed, got)
			}
		}
	}
}

func TestGradedBuilderDropsByTitle(t *testing.T) {
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	gb.add(gradedSale(1, "PSA", 9, "", 1, 10000, "Charizard 4/102 Japanese PSA 9"))
	// A Japanese card the catalog carries keeps its Japanese sales.
	gb.add(gradedSale(5, "PSA", 9, "", 1, 10000, "Hoopa 155/XY-P Promo Japanese PSA 9"))
	gb.add(gradedSale(1, "PSA", 9, "", 2, 10000, "Charizard 4/102 PSA 9 Lot"))
	guess := gradedSale(1, "PSA", 9, "", 3, 10000, "Charizard 4/102 1st Edition PSA 9")
	guess.PrintingSource = "default"
	gb.add(guess)
	// The same words with the printing read off the sale stay.
	named := gradedSale(1, "PSA", 9, "", 4, 10000, "Charizard 4/102 1st Edition PSA 9")
	named.PrintingSource = "per_printing"
	gb.add(named)

	grade := gb.snapshot().For("charizard").Grades[mtgban.Slab{Grader: "PSA", Score: 9}]
	if grade == nil || len(grade.Sales) != 1 {
		t.Fatalf("kept %+v, want the one sale whose printing was read", grade)
	}
	if gb.snapshot().For("hoopa") == nil {
		t.Error("dropped a Japanese card's Japanese sale")
	}
	if gb.st.foreign != 1 || gb.st.lots != 1 || gb.st.guessed != 1 {
		t.Errorf("foreign %d, lots %d, guessed %d; want 1 each", gb.st.foreign, gb.st.lots, gb.st.guessed)
	}
}

// auctionSale is a row of our auction crawl's at basis, marked as scan marks
// one.
func auctionSale(product int64, company string, grade float64, days int, cents int64, title, basis string) gradedRow {
	row := gradedSale(product, company, grade, "", days, cents, title)
	row.Source, row.ListingID, row.PrintingSource = "fanatics", fmt.Sprintf("auction-%d-%d", product, days), "matched"
	row.PriceBasis = basis
	row.setOrigin(true)
	return row
}

// TestGradedBuilderBothOrigins files our auction sale and pokemonpricetracker's
// of the same card side by side, and runs the same filters on ours.
func TestGradedBuilderBothOrigins(t *testing.T) {
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	title := "Charizard 4/102 Base Set PSA 10"
	ppt := gradedSale(1, "PSA", 10, "", 1, 50000, title)
	ppt.setOrigin(false)
	gb.add(ppt)
	gb.add(auctionSale(1, "PSA", 10, 2, 60000, title, "with_premium"))
	gb.add(auctionSale(1, "PSA", 10, 3, 100, title, "hammer"))
	// No group on the Graded page for ACE, whichever origin.
	gb.add(auctionSale(1, "ACE", 10, 4, 70000, "Charizard 4/102 Base Set ACE 10", "with_premium"))

	sales := gb.snapshot().For("charizard").Grades[psa10].Sales
	if len(sales) != 3 {
		t.Fatalf("kept %d sales, want both origins' and the hammer price", len(sales))
	}
	if s := sales[0]; s.Ours || s.Hammer || s.Source != SourceEBay {
		t.Errorf("pokemonpricetracker sale %+v, want not ours", s)
	}
	if s := sales[1]; !s.Ours || s.Hammer || s.Source != SourceFanatics {
		t.Errorf("auction sale %+v, want ours", s)
	}
	if !sales[2].Hammer {
		t.Errorf("hammer sale %+v, want hammer", sales[2])
	}
	if gb.st.ungraded != 1 {
		t.Errorf("dropped %d of other graders, want the ACE auction sale", gb.st.ungraded)
	}
	if median := (&GradeSales{Sales: sales}).Group("PSA 10", gradedNow, currency.Display{}, "").Median; median != "550.00" {
		t.Errorf("median %q, want 550.00 without the hammer price", median)
	}
}

// TestGradedBuilderOursKeepsTitleFractions keeps our auction sale whose title
// spells a fraction that is not the card's number: a Magic serial number,
// "045/500", or a Pokemon number the catalog writes otherwise. The matcher
// filed the sale under one card; pokemonpricetracker's same title is still
// dropped.
func TestGradedBuilderOursKeepsTitleFractions(t *testing.T) {
	for _, c := range []struct {
		product int64
		cardID  string
		title   string
	}{
		{6, "sheoldred", "2022 Magic Dominaria United Sheoldred, the Apocalypse Serialized 045/500 PSA 10"},
		{2, "pikachu", "Pikachu 4/102 Base Set PSA 10"},
	} {
		gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
		ppt := gradedSale(c.product, "PSA", 10, "", 1, 50000, c.title)
		ppt.setOrigin(false)
		gb.add(ppt)
		gb.add(auctionSale(c.product, "PSA", 10, 2, 60000, c.title, "with_premium"))

		card := gb.snapshot().For(c.cardID)
		if card == nil || len(card.Grades[psa10].Sales) != 1 || !card.Grades[psa10].Sales[0].Ours {
			t.Errorf("%q: card %+v, want our auction sale alone", c.title, card)
		}
		if gb.st.otherNumber != 1 {
			t.Errorf("%q: dropped %d naming another number, want pokemonpricetracker's", c.title, gb.st.otherNumber)
		}
	}
}

// TestGradedBuilderMatcherGrader files an auction sale under the grader the
// matcher read, not the house's raw one: Fanatics writes "Other Approved" on
// some slabs, which names no grader, and the matcher reads the grader off the
// title instead. The auction read's grader column is the matcher's first
// (TestGradedQueries); the house's spelling is no grader the page lists.
func TestGradedBuilderMatcherGrader(t *testing.T) {
	title := "Charizard 4/102 Base Set PSA 10"
	house := auctionSale(1, "Other Approved", 10, 1, 60000, title, "with_premium")
	matched := auctionSale(1, "PSA", 10, 2, 61000, title, "with_premium")
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	gb.add(house)
	gb.add(matched)
	if gb.st.ungraded != 1 {
		t.Errorf("dropped %d of other graders, want the house's raw grader", gb.st.ungraded)
	}
	card := gb.snapshot().For("charizard")
	if card == nil || len(card.Grades[psa10].Sales) != 1 || card.Grades[psa10].Sales[0].Cents != 61000 {
		t.Fatalf("card %+v, want the sale under the matcher's grader", card)
	}
	at := strings.Index(auctionGradedQuery, "m.grader")
	if at < 0 || at > strings.Index(auctionGradedQuery, "s.grader") {
		t.Error("auction: the house's grader read before the matcher's")
	}
}

// TestGradedBuilderCatchAllTheirsOnly judges a catch-all card on
// pokemonpricetracker's sales alone: our auction sales were matched one by
// one, so they neither count toward the judgement nor go with the card.
func TestGradedBuilderCatchAllTheirsOnly(t *testing.T) {
	gb := newGradedBuilder(gradedMatch, gradedNumbers, gradedNow)
	for i := range catchAllSales {
		gb.add(gradedSale(2, "PSA", 10, "", i, 10000, "Captain Pikachu Gem Pack PSA 10"))
	}
	gb.add(auctionSale(2, "PSA", 10, 0, 20000, "Pikachu 9 Promo PSA 10", "with_premium"))
	gb.add(auctionSale(2, "PSA", 10, 1, 21000, "Pikachu 9 Promo PSA 10", "hammer"))
	// Too few of pokemonpricetracker's to judge, however many of ours
	// carry no number.
	for i := range catchAllSales - 1 {
		gb.add(gradedSale(4, "PSA", 10, "", i, 10000, "Captain Pikachu Gem Pack PSA 10"))
	}
	for i := range 5 {
		gb.add(auctionSale(4, "PSA", 10, i, 20000, "Captain Pikachu Gem Pack PSA 10", "with_premium"))
	}

	snap := gb.snapshot()
	card := snap.For("pikachu")
	if card == nil {
		t.Fatal("dropped our auction sales with the catch-all card's")
	}
	sales := card.Grades[psa10].Sales
	if len(sales) != 2 || !sales[0].Ours || !sales[1].Ours {
		t.Errorf("kept %+v, want our two auction sales alone", sales)
	}
	if card.Sales != 2 || card.Days != 2 || card.BySource != [sourceCount]int{SourceFanatics: 2} || !card.Last.Ours {
		t.Errorf("sales %d, days %d, by source %v, last %+v; want our two alone", card.Sales, card.Days, card.BySource, card.Last)
	}
	if other := snap.For("pikachu5"); other == nil || len(other.Grades[psa10].Sales) != recentDepth {
		t.Errorf("card %+v, want it kept: too few of pokemonpricetracker's sales to judge", other)
	}
	if gb.st.catchAllCards != 1 || gb.st.catchAllSales != catchAllSales {
		t.Errorf("dropped %d sales on %d cards, want %d on 1", gb.st.catchAllSales, gb.st.catchAllCards, catchAllSales)
	}
	if want := 2 + catchAllSales - 1 + 5; gb.st.kept != want {
		t.Errorf("kept %d, want %d", gb.st.kept, want)
	}
}

// TestKnownAuctionSalesLive keeps what SalesLive().Check accepts of a
// setting and drops the rest, naming each entry dropped as the check would.
func TestKnownAuctionSalesLive(t *testing.T) {
	live := map[string][]string{
		"Pokemon":        {"fanatics", "sothebys", "fanatics", "goldin"},
		"Disney Lorcana": {"ebay"},
		"Star Wars":      {"fanatics"},
	}
	kept, dropped := SalesLive().Known(live, pokemonGames)
	want := map[string][]string{"Pokemon": {"fanatics", "goldin"}}
	if len(kept) != len(want) || !slices.Equal(kept["Pokemon"], want["Pokemon"]) {
		t.Errorf("kept %v, want %v", kept, want)
	}
	if len(dropped) != 4 {
		t.Fatalf("dropped %q, want four entries", dropped)
	}
	for i, part := range []string{`"ebay"`, `"sothebys"`, "twice", `"Star Wars"`} {
		if !strings.Contains(dropped[i], part) || !strings.HasPrefix(dropped[i], "auction_sales_live: ") {
			t.Errorf("dropped[%d] %q, want it to name %s", i, dropped[i], part)
		}
	}
	if live["Pokemon"][1] != "sothebys" {
		t.Error("changed the setting it was passed")
	}
	kept, dropped = SalesLive().Known(nil, pokemonGames)
	if kept != nil || dropped != nil {
		t.Errorf("nothing set: kept %v, dropped %q", kept, dropped)
	}
}

// TestCheckAddedAuctionSalesLive keeps an entry the site does not know when
// the setting replaced already held it, as often, and refuses one added.
func TestCheckAddedAuctionSalesLive(t *testing.T) {
	running := map[string][]string{"Pokemon": {"fanatics", "sothebys"}, "Star Wars": {"goldin"}}
	for _, ok := range []map[string][]string{
		running,
		{"Pokemon": {"sothebys", "fanatics", "goldin"}, "Star Wars": {"goldin"}},
		{"Pokemon": {"fanatics"}},
		nil,
	} {
		err := SalesLive().CheckAdded(ok, running, pokemonGames)
		if err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, c := range []struct {
		live map[string][]string
		want string
	}{
		{map[string][]string{"Pokemon": {"fanatics", "sothebys", "christies"}}, `"christies"`},
		{map[string][]string{"Pokemon": {"fanatics", "sothebys", "sothebys"}}, `"sothebys"`},
		{map[string][]string{"Pokemon": {"fanatics", "fanatics", "sothebys"}}, "twice"},
		{map[string][]string{"Pokemon": {"fanatics"}, "Star Trek": {"goldin"}}, `"Star Trek"`},
		{map[string][]string{"Pokemon": {"ebay"}}, `"ebay"`},
	} {
		err := SalesLive().CheckAdded(c.live, running, pokemonGames)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: err %v, want one naming %s", c.live, err, c.want)
		}
	}

	// Under a game this build does not know, the houses saved must be ones
	// the file held under that game, as often: reordered or fewer, never
	// added, repeated or moved in from another game.
	for _, c := range []struct {
		live map[string][]string
		want string
	}{
		{map[string][]string{"Star Wars": {"goldin", "christies"}}, `"christies"`},
		{map[string][]string{"Star Wars": {"ebay"}}, `"ebay"`},
		{map[string][]string{"Star Wars": {"goldin", "goldin"}}, `"goldin"`},
		{map[string][]string{"Pokemon": {"fanatics"}, "Star Wars": {"sothebys"}}, `"sothebys"`},
	} {
		err := SalesLive().CheckAdded(c.live, running, pokemonGames)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), `"Star Wars"`) {
			t.Errorf("%v: err %v, want one naming %s under Star Wars", c.live, err, c.want)
		}
	}
	two := map[string][]string{"Star Wars": {"goldin", "alt"}}
	for _, ok := range []map[string][]string{
		{"Star Wars": {"alt", "goldin"}}, {"Star Wars": {"alt"}}, {"Star Wars": {}}, {},
	} {
		err := SalesLive().CheckAdded(ok, two, pokemonGames)
		if err != nil {
			t.Errorf("%v over %v: %v", ok, two, err)
		}
	}
}

// pokemonGames stands for the site's game names, gameMap's values.
var pokemonGames = []string{"Pokemon", "Disney Lorcana"}

// TestCheckAuctionSalesLive refuses, naming it and its game, a house the site
// does not know, eBay, a house listed twice, and a game the site has no such
// name for.
func TestCheckAuctionSalesLive(t *testing.T) {
	for _, ok := range []map[string][]string{
		nil, {}, {"Pokemon": {"fanatics", "goldin"}, "Disney Lorcana": {}},
	} {
		err := SalesLive().Check(ok, pokemonGames)
		if err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, c := range []struct {
		live map[string][]string
		want []string
	}{
		{map[string][]string{"Pokemon": {"fanatics", "sothebys"}}, []string{`"sothebys"`, `"Pokemon"`, `["fanatics" "goldin" "alt" "heritage"]`}},
		{map[string][]string{"Pokemon": {"Fanatics"}}, []string{`"Fanatics"`, `"Pokemon"`}},
		{map[string][]string{"Pokemon": {"ebay"}}, []string{`"ebay"`, `"Pokemon"`}},
		{map[string][]string{"Pokemon": {""}}, []string{`""`, `"Pokemon"`}},
		{map[string][]string{"Pokemon": {"fanatics", "fanatics"}}, []string{`"fanatics"`, `"Pokemon"`, "twice"}},
		{map[string][]string{"pokemon": {"fanatics"}}, []string{`"pokemon"`, `["Disney Lorcana" "Pokemon"]`}},
	} {
		err := SalesLive().Check(c.live, pokemonGames)
		if err == nil {
			t.Errorf("%v: accepted", c.live)
			continue
		}
		for _, want := range append(c.want, "auction_sales_live") {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%v: err %q, want it to say %s", c.live, err, want)
			}
		}
	}

	// A site game the newspaper has no name for, whose auction sales the
	// load could not read, is refused rather than reading nothing.
	unnamed := map[string][]string{"Star Wars": {"fanatics"}}
	err := SalesLive().Check(unnamed, append([]string{"Star Wars"}, pokemonGames...))
	if err == nil || !strings.Contains(err.Error(), `"Star Wars"`) || !strings.Contains(err.Error(), "no newspaper name") {
		t.Errorf("%v: err %v, want one naming the game and the missing newspaper name", unnamed, err)
	}
}
