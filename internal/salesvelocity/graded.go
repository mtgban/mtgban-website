package salesvelocity

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"weak"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
)

// The graded sales are pokemonpricetracker's eBay and Fanatics Collect sales
// of slabs, which the newspaper pulls. Its terms let the site show them on
// its own pages and nowhere else: never through the API or an export
// (docs/adr/0012-graded-sales.md). Beside them are the auction houses' sales
// our own crawl reads and, for Magic, Mana Pool's, GradedSale.Ours.

const (
	// A card with this many sales or more, few of whose titles carry its
	// number, is one the source files unrelated sales under.
	catchAllSales = 20
	catchAllShare = 0.2
	// A sale at topScore for under 1/doubtShare of the card's median at
	// doubtScore is not believed: a fake slab, a raffle entry, another card.
	topScore   = 10
	doubtScore = 8
	doubtShare = 2
)

// SaleSource is the marketplace or auction house a slab sold on.
type SaleSource uint8

// The sources a graded sale can come from.
const (
	SourceEBay SaleSource = iota
	SourceFanatics
	SourceGoldin
	SourceAlt
	SourceHeritage
	SourceManaPool
	sourceCount
)

// sourceNames are the sources as the page names them, and sourceKeys as the
// tables spell them.
var (
	sourceNames = [sourceCount]string{"eBay", "Fanatics", "Goldin", "Alt", "Heritage", "Mana Pool"}
	sourceKeys  = [sourceCount]string{"ebay", "fanatics", "goldin", "alt", "heritage", "manapool"}
)

// SaleSources says which sources a load has sales of.
type SaleSources [sourceCount]bool

// String is the source's name on the page.
func (s SaleSource) String() string {
	if s >= sourceCount {
		return ""
	}
	return sourceNames[s]
}

// saleSource is the source a table row spells raw, false for one the site
// does not know.
func saleSource(raw string) (SaleSource, bool) {
	at := slices.Index(sourceKeys[:], raw)
	if at < 0 {
		return 0, false
	}
	return SaleSource(at), true
}

// GradedSale is one sold slab.
type GradedSale struct {
	// Seconds since the epoch, UTC.
	At     uint32
	Cents  uint32
	Source SaleSource
	// Ours is a sale from our own auction crawl or Mana Pool, which the API
	// and exports may carry; pokemonpricetracker's are display only
	// (ADR-0013, ADR-0018).
	Ours bool
	// Hammer is a price before the buyer's premium.
	Hammer bool
	// BestOffer is an eBay sale whose offer was accepted: Cents is then the
	// asking price, more than the buyer paid.
	BestOffer bool
	// BasisUnknown is a price the house does not say includes its premium.
	BasisUnknown bool
	// Doubtful is a price too low for the grade, by what the card's lower
	// grade sells for (Doubt).
	Doubtful bool
	// ListingID is the source's id for the listing, and its page on Mana Pool.
	ListingID string
}

// Paid is whether Cents is what the buyer paid: not a best offer's ask, a
// hammer price or a price of unknown basis.
func (s GradedSale) Paid() bool {
	return !s.BestOffer && !s.Hammer && !s.BasisUnknown
}

// GradeSales is one grade's newest sales of a card, newest first, as many as
// the recent orders keep of a condition.
type GradeSales struct {
	Sales []GradedSale
}

// median is the median, as of now, of the sales that paid their price and are
// not doubtful.
func (g *GradeSales) median(now time.Time) Median {
	counted := make([]sale, 0, recentDepth)
	for _, sold := range g.Sales {
		if sold.Paid() && !sold.Doubtful {
			counted = append(counted, sale{sold.At, sold.Cents})
		}
	}
	return medianOf(counted, now)
}

// GradedCard is one card's graded sales: the newest per slab, and its
// velocity over Window days, every slab together.
type GradedCard struct {
	Grades map[mtgban.Slab]*GradeSales
	// The sales in the window and the days with one.
	Sales, Days int
	// The window's sales by source.
	BySource [sourceCount]int
	// The newest sale that is not doubtful, of any age and slab, and its slab.
	Last     GradedSale
	LastSlab mtgban.Slab
}

// Doubt is the price in cents a slab at topScore is doubtful under, 1/doubtShare
// of the card's median as of now at doubtScore under the same grader, and that
// lower slab. It is 0, which no price is under, for another score or where the
// median is of fewer than medianMin sales.
func (c *GradedCard) Doubt(slab mtgban.Slab, now time.Time) (under uint32, lower mtgban.Slab) {
	lower = mtgban.Slab{Grader: slab.Grader, Score: doubtScore}
	if c == nil || slab.Score != topScore || c.Grades[lower] == nil {
		return 0, lower
	}
	usual := c.Grades[lower].median(now)
	if usual.Orders < medianMin {
		return 0, lower
	}
	return usual.Cents / doubtShare, lower
}

// markDoubtful marks the card's sales too low for their grade (Doubt), and
// makes Last the newest of the rest where it is one of them. There is always
// one: a sale is only doubted beside the lower grade's.
func (c *GradedCard) markDoubtful(now time.Time) {
	for slab, grade := range c.Grades {
		under, _ := c.Doubt(slab, now)
		for i := range grade.Sales {
			grade.Sales[i].Doubtful = grade.Sales[i].Cents < under
		}
	}
	under, _ := c.Doubt(c.LastSlab, now)
	if c.Last.Cents >= under {
		return
	}
	c.Last = GradedSale{}
	for slab, grade := range c.Grades {
		for _, sold := range grade.Sales {
			if sold.Doubtful {
				continue
			}
			// The listing settles a tie, since the map has no order.
			if sold.At > c.Last.At || sold.At == c.Last.At && sold.ListingID < c.Last.ListingID {
				c.Last, c.LastSlab = sold, slab
			}
			break
		}
	}
}

// GradedSnapshot is the loaded sales, by card uuid.
type GradedSnapshot struct {
	Cards map[string]*GradedCard
	// Sources are those with a sale of any card.
	Sources SaleSources
	// The window's last day.
	Day     time.Time
	Loaded  time.Time
	Backend weak.Pointer[matcher.Backend]
}

// For is the card's sales, nil when none were loaded.
func (s *GradedSnapshot) For(cardID string) *GradedCard {
	if s == nil {
		return nil
	}
	return s.Cards[cardID]
}

// GradedStore is the last load of the graded sales. The zero value is empty
// and ready to use.
type GradedStore struct {
	current atomic.Pointer[GradedSnapshot]
	loading atomic.Bool
}

// Snapshot is the last load, nil before the first.
func (s *GradedStore) Snapshot() *GradedSnapshot {
	return s.current.Load()
}

// Publish makes snap the last load.
func (s *GradedStore) Publish(snap *GradedSnapshot) {
	s.current.Store(snap)
}

// printedNumber is a card's collector number as a title can spell it, each
// part as numberDigits reads it: "4" of "102" for Base Set's 004/102.
type printedNumber struct {
	number, total string
}

// catalogCard is what the catalog says of the card a sale is filed under: its
// printed number, whether it is a card printed in another language, and which
// of reprintSets hold another card of its number.
type catalogCard struct {
	printedNumber
	nonEnglish bool
	reprinted  [len(reprintSets)]bool
}

// reprintSets are the sets that reprint old cards under their old numbers, "4/102"
// again, which no number tells from the original: how titles name each, and
// the word its own cards carry in their set or, the metal ones, watermark.
var reprintSets = [...]struct {
	set, word string
	title     *regexp.Regexp
}{
	{"Celebrations: Classic Collection", "celebration", regexp.MustCompile(`(?i)\bcelebrations\b|\bceleb\s+clas`)},
	{"30th Celebration Classic Collection", "30th", regexp.MustCompile(`(?i)\b30th\b`)},
}

// reprintNumbers are the numbers each of reprintSets prints in b, none for a
// set b does not have.
func reprintNumbers(b *matcher.Backend) [len(reprintSets)]map[printedNumber]bool {
	var numbers [len(reprintSets)]map[printedNumber]bool
	for i := range reprintSets {
		numbers[i] = map[printedNumber]bool{}
	}
	for _, cardID := range b.GetUUIDs() {
		co, err := b.GetUUID(cardID)
		if err != nil {
			continue
		}
		for i, reprint := range reprintSets {
			if strings.HasSuffix(co.Edition, reprint.set) {
				numbers[i][cardNumber(co)] = true
			}
		}
	}
	return numbers
}

// cardNumber is co's printed number.
func cardNumber(co *matcher.CardObject) printedNumber {
	return printedNumber{number: numberDigits(co.Number), total: numberDigits(co.SetTotal)}
}

// namesReprint reports whether title names a set that reprints this card, so
// that the sale is the reprint's.
func (c catalogCard) namesReprint(title string) bool {
	for i, reprint := range reprintSets {
		if c.reprinted[i] && reprint.title.MatchString(title) {
			return true
		}
	}
	return false
}

// cardFacts is a card's catalogCard, empty for a card the backend lacks. A
// Japanese promo's total (XY-P, SM-P, S-P) marks it, the datastore giving it
// no language.
func cardFacts(b *matcher.Backend) func(cardID string) catalogCard {
	reprints := reprintNumbers(b)
	return func(cardID string) catalogCard {
		co, err := b.GetUUID(cardID)
		if err != nil {
			return catalogCard{}
		}
		card := catalogCard{
			printedNumber: cardNumber(co),
			nonEnglish:    co.Language != "English" || strings.HasSuffix(co.SetTotal, "-P"),
		}
		for i, reprint := range reprintSets {
			own := strings.Contains(strings.ToLower(co.Edition+" "+co.Watermark), reprint.word)
			card.reprinted[i] = !own && reprints[i][card.printedNumber]
		}
		return card
	}
}

// fits reports whether a fraction a title spells is this number: the same
// digits, over the same total where the card prints one.
func (n printedNumber) fits(f printedNumber) bool {
	return f.number == n.number && (n.total == "" || f.total == n.total)
}

// numberDigits is the first run of digits in number, without leading zeros.
func numberDigits(number string) string {
	start := strings.IndexFunc(number, isDigit)
	if start < 0 {
		return ""
	}
	end := strings.IndexFunc(number[start:], func(r rune) bool { return !isDigit(r) })
	if end >= 0 {
		number = number[:start+end]
	}
	return orZero(strings.TrimLeft(number[start:], "0"))
}

func isDigit(r rune) bool { return r >= '0' && r <= '9' }

// orZero keeps a number that was all zeros as "0".
func orZero(digits string) string {
	if digits == "" {
		return "0"
	}
	return digits
}

var (
	// A collector number as titles print it, "4/102", "#SV49/SV94",
	// "GG10 / GG70": the card's digits, then the total's.
	titleFraction = regexp.MustCompile(`(?i)(?:^|[^0-9a-z.])[a-z]{0,4}([0-9]{1,3})[a-z]?\s*/\s*[a-z]{0,4}([0-9]{2,3})(?:[^0-9]|$)`)
	// A grade, or a TAG rank, whose digits name no card.
	titleGrade  = regexp.MustCompile(`(?i)\b(?:(?:psa|cgc|bgs|sgc|tag|ace|beckett|grade[d]?|gem\s*mint|mint|pristine)\s*(?:10|[1-9])(?:\.5)?(?:[^0-9/.]|$)|rank\s*#?\s*[0-9]+\s*/\s*[0-9]+)`)
	titleDigits = regexp.MustCompile(`[0-9]+`)
	// A copy in another language than English, which an English card's
	// sales cannot be: European copies print the English set's numbers.
	titleForeign = regexp.MustCompile(`(?i)\b(?:japanese|japan|jpn|korean|chinese|german|french|italian|spanish|portuguese)\b`)
	// More than one card sold together. Not "bundle", which names a card
	// (Iron Bundle) and the products single promos came in, nor "set of",
	// which names the V-Union cards printed in four pieces.
	titleLot = regexp.MustCompile(`(?i)\blot\b|\b[0-9]+\s*pcs\b`)
	// The printings a title can name against the source's guess: sellers
	// spell 1st Edition "1st", "1ED" or "first ed", and misspell the rest.
	// A bare "first" names promos, "First Partner".
	titleFirst   = regexp.MustCompile(`(?i)\b1st\b|\b1\s*ed\b|\bfirst\s*ed`)
	titleReverse = regexp.MustCompile(`(?i)\brev(?:erse|\.)?\s*(?:holo|foil)`)
	// What eBay's sold page wraps a title in, whose date names no card.
	titleSold  = regexp.MustCompile(`^Sold\s+[A-Z][a-z]{2} [0-9]{1,2}, [0-9]{4}`)
	titleOpens = regexp.MustCompile(`Opens in a new window or tab.*$`)
)

// titleNumbers are the collector numbers a title spells as fractions, its
// grade left out.
func titleNumbers(title string) []printedNumber {
	title = titleGrade.ReplaceAllString(title, " ")
	var numbers []printedNumber
	for _, m := range titleFraction.FindAllStringSubmatch(title, -1) {
		total := orZero(strings.TrimLeft(m[2], "0"))
		// Out of ten is a subgrade, "10/10/10", not a card.
		if total == "10" {
			continue
		}
		numbers = append(numbers, printedNumber{number: orZero(strings.TrimLeft(m[1], "0")), total: total})
	}
	return numbers
}

// cleanTitle is a listing's title without the sold date and link text eBay's
// page wraps it in.
func cleanTitle(title string) string {
	title = titleSold.ReplaceAllString(title, "")
	return titleOpens.ReplaceAllString(title, "")
}

// contradicts reports whether title names a printing against the one the
// source guessed: 1st Edition one way or the other, or a reverse holo.
func contradicts(title, guessed string) bool {
	first := strings.Contains(guessed, "1st Edition")
	if first != titleFirst.MatchString(title) {
		return true
	}
	return guessed != "Reverse Holofoil" && titleReverse.MatchString(title)
}

// namesNumber reports whether title carries the card number digits anywhere
// outside its grade.
func namesNumber(title, digits string) bool {
	title = titleGrade.ReplaceAllString(title, " ")
	for _, run := range titleDigits.FindAllString(title, -1) {
		if orZero(strings.TrimLeft(run, "0")) == digits {
			return true
		}
	}
	return false
}

// slabGraders are the graders a Slab may name.
var slabGraders = mtgban.Graders()

// SlabGrader is the grader as the stores spell it for the company a sale or
// verdict names, any case, false for one the Graded page does not list: "PSA/DNA"
// is a signed item's authentication, not a PSA grade.
func SlabGrader(company string) (string, bool) {
	grader := slices.IndexFunc(slabGraders, func(name string) bool {
		return strings.EqualFold(name, company)
	})
	if grader < 0 {
		return "", false
	}
	return slabGraders[grader], true
}

// gradedSlab is the slab a sale was of, as the stores list it, and whether
// the Graded page lists it: a grader it names, at a score from 1 to 10.
func gradedSlab(company string, grade float64, label string) (mtgban.Slab, bool) {
	tier, found := mtgban.SlabLabel(label)
	grader, listed := SlabGrader(company)
	if !found || !listed || grade < 1 || grade > 10 {
		return mtgban.Slab{}, false
	}
	return mtgban.Slab{Grader: grader, Score: grade, Label: tier}, true
}

// gradedStats counts what a load read and could not keep.
type gradedStats struct {
	rows, unmatched, ungraded, otherNumber int
	foreign, lots, guessed, reprints       int
	catchAllCards, catchAllSales           int
	kept, unknownSource, unpriced          int
	// crawled is crawledLine's, empty with no sale of ours read.
	crawled string
}

// problem is the load's problem: the sales dropped for a source the site does
// not know, which a new house in the tables would be.
func (st gradedStats) problem() string {
	if st.unknownSource == 0 {
		return ""
	}
	return fmt.Sprintf("dropped %d graded sales of an unknown source", st.unknownSource)
}

// report is the job's line for a load.
func (st gradedStats) report(cards int) string {
	line := fmt.Sprintf("%d cards, %d of %d graded sales kept", cards, st.kept, st.rows)
	var dropped []string
	if st.unmatched > 0 {
		dropped = append(dropped, fmt.Sprintf("%d unmatched", st.unmatched))
	}
	if st.ungraded > 0 {
		dropped = append(dropped, fmt.Sprintf("%d of other graders or grades", st.ungraded))
	}
	if st.unpriced > 0 {
		dropped = append(dropped, fmt.Sprintf("%d with no price or date", st.unpriced))
	}
	if st.foreign > 0 {
		dropped = append(dropped, fmt.Sprintf("%d in another language", st.foreign))
	}
	if st.lots > 0 {
		dropped = append(dropped, fmt.Sprintf("%d lots", st.lots))
	}
	if st.guessed > 0 {
		dropped = append(dropped, fmt.Sprintf("%d against their guessed printing", st.guessed))
	}
	if st.reprints > 0 {
		dropped = append(dropped, fmt.Sprintf("%d of the card's reprint", st.reprints))
	}
	if st.otherNumber > 0 {
		dropped = append(dropped, fmt.Sprintf("%d naming another number", st.otherNumber))
	}
	if st.catchAllCards > 0 {
		dropped = append(dropped, fmt.Sprintf("%d on %d cards whose titles rarely carry their number", st.catchAllSales, st.catchAllCards))
	}
	if len(dropped) > 0 {
		line += "; dropped " + strings.Join(dropped, ", ")
	}
	if st.crawled != "" {
		line += "; " + st.crawled
	}
	return line
}

// gradedCard is one card's sales while a load reads them, each origin's
// apart: a card judged a catch-all loses pokemonpricetracker's alone.
type gradedCard struct {
	catalog catalogCard
	// pokemonpricetracker's sales, and those whose title carries its
	// number: the catch-all judgement's. Our auction sales were matched one
	// by one and take no part.
	sales, named int
	theirs, ours originBuild
}

// originBuild is one origin's sales of a card while a load reads them.
type originBuild struct {
	// The window's sales, the days with one (days since the epoch), and the
	// window's sales by source.
	window   int
	days     map[uint32]bool
	bySource [sourceCount]int
	last     GradedSale
	lastSlab mtgban.Slab
	grades   map[mtgban.Slab]*gradeBuild
}

// add files sale under slab, counting it in the window from since.
func (o *originBuild) add(sale GradedSale, slab mtgban.Slab, since uint32) {
	if o.grades == nil {
		o.grades, o.days = map[mtgban.Slab]*gradeBuild{}, map[uint32]bool{}
	}
	grade := o.grades[slab]
	if grade == nil {
		grade = &gradeBuild{}
		o.grades[slab] = grade
	}
	grade.count++
	grade.newest = keepNewest(grade.newest, sale)
	if sale.At >= since {
		o.window++
		o.days[sale.At/86400] = true
		o.bySource[sale.Source]++
	}
	if sale.At > o.last.At {
		o.last, o.lastSlab = sale, slab
	}
}

// merged is o's sales and other's together, o's first where two tie.
func (o originBuild) merged(other originBuild) originBuild {
	out := originBuild{
		window:   o.window + other.window,
		days:     maps.Clone(o.days),
		last:     o.last,
		lastSlab: o.lastSlab,
		grades:   map[mtgban.Slab]*gradeBuild{},
	}
	if out.days == nil {
		out.days = map[uint32]bool{}
	}
	maps.Copy(out.days, other.days)
	for source := range out.bySource {
		out.bySource[source] = o.bySource[source] + other.bySource[source]
	}
	if other.last.At > out.last.At {
		out.last, out.lastSlab = other.last, other.lastSlab
	}
	for slab, grade := range o.grades {
		out.grades[slab] = &gradeBuild{newest: slices.Clone(grade.newest), count: grade.count}
	}
	for slab, grade := range other.grades {
		build := out.grades[slab]
		if build == nil {
			build = &gradeBuild{}
			out.grades[slab] = build
		}
		build.count += grade.count
		for _, sale := range grade.newest {
			build.newest = keepNewest(build.newest, sale)
		}
	}
	return out
}

// count is o's sales, of every slab.
func (o originBuild) count() int {
	n := 0
	for _, grade := range o.grades {
		n += grade.count
	}
	return n
}

// gradeBuild is one grade's sales while a load reads them.
type gradeBuild struct {
	newest []GradedSale
	count  int
}

// gradedBuilder files the sales a load reads by card and slab.
type gradedBuilder struct {
	match   func(productID int64, printing string) string
	catalog func(cardID string) catalogCard
	now     time.Time
	since   uint32
	cards   map[string]*gradedCard
	st      gradedStats
	// pool finds Mana Pool's sales their cards, nil in a game it does not sell.
	pool *manaPoolMatcher
}

func newGradedBuilder(match func(int64, string) string, catalog func(string) catalogCard, now time.Time) *gradedBuilder {
	return &gradedBuilder{
		match:   match,
		catalog: catalog,
		now:     now,
		since:   uint32(startOfDay(now).AddDate(0, 0, 1-Window).Unix()),
		cards:   map[string]*gradedCard{},
	}
}

// add files one sale, unless its source is unknown or its title names
// another language than the card's, a lot, a printing against the source's
// guess or, for pokemonpricetracker's, the card's reprint or another card's
// number.
func (gb *gradedBuilder) add(row gradedRow) {
	gb.st.rows++
	source, known := saleSource(row.Source)
	if !known {
		gb.st.unknownSource++
		return
	}
	cardID := row.CardID
	if source != SourceManaPool {
		cardID = gb.match(row.ProductID, row.Printing)
	}
	if cardID == "" {
		gb.st.unmatched++
		return
	}
	slab, listed := gradedSlab(row.Company, row.Grade, row.Label)
	if !listed {
		gb.st.ungraded++
		return
	}
	if row.Cents <= 0 || row.At.IsZero() {
		gb.st.unpriced++
		return
	}

	card := gb.cards[cardID]
	if card == nil {
		card = &gradedCard{catalog: gb.catalog(cardID)}
		gb.cards[cardID] = card
	}
	title := cleanTitle(row.Title)
	switch {
	case titleForeign.MatchString(title) && !card.catalog.nonEnglish:
		gb.st.foreign++
		return
	case titleLot.MatchString(title):
		gb.st.lots++
		return
	case row.PrintingSource == "default" && contradicts(title, row.Printing):
		gb.st.guessed++
		return
	case !row.Ours && card.catalog.namesReprint(title):
		gb.st.reprints++
		return
	}
	if !row.Ours {
		card.sales++
		if card.catalog.number != "" && namesNumber(title, card.catalog.number) {
			card.named++
		}
	}
	// The number check catches pokemonpricetracker filing a sale under the
	// wrong card. The matcher filed ours under one card already, and a title
	// fraction need not be its number: a Magic serial, "045/500".
	if !row.Ours && card.catalog.number != "" {
		numbers := titleNumbers(title)
		if len(numbers) > 0 && !slices.ContainsFunc(numbers, card.catalog.fits) {
			gb.st.otherNumber++
			return
		}
	}

	sale := GradedSale{
		At:           uint32(row.At.Unix()),
		Cents:        uint32(min(row.Cents, int64(^uint32(0)))),
		Source:       source,
		Ours:         row.Ours,
		Hammer:       row.Hammer,
		BestOffer:    row.BestOffer,
		BasisUnknown: row.BasisUnknown,
		ListingID:    row.ListingID,
	}
	origin := &card.theirs
	if row.Ours {
		origin = &card.ours
	}
	origin.add(sale, slab, gb.since)
}

// keepNewest adds sale to newest, newest first, keeping recentDepth.
func keepNewest(newest []GradedSale, sale GradedSale) []GradedSale {
	at, _ := slices.BinarySearchFunc(newest, sale, func(a, b GradedSale) int {
		// Descending by time, so a later sale sorts before.
		switch {
		case a.At > b.At:
			return -1
		case a.At < b.At:
			return 1
		}
		return strings.Compare(a.ListingID, b.ListingID)
	})
	if at >= recentDepth {
		return newest
	}
	newest = slices.Insert(newest, at, sale)
	if len(newest) > recentDepth {
		newest = newest[:recentDepth]
	}
	return newest
}

// snapshot is what gb read, less pokemonpricetracker's sales of the cards it
// judged that source files unrelated sales under; our auction sales of those
// cards stay.
func (gb *gradedBuilder) snapshot() *GradedSnapshot {
	snap := &GradedSnapshot{Cards: map[string]*GradedCard{}, Day: startOfDay(gb.now), Loaded: gb.now}
	for cardID, card := range gb.cards {
		kept := card.theirs.merged(card.ours)
		if card.catalog.number != "" && card.sales >= catchAllSales && float64(card.named) < catchAllShare*float64(card.sales) {
			gb.st.catchAllCards++
			gb.st.catchAllSales += card.theirs.count()
			kept = originBuild{}.merged(card.ours)
		}
		grades := map[mtgban.Slab]*GradeSales{}
		for slab, grade := range kept.grades {
			grades[slab] = &GradeSales{Sales: grade.newest}
			for _, sale := range grade.newest {
				snap.Sources[sale.Source] = true
			}
		}
		if len(grades) > 0 {
			graded := &GradedCard{
				Grades:   grades,
				Sales:    kept.window,
				Days:     len(kept.days),
				BySource: kept.bySource,
				Last:     kept.last,
				LastSlab: kept.lastSlab,
			}
			graded.markDoubtful(gb.now)
			snap.Cards[cardID] = graded
			gb.st.kept += kept.count()
		}
	}
	return snap
}

// Velocity is the card's Sales Velocity row as search's reads, for
// day: its rate and the details its drawer opens to, with its sales on each of
// sources and the last sale under name's spelling of its slab, marked in words
// where it is a hammer price, a best offer or of unknown basis. Both are empty
// for nil.
func (c *GradedCard) Velocity(day time.Time, sources SaleSources, name func(mtgban.Slab) string, d currency.Display) (rate, detail string) {
	if c == nil {
		return "", ""
	}
	date := time.Unix(int64(c.Last.At), 0).UTC()
	when := date.Format("Jan 2")
	if date.Year() != day.Year() {
		when = date.Format("Jan 2, 2006")
	}
	last := "|last sale|" + d.Format(float64(c.Last.Cents)/100) + " " + name(c.LastSlab) + " · "
	switch {
	case c.Last.BestOffer:
		last += "offer · "
	case c.Last.Hammer:
		last += "hammer · "
	case c.Last.BasisUnknown:
		last += basisUnknownMark + " · "
	}
	last += when
	if c.Sales == 0 {
		return "0/day", fmt.Sprintf("no sale in %d days\n%s", Window, last)
	}
	perDay := float64(c.Sales) / Window
	rate = strconv.FormatFloat(perDay, 'f', 1, 64) + "/day"
	if perDay < 0.1 {
		rate = "<0.1/day"
	}
	lines := []string{
		fmt.Sprintf("|sales|%d|days|%d/%d", c.Sales, c.Days, Window),
		sourceCounts(c.BySource, sources),
		"",
		last,
	}
	return rate, strings.Join(lines, "\n")
}

// sourceCounts is the drawer's sales by source, two to a line as its table
// is laid out: each of sources, n/a where the card has none there.
func sourceCounts(bySource [sourceCount]int, sources SaleSources) string {
	var lines strings.Builder
	shown := 0
	for source, count := range bySource {
		if count == 0 && !sources[source] {
			continue
		}
		sold := "n/a"
		if count > 0 {
			sold = strconv.Itoa(count)
		}
		if shown > 0 && shown%2 == 0 {
			lines.WriteString("\n")
		}
		fmt.Fprintf(&lines, "|%s|%s", SaleSource(source), sold)
		shown++
	}
	return lines.String()
}

// Group is g's sales as the Sales pane draws a condition's orders, under the
// slab's grade: their median as of now, the newest RecentShown,
// then the rest, each linking to its listing. The links carry the affiliate
// codes there are: EBAY, the eBay Partner Network campaign id, and MP.
func (g *GradeSales) Group(grade string, now time.Time, d currency.Display, codes map[string]string) Group {
	group := Group{Grade: grade, Slab: true, Symbol: d.Symbol()}
	for i, sold := range g.Sales {
		line := gradedLine(sold, d, codes)
		if i < RecentShown {
			group.Shown = append(group.Shown, line)
		} else {
			group.More = append(group.More, line)
		}
	}
	group.setMedian(g.median(now), d)
	return group
}

// gradedLine is one sale's marketplace, date, price and listing, and a mark
// on a best offer, whose price is the ask, a hammer price, before the buyer's
// premium, a price whose basis the house does not state, or one too low for
// the grade. Only eBay, Fanatics and Mana Pool sales link to their listing.
func gradedLine(sale GradedSale, d currency.Display, codes map[string]string) Line {
	at := time.Unix(int64(sale.At), 0).UTC()
	line := Line{
		Date:   at.Format(time.DateOnly),
		Source: sale.Source.String(),
		Price:  centsText(uint64(sale.Cents), d),
	}
	switch sale.Source {
	case SourceEBay:
		// nordt keeps eBay on the sold item rather than redirecting an
		// ended listing to similar live ones.
		line.Link = "https://www.ebay.com/itm/" + sale.ListingID + "?nordt=true"
		campaign := codes["EBAY"]
		if campaign != "" {
			// An eBay Partner Network click on ebay.com, in the order eBay's
			// tracking-link reference gives.
			line.Link += "&mkevt=1&mkcid=1&mkrid=711-53200-19255-0&campid=" + url.QueryEscape(campaign) + "&toolid=10001"
			line.Sponsored = true
		}
	case SourceFanatics:
		line.Link = "https://sales-history.fanaticscollect.com/items/" + strings.TrimPrefix(sale.ListingID, sourceKeys[SourceFanatics]+":")
	case SourceManaPool:
		line.Link = sale.ListingID
		ref := codes["MP"]
		if ref != "" && line.Link != "" {
			line.Link += "?ref=" + url.QueryEscape(ref)
		}
	}
	switch {
	case sale.BestOffer:
		line.Qty = bestOfferMark
		line.Note = "Best offer accepted: this is the asking price, the buyer paid less"
	case sale.Hammer:
		line.Icon = "gavel"
		line.Note = "Hammer price, before buyer's premium: the buyer paid more"
	case sale.BasisUnknown:
		line.Icon = "circle-help"
		line.Note = "The house does not say whether this includes its buyer's premium"
	case sale.Doubtful:
		line.Icon = "triangle-alert"
		line.Note = fmt.Sprintf("Far below what the card's %ds sell for, so not in the median: it may be a fake or another card", doubtScore)
	}
	return line
}

// basisUnknownMark marks a price whose basis the house does not state.
const basisUnknownMark = "premium?"

// bestOfferMark marks an eBay sale whose offer was accepted, short enough to
// fit the price row's mark slot.
const bestOfferMark = "B.O."
