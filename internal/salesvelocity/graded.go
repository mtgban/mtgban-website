package salesvelocity

import (
	"errors"
	"fmt"
	"maps"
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
// our own crawl reads, GradedSale.Ours.

const (
	// A card with this many sales or more, few of whose titles carry its
	// number, is one the source files unrelated sales under.
	catchAllSales = 20
	catchAllShare = 0.2
)

// gradedLabels are the source's slab tiers, as the stores' slabs spell them;
// a Gem Mint 10 is the plain score.
var gradedLabels = map[string]string{
	"":           "",
	"gemMint":    "",
	"pristine":   "Pristine",
	"blackLabel": "Black Label",
	"perfect":    "Perfect",
}

// SaleSource is the marketplace or auction house a slab sold on.
type SaleSource uint8

// The sources a graded sale can come from.
const (
	SourceEBay SaleSource = iota
	SourceFanatics
	SourceGoldin
	SourceAlt
	SourceHeritage
	sourceCount
)

// sourceNames are the sources as the page names them, and sourceKeys as the
// tables spell them.
var (
	sourceNames = [sourceCount]string{"eBay", "Fanatics", "Goldin", "Alt", "Heritage"}
	sourceKeys  = [sourceCount]string{"ebay", "fanatics", "goldin", "alt", "heritage"}
)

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

// LiveSetting is an infrastructure setting that names, by game, the auction
// houses a site reads one thing from: auction_sales_live (the sales its
// Last Sold column shows) and auction_lots_live (the lots it builds into a
// seller) are checked, filtered and saved by the same rules.
type LiveSetting struct {
	// Name is the setting's key, which every message names.
	Name string
	// Houses are the houses it may name, as the tables spell them.
	Houses []string
	// Read finishes "has no newspaper name to read its ..." ("auction sales"),
	// and HouseKind "is not ..." ("an auction house our crawl reads").
	Read, HouseKind string
}

// salesLive is auction_sales_live: every source but eBay, which our crawl
// does not read.
func salesLive() LiveSetting {
	var houses []string
	for source, key := range sourceKeys {
		if SaleSource(source) != SourceEBay {
			houses = append(houses, key)
		}
	}
	return LiveSetting{Name: "auction_sales_live", Houses: houses, Read: "auction sales", HouseKind: "an auction house our crawl reads"}
}

// CheckAuctionSalesLive checks the auction_sales_live setting: by game, the
// auction houses whose sales the site takes from our crawl rather than
// pokemonpricetracker, {"Pokemon": ["fanatics"]}. A game must be one of games,
// the site's game names as gameMap spells them, which Load is passed as its
// game, and have a newspaper name (AuctionGame); a house must be one the
// tables spell, not eBay, which our crawl does not read, and listed once.
// Saves refuse what it refuses.
func CheckAuctionSalesLive(live map[string][]string, games []string) error {
	return salesLive().Check(live, games)
}

// CheckAddedAuctionSalesLive is LiveSetting.CheckAdded for auction_sales_live.
func CheckAddedAuctionSalesLive(live, running map[string][]string, games []string) error {
	return salesLive().CheckAdded(live, running, games)
}

// KnownAuctionSalesLive is LiveSetting.Known for auction_sales_live.
func KnownAuctionSalesLive(live map[string][]string, games []string) (kept map[string][]string, dropped []string) {
	return salesLive().Known(live, games)
}

// Check refuses what Known drops, naming the first.
func (l LiveSetting) Check(live map[string][]string, games []string) error {
	_, dropped := l.Known(live, games)
	if len(dropped) > 0 {
		return errors.New(dropped[0])
	}
	return nil
}

// CheckAdded refuses an entry of live Check refuses unless running, the
// setting live replaces, already holds it, as often: a save of the shared
// file keeps a house or game a newer build added, but refuses one it adds,
// changes or repeats. Under a game not one of games, whose houses this build
// cannot judge, live's houses must be ones running holds under that game, each
// as often: reordered or fewer, never added, repeated or moved in from another
// game.
func (l LiveSetting) CheckAdded(live, running map[string][]string, games []string) error {
	known := map[string][]string{}
	for _, game := range slices.Sorted(maps.Keys(live)) {
		if slices.Contains(games, game) {
			known[game] = live[game]
			continue
		}
		stored, found := running[game]
		if !found {
			return fmt.Errorf("%s: game %q is not one of the site's games %q", l.Name, game, slices.Sorted(slices.Values(games)))
		}
		left := slices.Clone(stored)
		for _, house := range live[game] {
			at := slices.Index(left, house)
			if at < 0 {
				return fmt.Errorf("%s: %q under %q, a game this build does not know, is not one the file already held there", l.Name, house, game)
			}
			left = slices.Delete(left, at, at+1)
		}
	}
	_, had := l.Known(running, games)
	held := map[string]int{}
	for _, line := range had {
		held[line]++
	}
	_, refused := l.Known(known, games)
	for _, line := range refused {
		if held[line] == 0 {
			return errors.New(line)
		}
		held[line]--
	}
	return nil
}

// Known is the part of live Check accepts, and a line for each entry it
// drops: a game not one of games or with no newspaper name, a house the site
// does not know, a house listed again. A game left with no house is dropped
// too. The shared infrastructure file is loaded through it, so a house or game
// a newer build knows does not stop an older one; live is not changed.
func (l LiveSetting) Known(live map[string][]string, games []string) (kept map[string][]string, dropped []string) {
	for _, game := range slices.Sorted(maps.Keys(live)) {
		if !slices.Contains(games, game) {
			dropped = append(dropped, fmt.Sprintf("%s: game %q is not one of the site's games %q", l.Name, game, slices.Sorted(slices.Values(games))))
			continue
		}
		if _, named := AuctionGame(game); !named {
			dropped = append(dropped, fmt.Sprintf("%s: game %q has no newspaper name to read its %s under", l.Name, game, l.Read))
			continue
		}
		var known []string
		for i, house := range live[game] {
			switch {
			case !slices.Contains(l.Houses, house):
				dropped = append(dropped, fmt.Sprintf("%s: %q under %q is not %s, one of %q", l.Name, house, game, l.HouseKind, l.Houses))
			case slices.Contains(live[game][:i], house):
				dropped = append(dropped, fmt.Sprintf("%s: %q is listed twice under %q", l.Name, house, game))
			default:
				known = append(known, house)
			}
		}
		if len(known) > 0 {
			if kept == nil {
				kept = map[string][]string{}
			}
			kept[game] = known
		}
	}
	return kept, dropped
}

// GradedSale is one sold slab.
type GradedSale struct {
	// Seconds since the epoch, UTC.
	At     uint32
	Cents  uint32
	Source SaleSource
	// Ours is a sale from our own auction crawl, which the API and exports
	// may carry; pokemonpricetracker's are display only (ADR-0013).
	Ours bool
	// Hammer is a price before the buyer's premium.
	Hammer bool
	// BestOffer is an eBay sale whose offer was accepted: Cents is then the
	// asking price, more than the buyer paid.
	BestOffer bool
	ListingID string
}

// GradeSales is one grade's newest sales of a card, newest first, as many as
// the recent orders keep of a condition.
type GradeSales struct {
	Sales []GradedSale
}

// GradedCard is one card's graded sales: the newest per slab, and its
// velocity over Window days, every slab together.
type GradedCard struct {
	Grades map[mtgban.Slab]*GradeSales
	// The sales in the window and the days with one.
	Sales, Days int
	// The window's sales by source.
	BySource [sourceCount]int
	// The newest sale, of any age and slab, and its slab.
	Last     GradedSale
	LastSlab mtgban.Slab
}

// GradedSnapshot is the loaded sales, by card uuid.
type GradedSnapshot struct {
	Cards map[string]*GradedCard
	// The window's last day.
	Day     time.Time
	Loaded  time.Time
	Backend weak.Pointer[matcher.Backend]
	// The houses live it was read with, sorted.
	Live []string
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
// printed number, and whether it is a card printed in another language.
type catalogCard struct {
	printedNumber
	nonEnglish bool
}

// cardFacts is a card's catalogCard, empty for a card the backend lacks. A
// Japanese promo's total (XY-P, SM-P, S-P) marks it, the datastore giving it
// no language.
func cardFacts(b *matcher.Backend) func(cardID string) catalogCard {
	return func(cardID string) catalogCard {
		co, err := b.GetUUID(cardID)
		if err != nil {
			return catalogCard{}
		}
		return catalogCard{
			printedNumber: printedNumber{number: numberDigits(co.Number), total: numberDigits(co.SetTotal)},
			nonEnglish:    co.Language != "English" || strings.HasSuffix(co.SetTotal, "-P"),
		}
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

// SlabLabel is the label a slab carries in the stores' wording for the tier a
// verdict or sale names ("pristine" is "Pristine", "gemMint" and none are ""),
// false for a tier the site does not know.
func SlabLabel(tier string) (string, bool) {
	label, found := gradedLabels[tier]
	return label, found
}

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
// the Graded page lists that grader.
func gradedSlab(company string, grade float64, label string) (mtgban.Slab, bool) {
	tier, found := SlabLabel(label)
	grader, listed := SlabGrader(company)
	if !found || !listed {
		return mtgban.Slab{}, false
	}
	return mtgban.Slab{Grader: grader, Score: grade, Label: tier}, true
}

// gradedStats counts what a load read and could not keep.
type gradedStats struct {
	rows, unmatched, ungraded, otherNumber int
	foreign, lots, guessed                 int
	catchAllCards, catchAllSales           int
	kept, unknownSource                    int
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
		dropped = append(dropped, fmt.Sprintf("%d of other graders", st.ungraded))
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
	if st.otherNumber > 0 {
		dropped = append(dropped, fmt.Sprintf("%d naming another number", st.otherNumber))
	}
	if st.catchAllCards > 0 {
		dropped = append(dropped, fmt.Sprintf("%d on %d cards whose titles rarely carry their number", st.catchAllSales, st.catchAllCards))
	}
	if len(dropped) > 0 {
		line += "; dropped " + strings.Join(dropped, ", ")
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
// guess or, for pokemonpricetracker's, another card's number.
func (gb *gradedBuilder) add(row gradedRow) {
	gb.st.rows++
	source, known := saleSource(row.Source)
	if !known {
		gb.st.unknownSource++
		return
	}
	cardID := gb.match(row.ProductID, row.Printing)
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
		gb.st.unmatched++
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
		At:        uint32(row.At.Unix()),
		Cents:     uint32(min(row.Cents, int64(^uint32(0)))),
		Source:    source,
		Ours:      row.Ours,
		Hammer:    row.Hammer,
		BestOffer: row.BestOffer,
		ListingID: row.ListingID,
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
		}
		if len(grades) > 0 {
			snap.Cards[cardID] = &GradedCard{
				Grades:   grades,
				Sales:    kept.window,
				Days:     len(kept.days),
				BySource: kept.bySource,
				Last:     kept.last,
				LastSlab: kept.lastSlab,
			}
			gb.st.kept += kept.count()
		}
	}
	return snap
}

// Velocity is the card's Sales Velocity row as the TCGplayer one reads, for
// day: its rate and the details its drawer opens to, with the last sale under
// name's spelling of its slab. Both are empty for nil.
func (c *GradedCard) Velocity(day time.Time, name func(mtgban.Slab) string, d currency.Display) (rate, detail string) {
	if c == nil {
		return "", ""
	}
	date := time.Unix(int64(c.Last.At), 0).UTC()
	when := date.Format("Jan 2")
	if date.Year() != day.Year() {
		when = date.Format("Jan 2, 2006")
	}
	last := "|last sale|" + d.Format(float64(c.Last.Cents)/100) + " " + name(c.LastSlab) + " · " + when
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
		sourceCounts(c.BySource),
		"",
		last,
	}
	return rate, strings.Join(lines, "\n")
}

// sourceCounts is the drawer's line of sales by source: eBay's and Fanatics's
// always, as before other houses were read, and another's where it sold.
func sourceCounts(bySource [sourceCount]int) string {
	var line strings.Builder
	for source, count := range bySource {
		s := SaleSource(source)
		if count > 0 || s == SourceEBay || s == SourceFanatics {
			fmt.Fprintf(&line, "|%s|%d", s, count)
		}
	}
	return line.String()
}

// Group is g's sales as the Sales pane draws a condition's orders, under the
// slab's grade: their average, best offers left out, the newest RecentShown,
// then the rest, each linking to its listing. Hammer prices are left out of
// the average too: they are before the buyer's premium.
func (g *GradeSales) Group(grade string, d currency.Display) Group {
	group := Group{Grade: grade, Slab: true, Symbol: d.Symbol()}
	var cents, sales uint64
	for i, sale := range g.Sales {
		if !sale.BestOffer && !sale.Hammer {
			cents += uint64(sale.Cents)
			sales++
		}
		line := gradedLine(sale, d)
		if i < RecentShown {
			group.Shown = append(group.Shown, line)
		} else {
			group.More = append(group.More, line)
		}
	}
	if sales > 0 {
		group.Avg = centsText((cents+sales/2)/sales, d)
	}
	return group
}

// gradedLine is one sale's marketplace, date, price and listing, and a mark
// on a best offer, whose price is the ask, or on a hammer price, which is
// before the buyer's premium. Only eBay's and Fanatics's sales link to their
// listing so far: a Fanatics sale id, ours bare and pokemonpricetracker's
// after "fanatics:", is the item id of its page on Fanatics's sales history.
func gradedLine(sale GradedSale, d currency.Display) Line {
	at := time.Unix(int64(sale.At), 0).UTC()
	line := Line{
		Date:   at.Format(time.DateOnly),
		Time:   at.Format("2006-01-02 15:04 UTC"),
		Source: sale.Source.String(),
		Price:  centsText(uint64(sale.Cents), d),
	}
	switch sale.Source {
	case SourceEBay:
		// nordt keeps eBay on the sold item rather than redirecting an
		// ended listing to similar live ones.
		line.Link = "https://www.ebay.com/itm/" + sale.ListingID + "?nordt=true"
	case SourceFanatics:
		line.Link = "https://sales-history.fanaticscollect.com/items/" + strings.TrimPrefix(sale.ListingID, sourceKeys[SourceFanatics]+":")
	}
	switch {
	case sale.BestOffer:
		line.Qty = "offer"
		line.Note = "Best offer accepted: this is the asking price, the buyer paid less"
	case sale.Hammer:
		line.Qty = "hammer"
		line.Note = "Hammer price, before buyer's premium: the buyer paid more"
	}
	return line
}
