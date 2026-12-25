package main

import (
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"weak"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
)

type Sleeper struct {
	CardID string
	Level  int
}

const (
	SleeperSize = 7
	MaxSleepers = 34
	MaxSpread   = 650.0

	SleepersMinPrice = 3.0

	ErrNoSleepers = "No Sleepers Available (please try again in a few minutes)"
	ErrNoRising   = "No card is selling much faster than usual this week"
)

var SleeperLetters = []string{
	"S", "A", "B", "C", "D", "E", "F",
}
var SleeperColors = []string{
	"#ff7f7f", "#ffbf7f", "#ffff7f", "#7fff7f", "#7fbfff", "#7f7fff", "#ff7fff",
}

// sleepersLanguages are the printings that trade on the English market: plain
// English, plus the flavour languages the datastore files separately. A
// Phyrexian or Quenya card is sold like any other, so it belongs in the
// tiers; a French or Japanese one has listings too thin for a sleeper call to
// mean anything.
//
// Listed rather than derived by dropping the flagged languages, so a
// language nobody has seen yet stays out until someone looks at it.
// TestSleepersLanguagesFollowDatastore logs when that happens.
var sleepersLanguages = []string{
	"English",
	"Ancient Greek",
	"Arabic",
	"Dwarvish",
	"Hebrew",
	"Klingon",
	"Latin",
	"Phyrexian",
	"Quenya",
	"Sanskrit",
}

// playtestEditions hold nothing but playtest cards; sleepersLayout drops the
// playtest cards printed in other sets.
var playtestEditions = []string{"CMB1", "CMB2", "PUNK", "UNK"}

// SleepVars are the PageVars fields only the sleepers page fills and reads.
type SleepVars struct {
	Sleepers       map[string][]string
	SleepersKeys   []string
	SleepersColors []string
	// How many cards each tier found, for those that show only MaxSleepers
	SleepersFound map[string]int
	// Under each card of the rising page, how much faster it sells
	SleepersNotes map[string]string
}

func (s *site) Sleepers(w http.ResponseWriter, r *http.Request) {
	ds := s.datastore()
	b := ds.backend
	p := s.prices()
	sig := verifiedSignature(r)

	pageVars := genPageNav(s, r, "Sleepers", sig)

	blocklistRetail, blocklistBuylist := sleepBlocklists(sig)

	skipSellersOpt := readCookie(r, "SleepersSellersList")
	if skipSellersOpt != "" {
		blocklistRetail = append(blocklistRetail, strings.Split(skipSellersOpt, ",")...)
	}
	skipVendorsOpt := readCookie(r, "SleepersVendorsList")
	if skipVendorsOpt != "" {
		blocklistBuylist = append(blocklistBuylist, strings.Split(skipVendorsOpt, ",")...)
	}

	var skipEditions []string
	skipEditionsOpt := syncedPreference(r.Context(), sig, "SleepersEditionList")
	// A synced preference now: the cookie it was kept in is read no more
	expireCookie(w, r, "SleepersEditionList")
	if skipEditionsOpt != "" {
		skipEditions = strings.Split(skipEditionsOpt, ",")
	}
	skipEditions = append(skipEditions, playtestEditions...)

	pageVars.SellerKeys = p.filterSellers(func(info mtgban.ScraperInfo) bool {
		return rawSingles(info) && !slices.Contains(blocklistRetail, info.Shorthand)
	})
	pageVars.StoreNames = p.storeNames()

	cyoa, _ := strconv.ParseBool(GetParamFromSig(sig, "SleepersCYOA"))
	pageVars.CanShowAll = cyoa || (DevMode && !SigCheck)

	sales, _ := velocityFor(r)
	pageVars.HasVelocity = sales != nil

	var tiers map[string]int
	var ref, target string

	start := time.Now()

	page := r.FormValue("page")
	// With no sales loaded the two sales pages have nothing to rank.
	if (page == "velocity" || page == "rising") && !pageVars.HasVelocity {
		page = ""
	}
	if page == "gap" {
		ref, target = r.FormValue("ref"), r.FormValue("target")
		// A pair of the reader's own is a tier perk; the presets are everyone's
		if !pageVars.CanShowAll && !slices.Contains(sleepersGapPresets, [2]string{ref, target}) {
			page = ""
		}
	}
	switch page {
	default:
		pageVars.Subtitle = "Index"

		render(w, "sleep.html", pageVars)

		if countSleepers(r) {
			observeFacts(r, p, sleepersFacts(readSleepersRun("index", "", "", skipSellersOpt, skipVendorsOpt, skipEditionsOpt, 0)))
		}
		return
	case "options":
		http.Redirect(w, r, r.URL.Path+"?settings=1", http.StatusFound)
		return
	case "reprint":
		pageVars.Subtitle = "Long time no reprint"

		tiers = getReprints(skipEditions)
	case "mismatch":
		pageVars.Subtitle = "Market Mismatch"

		tiers = getTiers(b, p, blocklistRetail, blocklistBuylist, skipEditions)
	case "gap":
		pageVars.Subtitle = "Ocean Gap"

		tiers = getGap(b, p, blocklistRetail, ref, target, skipEditions)
	case "hotlist":
		pageVars.Subtitle = "Highest buylist growth"

		tiers = getHotlist(b, p, skipEditions)
	case "velocity":
		pageVars.Subtitle = velocityLabel(sales.Market)

		tiers = getVelocity(b, sales, skipEditions)
	case "rising":
		pageVars.Subtitle = "Rising Sales"
	}

	var sleepers map[string][]string
	var err error
	if page == "rising" {
		sleepers, err = risingSleepers(b, p, sales, skipEditions)
	} else {
		sleepers, err = sleepersLayout(b, p, tiers)
	}
	if err != nil {
		msg := "unable to generate sleepers: " + err.Error()
		// A gap pair or a store or edition list the reader chose can leave
		// nothing to rank; only an empty page they did not shape is news.
		nothingToRank := errors.Is(err, errNoSleeperResults) || errors.Is(err, errFlatSleeperRange)
		if nothingToRank && sleepersShaped(page, skipSellersOpt, skipVendorsOpt, skipEditionsOpt) {
			log.Println(msg)
		} else {
			ServerNotify("sleep", msg)
		}

		pageVars.Title = "Errors have been made"
		pageVars.InfoMessage = ErrNoSleepers
		if page == "rising" && nothingToRank {
			pageVars.Title = "Sleepers"
			pageVars.InfoMessage = ErrNoRising
		}

		render(w, "sleep.html", pageVars)
		return
	}

	if countSleepers(r) {
		observeFacts(r, p, sleepersFacts(readSleepersRun(page, ref, target, skipSellersOpt, skipVendorsOpt, skipEditionsOpt, time.Since(start))))
	}

	pageVars.SleepersFound = cutSleepers(sleepers)

	miscSearchOpts := readSearchMiscOpts(r)
	preferFlavor := miscSearchOpts.has("preferFlavor")
	pageVars.ShowUpsell = !miscSearchOpts.has("noUpsell")

	pageVars.Metadata = map[string]GenericCard{}
	for _, cardIDs := range sleepers {
		for _, cardID := range cardIDs {
			pageVars.Metadata.add(b, p, cardID, preferFlavor)
		}
	}
	if page == "rising" {
		pageVars.SleepersNotes = map[string]string{}
		since := time.Now().AddDate(0, 0, -salesvelocity.Window)
		for cardID, card := range pageVars.Metadata {
			pageVars.SleepersNotes[cardID] = sales.TrendText(cardID)
			card.Events = cardEvents(ds, cardID, since, true)
			pageVars.Metadata[cardID] = card
		}
	}

	pageVars.Sleepers = sleepers
	pageVars.SleepersKeys = SleeperLetters
	pageVars.SleepersColors = SleeperColors

	// Log performance
	user := GetParamFromSig(sig, "UserEmail")
	msg := fmt.Sprintf("Sleepers call by %s with took %v", user, time.Since(start))
	UserNotify("sleepers", msg)
	LogPages["Sleepers"].Println(msg)

	if DevMode {
		start = time.Now()
	}
	render(w, "sleep.html", pageVars)
	if DevMode {
		log.Println("Sleepers render took", time.Since(start))
	}
}

// sleepersShaped reports whether the reader's choices can have emptied page:
// a gap pair, or a saved list the page reads. Every page reads the edition
// list, Market Mismatch the seller and vendor lists too; Ocean Gap's sellers
// are its pair. A quiet week empties the rising page on its own.
func sleepersShaped(page, sellers, vendors, editions string) bool {
	switch {
	case page == "gap", page == "rising", editions != "":
		return true
	case page == "mismatch":
		return sellers != "" || vendors != ""
	}
	return false
}

func getHotlist(b *matcher.Backend, p *prices, skipEditions []string) map[string]int {
	tiers := map[string]int{}

	bl, _ := p.vendorBuylist("CK")

	// Skip bad editions
	skipEditions = append(skipEditions, "30A", "PTK", "CED", "CEI")

	for cardID, hotlistEntries := range GetInfos()["hotlist"] {
		// Make sure the older price is set, otherwise a lot of cards that were
		// previously not being bought will show up and pollute results
		oldPrice := hotlistEntries[0].Price
		if oldPrice == 0 {
			continue
		}

		co, err := b.GetUUID(cardID)
		if err != nil || slices.Contains(skipEditions, co.SetCode) {
			continue
		}

		var currentPrice float64
		currentEntries, found := bl[cardID]
		if found {
			currentPrice = currentEntries[0].BuyPrice
		}

		difference := currentPrice - oldPrice
		spread := 100 * (currentPrice - oldPrice) / oldPrice

		// Couples spread and difference on a scale of its own, not
		// mtgban.Profitability's: the integer tier buckets are calibrated
		// against this one.
		tiers[cardID] = int(100 * difference / (currentPrice + 10) * math.Log(1+spread))
	}

	return tiers
}

// velocityTierCap is the copies a day that reach the S tier's top on each
// marketplace. Past it a single outlier would stretch the scale and leave S to
// itself. With the log in getVelocity the default marketplace's makes the tiers
// start at about 25, 13, 6, 3 and 1 a day, and Mana Pool's, which sells slower,
// at about 5, 3, 2, 1 and 0.4, for tiers of about as many cards.
var velocityTierCap = map[salesvelocity.Market]float64{
	salesvelocity.TCGplayer: 50,
	salesvelocity.ManaPool:  8,
}

// getVelocity scores the cards by copies sold a day in snap, on a log scale
// since a few sell hundreds of times what most do.
func getVelocity(b *matcher.Backend, snap *salesvelocity.Snapshot, skipEditions []string) map[string]int {
	if snap == nil {
		return nil
	}

	tiers := map[string]int{}
	for cardID, sales := range snap.Cards {
		co, err := b.GetUUID(cardID)
		if err != nil || co.Sealed || slices.Contains(skipEditions, co.SetCode) {
			continue
		}
		tiers[cardID] = int(100 * math.Log10(1+min(sales.PerDay(snap.Window), velocityTierCap[snap.Market])))
	}
	return tiers
}

// risingSleepers tiers the cards selling faster this week by how much faster.
// Its steps are fixed, not stretched over what was found as sleepersLayout's
// are: a small game has two or three such cards, which may share a tier.
func risingSleepers(b *matcher.Backend, p *prices, snap *salesvelocity.Snapshot, skipEditions []string) (map[string][]string, error) {
	sleepers := map[string][]string{}
	for cardID, rank := range snap.RisingTiers(SleeperSize) {
		co, err := b.GetUUID(cardID)
		if err != nil || co.Sealed || co.HasPromoType("playtest") || slices.Contains(skipEditions, co.SetCode) {
			continue
		}
		letter := SleeperLetters[SleeperSize-rank]
		sleepers[letter] = append(sleepers[letter], cardID)
	}
	if len(sleepers) == 0 {
		return nil, errNoSleeperResults
	}
	err := priciestSleepers(p, sleepers)
	if err != nil {
		return nil, err
	}
	return sleepers, nil
}

func getReprints(skipEditions []string) map[string]int {
	tiers := map[string]int{}

	// Filter results
	reprintsKeys, reprintsMap := GetReprints()
	for _, key := range reprintsKeys {
		reprints, found := reprintsMap[key]
		if !found {
			continue
		}

		var minPrice float64
		var uuid string
		latest := reprints[0].Date

		for _, reprint := range reprints {
			if slices.Contains(skipEditions, reprint.SetCode) {
				continue
			}
			if minPrice == 0 || minPrice > reprint.Price {
				minPrice = reprint.Price
				uuid = reprint.UUID
			}
		}
		// Sanity check
		if minPrice == 0 {
			continue
		}

		// Assign a custom value to the card
		// Use Seconds to give a heavier weight on older items and square of
		// price to let expensive cards have a bigger impact
		// Log just spreads the results more nicely on the tier system
		tiers[uuid] = int(math.Log(float64(time.Since(latest).Seconds()) * minPrice * minPrice))
	}

	return tiers
}

// getTiers counts, per card, the pairs among p's stores that flag it: a
// vendor buying above a seller's asking price, or the seller asking less than
// TCGLow. Each pair's hits are held on p, shared by every reader;
// the reader's blocklists pick the pairs and skipEditions drops cards after.
func getTiers(b *matcher.Backend, p *prices, blocklistRetail, blocklistBuylist, skipEditions []string) map[string]int {
	tiers := map[string]int{}
	for _, cardIDs := range p.sleepers.hits(b, sleeperPairs(p, blocklistRetail, blocklistBuylist)) {
		for _, cardID := range cardIDs {
			tiers[cardID]++
		}
	}
	for cardID := range tiers {
		co, err := b.GetUUID(cardID)
		if err != nil || slices.Contains(skipEditions, co.Edition) || slices.Contains(skipEditions, co.SetCode) {
			delete(tiers, cardID)
		}
	}
	return tiers
}

// sleeperPair is one comparison getTiers counts: vendor's buylist against
// seller's shelf, or, with no vendor, reference's shelf against it.
type sleeperPair struct {
	seller    mtgban.Seller
	vendor    mtgban.Vendor
	reference mtgban.Seller
}

// sleeperPairs lists the pairs of p's stores the blocklists keep, every
// one for nil blocklists.
func sleeperPairs(p *prices, blocklistRetail, blocklistBuylist []string) []sleeperPair {
	tcgSeller := p.index.sellerExact["TCGLow"]

	var pairs []sleeperPair
	for _, seller := range p.storeSellers() {
		if seller.Info().MetadataOnly {
			continue
		}
		if seller.Info().CountryFlag != "" {
			continue
		}
		if !rawSingles(seller.Info()) {
			continue
		}

		// Skip any seller explicitly in blocklist
		if slices.Contains(blocklistRetail, seller.Info().Shorthand) {
			continue
		}

		for _, vendor := range p.vendors {
			if vendor.Info().Shorthand == seller.Info().Shorthand {
				continue
			}
			if vendor.Info().CountryFlag != "" {
				continue
			}

			// Skip any vendor explicitly in blocklist
			if slices.Contains(blocklistBuylist, vendor.Info().Shorthand) {
				continue
			}

			pairs = append(pairs, sleeperPair{seller: seller, vendor: vendor})
		}

		if tcgSeller != nil {
			pairs = append(pairs, sleeperPair{seller: seller, reference: tcgSeller})
		}
	}
	return pairs
}

// cardIDs is the card id of every entry the pair reports, once per entry.
// No edition is skipped here: getTiers drops the reader's after summing.
func (pair sleeperPair) cardIDs(b *matcher.Backend) []string {
	opts := &mtgban.ArbitOpts{
		MinSpread:        MinSpread,
		MaxSpread:        MaxSpread,
		MinPrice:         SleepersMinPrice,
		Conditions:       BadConditions,
		MaxPriceRatio:    MaxPriceRatio,
		CustomCardFilter: noOversize,
		// Safe to ask outright rather than name what to drop: sleeperPairs
		// skips sealed sellers, and sealed is the one thing the datastore
		// files with no language at all.
		OnlyLanguages: sleepersLanguages,
	}

	var entries []mtgban.ArbitEntry
	if pair.vendor != nil {
		entries = mtgban.Arbit(b, opts, pair.vendor, pair.seller)
	} else {
		entries = mtgban.Mismatch(b, opts, pair.reference, pair.seller)
	}
	cardIDs := make([]string, len(entries))
	for i := range entries {
		cardIDs[i] = entries[i].CardID
	}
	return cardIDs
}

// sleeperHits is one pair's card ids, computed by the first request to ask.
type sleeperHits struct {
	once    sync.Once
	cardIDs []string

	// Under the cache's mutex: whether cardIDs is set
	done bool
}

// sleeperCache holds one prices snapshot's pairs' hits, against the backend
// they resolved through. A published store is never changed in place, so
// newPrices carries the pairs the next snapshot still publishes into its
// own cache, and a replaced snapshot's stores go with it.
type sleeperCache struct {
	mu      sync.Mutex
	backend weak.Pointer[matcher.Backend]
	pairs   map[sleeperPair]*sleeperHits
}

// sleeperTiersFor is next's cache: the finished pairs of prev's that next
// still publishes. prev is nil before the first publish.
func sleeperTiersFor(prev, next *prices) *sleeperCache {
	c := &sleeperCache{pairs: map[sleeperPair]*sleeperHits{}}
	if prev == nil {
		return c
	}
	prev.sleepers.mu.Lock()
	defer prev.sleepers.mu.Unlock()
	c.backend = prev.sleepers.backend
	for _, pair := range sleeperPairs(next, nil, nil) {
		entry, found := prev.sleepers.pairs[pair]
		if found && entry.done {
			c.pairs[pair] = entry
		}
	}
	return c
}

// hits returns each pair's card ids, computing the ones not held yet. A pair
// is computed once however many requests ask for it at the same time; a new
// backend starts over.
func (c *sleeperCache) hits(b *matcher.Backend, pairs []sleeperPair) [][]string {
	c.mu.Lock()
	if c.backend != weak.Make(b) {
		c.backend = weak.Make(b)
		c.pairs = map[sleeperPair]*sleeperHits{}
	}
	held := make([]*sleeperHits, len(pairs))
	for i, pair := range pairs {
		entry, found := c.pairs[pair]
		if !found {
			entry = &sleeperHits{}
			c.pairs[pair] = entry
		}
		held[i] = entry
	}
	c.mu.Unlock()

	out := make([][]string, len(pairs))
	for i, entry := range held {
		entry.once.Do(func() {
			// A pair that panicked is not held empty: the next request asks again
			defer func() {
				if entry.done {
					return
				}
				c.mu.Lock()
				if c.pairs[pairs[i]] == entry {
					delete(c.pairs, pairs[i])
				}
				c.mu.Unlock()
			}()
			cardIDs := pairs[i].cardIDs(b)
			c.mu.Lock()
			entry.cardIDs, entry.done = cardIDs, true
			c.mu.Unlock()
		})
		// A request that waited on a pair that panicked asks for it itself
		c.mu.Lock()
		done := entry.done
		c.mu.Unlock()
		if !done {
			out[i] = pairs[i].cardIDs(b)
			continue
		}
		out[i] = entry.cardIDs
	}
	return out
}

func getGap(b *matcher.Backend, p *prices, blocklistRetail []string, ref, target string, skipEditions []string) map[string]int {
	tiers := map[string]int{}

	log.Println("Sleepers comparing", ref, "with", target)

	var referenceSeller mtgban.Seller
	var targetSeller mtgban.Seller
	for _, seller := range p.storeSellers() {
		if !rawSingles(seller.Info()) ||
			slices.Contains(blocklistRetail, seller.Info().Shorthand) {
			continue
		}
		if seller.Info().Shorthand == ref {
			referenceSeller = seller
		}
		if seller.Info().Shorthand == target {
			targetSeller = seller
		}
	}

	if targetSeller == nil || referenceSeller == nil {
		return nil
	}

	// By default skip problematic sets
	skipEditions = append(skipEditions, "30A", "PTK", "CED", "CEI")

	opts := &mtgban.ArbitOpts{
		MaxSpread:        MaxSpread,
		MinPrice:         SleepersMinPrice * 2,
		Editions:         skipEditions,
		CustomCardFilter: noOversize,
		Conditions:       BadConditions,
		// Same reasoning as getTiers: sealed sellers are skipped above.
		OnlyLanguages: sleepersLanguages,
	}

	mismatch := mtgban.Mismatch(b, opts, referenceSeller, targetSeller)

	marketCheck, _ := p.sellerInventory("TCGMarket")

	// Filter out entries that are invalid
	for i := range mismatch {
		cardID := mismatch[i].CardID

		co, err := b.GetUUID(cardID)
		if err != nil {
			continue
		}
		if co.HasPromoType(magic.PromoTypeSerialized) {
			continue
		}

		// Validate prices, skip in case anything is sus
		if ref == "TCGLow" {
			checkPrice := 0.0
			entries, found := marketCheck[cardID]
			if found {
				checkPrice = entries[0].Price
			}
			// tcg low cannot be higher than tcg market
			if mismatch[i].ReferenceEntry.Price > checkPrice {
				continue
			}
		}

		// Multiply by 100 to preseve the mantissa and have more
		// values to distribute across the table
		tiers[cardID] = int(mismatch[i].Spread * 100)
	}

	return tiers
}

func noOversize(co *matcher.CardObject) (float64, bool) {
	if co.Rarity == "oversize" {
		return 0, true
	}
	return 1, false
}

// The errors sleepersLayout returns when the tiers leave nothing to rank:
// no card scored above 1, or every card scored the same.
var (
	errNoSleeperResults = errors.New("empty results")
	errFlatSleeperRange = errors.New("invalid range")
)

// Return a map of letter : []cardId from a map of cardId : amount
func sleepersLayout(b *matcher.Backend, p *prices, tiers map[string]int) (map[string][]string, error) {
	results := []Sleeper{}
	for c := range tiers {
		co, err := b.GetUUID(c)
		if err == nil && co.HasPromoType("playtest") {
			continue
		}
		if tiers[c] > 1 {
			results = append(results, Sleeper{
				CardID: c,
				Level:  tiers[c],
			})
		}
	}

	if len(results) == 0 {
		return nil, errNoSleeperResults
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].Level > results[j].Level
	})

	maxrange := float64(SleeperSize - 1)
	minrange := float64(0)
	exp := float64(minrange - maxrange)
	maxLevel := float64(results[0].Level)
	minLevel := float64(results[len(results)-1].Level)

	if DevMode {
		log.Println("Max value:", maxLevel)
		log.Println("Min value:", minLevel)
	}

	// Avoid a division by 0
	if maxLevel == minLevel {
		return nil, errFlatSleeperRange
	}

	sleepers := map[string][]string{}
	for _, res := range results {
		value := float64(res.Level)
		// Normalize between 0,1
		r := (value - minLevel) / (maxLevel - minLevel)
		// Scale to the size of the table
		level := int(math.Floor(r*exp) + maxrange)

		if DevMode {
			cc, _ := b.GetUUID(res.CardID)
			log.Println(level, res.Level, cc)
		}

		if level >= SleeperSize {
			break
		}

		letter := SleeperLetters[level]

		sleepers[letter] = append(sleepers[letter], res.CardID)
	}

	err := priciestSleepers(p, sleepers)
	if err != nil {
		return nil, err
	}
	return sleepers, nil
}

// priciestSleepers sorts each tier by price, the highest first.
func priciestSleepers(p *prices, sleepers map[string][]string) error {
	inv, err := p.sellerInventory("TCGLow")
	if err != nil {
		return err
	}
	for _, letter := range SleeperLetters {
		sort.Slice(sleepers[letter], func(i, j int) bool {
			var priceI, priceJ float64
			entries, found := inv[sleepers[letter][i]]
			if found {
				priceI = entries[0].Price
			}
			entries, found = inv[sleepers[letter][j]]
			if found {
				priceJ = entries[0].Price
			}
			// Just to preserve order
			if priceI == priceJ {
				return sleepers[letter][i] < sleepers[letter][j]
			}
			return priceI > priceJ
		})
	}

	return nil
}

// cutSleepers keeps each tier's first MaxSleepers, to avoid flooding the page,
// and returns how many the tiers it cut had found.
func cutSleepers(sleepers map[string][]string) map[string]int {
	found := map[string]int{}
	for letter, cardIDs := range sleepers {
		if len(cardIDs) > MaxSleepers {
			found[letter] = len(cardIDs)
			sleepers[letter] = cardIDs[:MaxSleepers]
		}
	}
	return found
}
