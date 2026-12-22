// Package palette serves the command-palette data endpoints and nav-target
// lists: set/store/card/sealed metadata the palette's filter builder and
// jump actions are built from.
package palette

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/sealed"
	"github.com/mtgban/go-mtgban/mtgban"
)

// NewspaperPage is the slice of a newspaper page the palette needs to build
// a jump target.
type NewspaperPage struct {
	Title  string
	Option string
}

// Service exposes the palette endpoints, wired to the host's live datastore
// and scraper lists via callbacks so it always reflects current state.
type Service struct {
	// Backend returns the current card datastore, never nil.
	Backend func() *matcher.Backend
	// Sellers and Vendors return the live scraper lists for the stores
	// endpoint.
	Sellers func() []mtgban.Seller
	Vendors func() []mtgban.Vendor
	// HiddenStores returns the sellers and vendors the stores endpoint
	// leaves out for the request's reader, nil for none.
	HiddenStores func(r *http.Request) (sellers, vendors []string)
	// SellerName is a seller's name as the list has it, a seller of slabs
	// marked as one.
	SellerName func(info mtgban.ScraperInfo) string

	// PromoAliases returns the shorthands a promo type also answers to, so
	// the endpoint can offer them beside the type itself.
	PromoAliases func() map[string]string

	// FinishLabel spells a finish name the way a person writes it, since the
	// matcher stores one as a single lowercase word. Called with the backend
	// being listed, which during a pre-publish build is not yet the live one.
	FinishLabel func(b *matcher.Backend, finish string) string

	// FinishNames are the names the finish filter reaches a printing by, so
	// the list offers what f: accepts and nothing else.
	FinishNames func(*matcher.CardObject) []string

	// Snapshot returns the sets, promos and finishes lists built alongside
	// the datastore currently served, nil before the first load.
	Snapshot func() *Snapshot
}

// Set is one edition as the frontend palette lists it.
type Set struct {
	Code     string   `json:"code"`
	Name     string   `json:"name"`
	Released string   `json:"released,omitempty"`
	Keyrune  string   `json:"keyrune,omitempty"`
	Mark     string   `json:"mark,omitempty"`
	Rarities []string `json:"rarities,omitempty"`
	Colors   []string `json:"colors,omitempty"`
}

// Snapshot is the sets, promo, finish, rarity and colour lists the palette
// serves, built from one datastore alongside it.
type Snapshot struct {
	sets, promos, finishes, rarities, colors []byte
}

// NewSnapshot builds the lists from b.
func (s *Service) NewSnapshot(b *matcher.Backend) *Snapshot {
	return &Snapshot{
		sets:     s.buildSets(b),
		promos:   s.buildPromos(b),
		finishes: s.buildFinishes(b),
		rarities: buildRarities(b),
		colors:   buildColors(b),
	}
}

// buildSets is the JSON-serialized sets list, built from b. A marshal error
// leaves it nil, same as the unbuilt list before the first load.
func (s *Service) buildSets(b *matcher.Backend) []byte {
	sets := []Set{}
	for _, code := range b.GetAllSets() {
		set, err := b.GetSet(code)
		if err != nil || set == nil {
			continue
		}
		entry := Set{
			Code:     set.Code,
			Name:     set.Name,
			Released: set.ReleaseDate,
			Keyrune:  strings.ToLower(set.KeyruneCode),
			Mark:     SetMark(set.Code, set.Name),
		}
		// In the game's order, as the set lists them
		if len(set.Rarities) > 1 {
			entry.Rarities = slices.Clone(set.Rarities)
		}
		if len(set.Colors) > 1 {
			entry.Colors = slices.Clone(set.Colors)
		}
		sets = append(sets, entry)
	}
	sort.Slice(sets, func(i, j int) bool {
		if sets[i].Released != sets[j].Released {
			return sets[i].Released > sets[j].Released
		}
		return sets[i].Code < sets[j].Code
	})
	data, err := json.Marshal(sets)
	if err != nil {
		return nil
	}
	return data
}

// setMarks tells apart the sets that draw the same keyrune glyph, or the
// font's fallback where it has none for them. The list is closed, as none of
// these lines prints new sets; the ones that still do are in lineMarks.
var setMarks = map[string]string{
	"CED":    "CED",
	"CEI":    "CEI",
	"CMB1":   "19",
	"CMB2":   "21",
	"PUMA":   "⬒",
	"H1R":    "⧗",
	"H2R":    "⧗",
	"OCMD":   "O",
	"OCM1":   "O",
	"OC13":   "O",
	"OC14":   "O",
	"OC15":   "O",
	"OC16":   "O",
	"OC17":   "O",
	"OC18":   "O",
	"OC19":   "O",
	"OC20":   "O",
	"OC21":   "O",
	"OAFC":   "O",
	"OAFR":   "O",
	"OMIC":   "O",
	"OVOC":   "O",
	"OCLB":   "O",
	"PTC":    "96",
	"WC97":   "97",
	"WC98":   "98",
	"WC99":   "99",
	"WC00":   "00",
	"WC01":   "01",
	"WC02":   "02",
	"WC03":   "03",
	"WC04":   "04",
	"EVG":    "A",
	"JVC":    "A",
	"DVD":    "A",
	"GVL":    "A",
	"TEVG":   "A",
	"TJVC":   "A",
	"TDVD":   "A",
	"TGVL":   "A",
	"4BB":    "BB",
	"BCHR":   "BB",
	"FBB":    "BB",
	"FBBFR":  "FR",
	"FBBDE":  "DE",
	"4BBES":  "ES",
	"4BBPT":  "PT",
	"4BBKO":  "KO",
	"4BBZHT": "ZHT",
	"FWB":    "WB",
	"FWBFR":  "WFR",
	"FWBDE":  "WDE",
	"RENDE":  "DE",
	"DRKITA": "ITA",
	"LEGITA": "ITA",
	"4EDALT": "ALT",

	// Secret Lair's glyph, shared by most promo lines; SLD itself stays
	// plain. "owl" draws keyrune's judge owl rather than text.
	"SLX":  "◎",
	"SLC":  "◷",
	"SLP":  "✦",
	"SLU":  "Ω",
	"DBL":  "⧉",
	"SCH":  "♛",
	"Q06":  "♞",
	"Q07":  "♞",
	"J12":  "owl",
	"J13":  "owl",
	"J14":  "owl",
	"J15":  "owl",
	"J16":  "owl",
	"J17":  "owl",
	"J18":  "owl",
	"J19":  "owl",
	"PPP1": "◈",
	"G17":  "❖",
	"CP1":  "↯",
	"CP2":  "↯",
	"CP3":  "↯",
	"PEWK": "∞",
	"PSPL": "✺",
	"PJSC": "◉",
	"PCBB": "♪",
	"LMAR": "✪",
	"PCEL": "✶",
	"HHO":  "❆",
	"WMC":  "⊕",
	"PSVC": "☼",
	"P30T": "❂",

	// Promos on their parent set's glyph, named for the event rather than
	// "Promos", and products reprinting their parent set's cards. A promo
	// whose parent has its own "Promos" set, starred, gets a symbol of its own.
	"UGIN":  "⬢",
	"PXTC":  "▣",
	"PAL99": "★",
	"PMPS":  "★",
	"PRWK":  "★",
	"PRW2":  "★",
	"PCMD":  "★",
	"PHEL":  "★",
	"PSS1":  "✕",
	"PTKDF": "▲",
	"MGB":   "❖",
	"GK1":   "⌂",
	"GK2":   "⌂",
	"TGK1":  "⌂",
	"TGK2":  "⌂",

	// The judge gifts and junior series from before Secret Lair's glyph,
	// mostly on the DCI one.
	"JGP":  "owl",
	"G99":  "owl",
	"G00":  "owl",
	"G01":  "owl",
	"G02":  "owl",
	"G03":  "owl",
	"G04":  "owl",
	"G05":  "owl",
	"G06":  "owl",
	"G07":  "owl",
	"G08":  "owl",
	"G09":  "owl",
	"G10":  "owl",
	"G11":  "owl",
	"PJAS": "♙",
	"PJJT": "♙",
	"PJSE": "♙",
	"PSUS": "♙",
}

// lineMarks marks a line of yearly sets by the start of the name each year's
// set carries: the ones still printing, and the ones spread across glyphs.
var lineMarks = map[string]string{
	"San Diego Comic-Con ":              "✎",
	"Friday Night Magic ":               "☾",
	"Magic Player Rewards ":             "♙",
	"Wizards Play Network ":             "WPN",
	"MagicFest ":                        "⚑",
	"Love Your LGS ":                    "♡",
	"Lunar New Year ":                   "✿",
	"Year of the ":                      "✿",
	"Regional Championship Qualifiers ": "♜",
}

// suffixMarks marks a kind of set by the end of its name: a Standard
// Showdown, and the promo tokens printed for Japan and the rest of Asia.
var suffixMarks = map[string]string{
	" Standard Showdown":     "✕",
	" Japanese Promo Tokens": "◉",
	" Southeast Asia Tokens": "◉",
	" Asia WPN Promo Tokens": "◉",
}

// The mark SetMark gives a promo set, by the end of its name.
const promoMark = "★"

// SetMark is the mark a set's symbol carries in its corner, by the set's code
// and name, or "" for none: setMarks, lineMarks, suffixMarks, or a star for a
// promo set, which mostly shares its parent's glyph too.
func SetMark(code, name string) string {
	mark := setMarks[code]
	if mark != "" {
		return mark
	}
	for prefix, lineMark := range lineMarks {
		if strings.HasPrefix(name, prefix) {
			return lineMark
		}
	}
	for suffix, suffixMark := range suffixMarks {
		if strings.HasSuffix(name, suffix) {
			return suffixMark
		}
	}
	if strings.HasSuffix(name, " Promos") {
		return promoMark
	}
	return ""
}

var symbolMarks = buildSymbolMarks()

// SymbolMarks is every mark SetMark gives that is one symbol rather than
// letters, which set-symbol.html draws larger so it reads as large as the
// letters do. Read only.
func SymbolMarks() []string {
	return symbolMarks
}

func buildSymbolMarks() []string {
	marks := []string{promoMark}
	for _, mark := range setMarks {
		marks = append(marks, mark)
	}
	for _, mark := range lineMarks {
		marks = append(marks, mark)
	}
	for _, mark := range suffixMarks {
		marks = append(marks, mark)
	}
	symbols := []string{}
	for _, mark := range marks {
		if utf8.RuneCountInString(mark) == 1 && mark[0] >= utf8.RuneSelf {
			symbols = append(symbols, mark)
		}
	}
	slices.Sort(symbols)
	return slices.Compact(symbols)
}

// Promo is a promo type as the palette and the guide offer it: the token an
// "is:" query carries, the words a reader is shown, and how much of the game
// wears it.
type Promo struct {
	Value   string   `json:"value"`
	Label   string   `json:"label"`
	Count   int      `json:"count"`
	Aliases []string `json:"aliases,omitempty"`
}

// buildPromos is the promo type list, built from the game b holds.
//
// The list is the loaded game's own: Magic answers with its 129 types,
// Riftbound with 10, One Piece with 464. Nothing here knows which game it is
// serving, which is the point - the guide and the palette can offer what the
// datastore actually holds instead of a table written for one game.
func (s *Service) buildPromos(b *matcher.Backend) []byte {
	// One pass over the printings, rather than a scan per type: with a few
	// hundred types and a few thousand printings the difference is real.
	counts := map[string]int{}
	for _, uuid := range b.GetUUIDs() {
		co, err := b.GetUUID(uuid)
		if err != nil {
			continue
		}
		for _, promoType := range co.PromoTypes {
			counts[promoType]++
		}
	}

	var aliases map[string]string
	if s.PromoAliases != nil {
		aliases = s.PromoAliases()
	}

	promos := []Promo{}
	for _, promoType := range b.AllPromoTypes {
		entry := Promo{
			Value: promoType,
			Label: b.PromoTypeLabel(promoType),
			Count: counts[promoType],
		}
		for shorthand, target := range aliases {
			if target == promoType {
				entry.Aliases = append(entry.Aliases, shorthand)
			}
		}
		sort.Strings(entry.Aliases)
		promos = append(promos, entry)
	}
	// Commonest first, so a caller showing only the head of the list shows
	// the types most of the game actually wears.
	sort.Slice(promos, func(i, j int) bool {
		if promos[i].Count != promos[j].Count {
			return promos[i].Count > promos[j].Count
		}
		return promos[i].Value < promos[j].Value
	})

	data, err := json.Marshal(promos)
	if err != nil {
		return nil
	}
	return data
}

// serveCached writes a list built alongside the datastore it describes.
// Until the first load completes, the answer is an empty list the browser
// must not keep for an hour.
func serveCached(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	if len(data) == 0 {
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(`[]`))
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(data)
}

// snapshot returns the lists built alongside the datastore currently
// served, or an empty Snapshot before the first load.
func (s *Service) snapshot() *Snapshot {
	snap := s.Snapshot()
	if snap == nil {
		return &Snapshot{}
	}
	return snap
}

// Promos returns the loaded game's promo types.
func (s *Service) Promos(w http.ResponseWriter, r *http.Request) {
	serveCached(w, s.snapshot().promos)
}

// PromosJSON is the promo type list Promos serves, nil before a load.
func (snap *Snapshot) PromosJSON() []byte {
	if snap == nil {
		return nil
	}
	return snap.promos
}

// Finish is one finish the loaded game prints, as the palette lists it.
type Finish struct {
	Value   string   `json:"value"`
	Label   string   `json:"label"`
	Count   int      `json:"count"`
	Aliases []string `json:"aliases,omitempty"`
}

// buildFinishes is the JSON-serialized finish list, built from b.
func (s *Service) buildFinishes(b *matcher.Backend) []byte {
	data, err := json.Marshal(s.FinishList(b))
	if err != nil {
		return nil
	}
	return data
}

// FinishList is every name the finish filter reaches b's printings by,
// commonest first, each with how many printings it reaches.
//
// Read off the printings rather than from a table, because the vocabulary is
// the game's: Lorcana prints cold foil and holofoil, Flesh and Blood rainbow
// and cold, Yu-Gi-Oh prices print runs, and a game added tomorrow brings its
// own.
func (s *Service) FinishList(b *matcher.Backend) []Finish {
	finishes := []Finish{}
	if s.FinishNames == nil {
		return finishes
	}
	counts := map[string]int{}
	for _, uuid := range b.GetUUIDs() {
		co, err := b.GetUUID(uuid)
		if err != nil {
			continue
		}
		for _, name := range s.FinishNames(co) {
			counts[name]++
		}
	}

	// A short form rides with the treatment it stands for, as the promo
	// types carry theirs, rather than being listed a second time
	var aliases map[string]string
	if s.PromoAliases != nil {
		aliases = s.PromoAliases()
	}
	shortForms := map[string][]string{}
	for value := range counts {
		target := aliases[value]
		if target != "" && counts[target] > 0 {
			shortForms[target] = append(shortForms[target], value)
		}
	}
	for _, shorts := range shortForms {
		for _, short := range shorts {
			delete(counts, short)
		}
		sort.Strings(shorts)
	}

	for value, count := range counts {
		label := value
		if s.FinishLabel != nil {
			label = s.FinishLabel(b, value)
		}
		finishes = append(finishes, Finish{Value: value, Label: label, Count: count, Aliases: shortForms[value]})
	}
	sort.Slice(finishes, func(i, j int) bool {
		if finishes[i].Count != finishes[j].Count {
			return finishes[i].Count > finishes[j].Count
		}
		return finishes[i].Value < finishes[j].Value
	})
	return finishes
}

// Finishes returns the loaded game's finishes.
func (s *Service) Finishes(w http.ResponseWriter, r *http.Request) {
	serveCached(w, s.snapshot().finishes)
}

// Rarity is one rarity the loaded game prints, as the palette and the guide
// list it: the word an r: query carries and its cards carry, the words its
// datastore published it as, the letter that names it alone where one does,
// and how many printings wear it.
type Rarity struct {
	Value  string `json:"value"`
	Label  string `json:"label"`
	Letter string `json:"letter,omitempty"`
	Count  int    `json:"count"`
}

// buildRarities is the JSON-serialized rarity list, built from b.
func buildRarities(b *matcher.Backend) []byte {
	data, err := json.Marshal(RarityList(b))
	if err != nil {
		return nil
	}
	return data
}

// RarityList is every rarity b's printings carry, in the game's order,
// rarest first. A rarity has a letter where no other rarity of the game
// begins with it, which is when r: reads that letter as it alone.
func RarityList(b *matcher.Backend) []Rarity {
	counts := map[string]int{}
	for _, uuid := range b.GetUUIDs() {
		co, err := b.GetUUID(uuid)
		if err != nil || co.Rarity == "" {
			continue
		}
		counts[co.Rarity]++
	}
	initials := map[byte]int{}
	for _, value := range b.Rarities {
		initials[value[0]]++
	}

	rarities := []Rarity{}
	for _, value := range b.Rarities {
		if counts[value] == 0 {
			continue
		}
		rarity := Rarity{Value: value, Label: b.RarityLabel(value), Count: counts[value]}
		if initials[value[0]] == 1 {
			rarity.Letter = value[:1]
		}
		rarities = append(rarities, rarity)
	}
	return rarities
}

// Rarities returns the loaded game's rarities.
func (s *Service) Rarities(w http.ResponseWriter, r *http.Request) {
	serveCached(w, s.snapshot().rarities)
}

// Color is one colour the loaded game prints, as the palette and the guide
// list it: the name a c: query carries and the word a reader is shown.
type Color struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// buildColors is the JSON-serialized colour list, built from b.
func buildColors(b *matcher.Backend) []byte {
	data, err := json.Marshal(ColorList(b))
	if err != nil {
		return nil
	}
	return data
}

// ColorList is every colour b's sets list, in the game's order (b.Colors),
// colorless and multicolor last where a set lists them.
func ColorList(b *matcher.Backend) []Color {
	listed := map[string]bool{}
	for _, code := range b.GetAllSets() {
		set, err := b.GetSet(code)
		if err != nil || set == nil {
			continue
		}
		for _, name := range set.Colors {
			listed[name] = true
		}
	}
	terms := []string{"colorless", "multicolor"}

	var names []string
	for _, name := range b.Colors {
		if listed[name] && !slices.Contains(terms, name) {
			names = append(names, name)
		}
	}
	// A colour the order leaves out sorts after it by name, as a set lists it
	var rest []string
	for name := range listed {
		if !slices.Contains(names, name) && !slices.Contains(terms, name) {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	names = append(names, rest...)
	for _, term := range terms {
		if listed[term] {
			names = append(names, term)
		}
	}

	colors := []Color{}
	for _, name := range names {
		colors = append(colors, Color{Value: name, Label: matcher.Title(name)})
	}
	return colors
}

// Colors returns the loaded game's colours.
func (s *Service) Colors(w http.ResponseWriter, r *http.Request) {
	serveCached(w, s.snapshot().colors)
}

// CardMetaResponse describes one card for the frontend.
type CardMetaResponse struct {
	Name      string   `json:"name"`
	Found     bool     `json:"found"`
	Printings []string `json:"printings,omitempty"`
	Rarities  []string `json:"rarities,omitempty"`
	Colors    []string `json:"colors,omitempty"`
	Types     []string `json:"types,omitempty"`
}

// CardMeta returns metadata (printings, rarities, colors, types) for a card
// name, used by the chip-based filter builder.
func (s *Service) CardMeta(w http.ResponseWriter, r *http.Request) {
	b := s.Backend()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")

	escaped := strings.TrimPrefix(r.URL.EscapedPath(), "/api/palette/card/")
	if escaped == "" {
		json.NewEncoder(w).Encode(CardMetaResponse{Found: false})
		return
	}
	decoded, err := url.PathUnescape(escaped)
	if err != nil {
		decoded = escaped
	}
	name := strings.ReplaceAll(decoded, "+", " ")

	resp := CardMetaResponse{Name: name}

	printings, err := b.Printings4Card(name)
	if err != nil || len(printings) == 0 {
		json.NewEncoder(w).Encode(resp)
		return
	}
	resp.Found = true
	resp.Printings = printings

	rarityMap := map[string]bool{}
	colorMap := map[string]bool{}
	typeMap := map[string]bool{}
	uuids, _ := b.SearchEquals(name)
	for _, uuid := range uuids {
		co, err := b.GetUUID(uuid)
		if err != nil {
			continue
		}
		if co.Rarity != "" {
			rarityMap[matcher.RarityName(co.Rarity)] = true
		}
		for _, c := range co.Colors {
			colorMap[c] = true
		}
		for _, t := range co.Supertypes {
			typeMap[t] = true
		}
		for _, t := range co.Types {
			typeMap[t] = true
		}
	}
	for rarity := range rarityMap {
		resp.Rarities = append(resp.Rarities, rarity)
	}
	for c := range colorMap {
		resp.Colors = append(resp.Colors, c)
	}
	for t := range typeMap {
		resp.Types = append(resp.Types, t)
	}
	matcher.SortByOrder(resp.Rarities, b.Rarities)
	sort.Strings(resp.Colors)
	sort.Strings(resp.Types)

	json.NewEncoder(w).Encode(resp)
}

// Sets returns all known set codes with display metadata.
func (s *Service) Sets(w http.ResponseWriter, r *http.Request) {
	serveCached(w, s.snapshot().sets)
}

// Store is one scraper as the frontend lists it.
type Store struct {
	Shorthand string `json:"shorthand"`
	Name      string `json:"name"`
	Country   string `json:"country,omitempty"`
	Sealed    bool   `json:"sealed,omitempty"`
}

// StoresResponse lists the enabled sellers and vendors.
type StoresResponse struct {
	Sellers []Store `json:"sellers"`
	Vendors []Store `json:"vendors"`
}

// Stores returns seller and vendor shorthand lists.
func (s *Service) Stores(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	// The list depends on the reader's signature, which the browser's
	// cache does not key on, so it is fetched afresh every time.
	w.Header().Set("Cache-Control", "private, no-cache")

	out := StoresResponse{
		Sellers: []Store{},
		Vendors: []Store{},
	}
	var hiddenSellers, hiddenVendors []string
	if s.HiddenStores != nil {
		hiddenSellers, hiddenVendors = s.HiddenStores(r)
	}
	seen := map[string]bool{}
	for _, seller := range s.Sellers() {
		if seller == nil {
			continue
		}
		info := seller.Info()
		if seen["s:"+info.Shorthand] || slices.Contains(hiddenSellers, info.Shorthand) {
			continue
		}
		seen["s:"+info.Shorthand] = true
		out.Sellers = append(out.Sellers, Store{
			Shorthand: info.Shorthand,
			Name:      s.SellerName(info),
			Country:   info.CountryFlag,
			Sealed:    info.SealedMode,
		})
	}
	seen = map[string]bool{}
	for _, vendor := range s.Vendors() {
		if vendor == nil {
			continue
		}
		info := vendor.Info()
		if seen["v:"+info.Shorthand] || slices.Contains(hiddenVendors, info.Shorthand) {
			continue
		}
		seen["v:"+info.Shorthand] = true
		out.Vendors = append(out.Vendors, Store{
			Shorthand: info.Shorthand,
			Name:      info.Name,
			Country:   info.CountryFlag,
			Sealed:    info.SealedMode,
		})
	}
	sort.Slice(out.Sellers, func(i, j int) bool { return out.Sellers[i].Shorthand < out.Sellers[j].Shorthand })
	sort.Slice(out.Vendors, func(i, j int) bool { return out.Vendors[i].Shorthand < out.Vendors[j].Shorthand })

	json.NewEncoder(w).Encode(out)
}

// NavTarget is one option of a frontend selector.
type NavTarget struct {
	Value string `json:"value"`
	Label string `json:"label"`
	Group string `json:"group,omitempty"`
}

// ArbitTargets is the arbitrage pages' sort options. Their filters are the
// page's own filter bar, which the palette does not reach.
type ArbitTargets struct {
	Sorts []NavTarget `json:"sorts"`
}

// NewspaperTargetsJSON returns JSON for the newspaper page views given, the
// ones the newspaper shows.
func NewspaperTargetsJSON(pages []NewspaperPage) template.JS {
	out := []NavTarget{}
	titleCounts := map[string]int{}

	// First pass: count title occurrences so we know which need disambiguation.
	for _, p := range pages {
		if p.Option == "" || p.Option == "options" {
			continue
		}
		titleCounts[p.Title]++
	}

	for _, p := range pages {
		if p.Option == "" || p.Option == "options" {
			continue
		}
		group := "Other"
		switch {
		case strings.Contains(p.Option, "spike"):
			group = "Spike Analysis"
		case strings.Contains(p.Option, "listings"):
			group = "Inventory Trends"
		case strings.Contains(p.Option, "buylist") || strings.Contains(p.Option, "ck_buy"):
			group = "Buylist Levels"
		case strings.Contains(p.Option, "stock"):
			group = "Stock Movement"
		}

		// Disambiguate duplicate titles by source.
		// TCG-sourced options:  greatest_*, *_buylist, *_listings
		// CK-sourced options:   buylist_*, stock_*, ck_buy*
		label := p.Title
		if titleCounts[p.Title] > 1 {
			label = label + " " + newspaperSourceSuffix(p.Option)
		}

		out = append(out, NavTarget{
			Value: p.Option,
			Label: label,
			Group: group,
		})
	}
	data, _ := json.Marshal(out)
	return template.JS(data)
}

// newspaperSourceSuffix returns "(TCG)" or "(CK)" based on the option key.
// Falls back to "(<option>)" for novel keys so duplicates always render distinctly.
func newspaperSourceSuffix(option string) string {
	switch {
	case strings.HasPrefix(option, "greatest_"),
		strings.HasSuffix(option, "_buylist"),
		strings.HasSuffix(option, "_listings"):
		return "(TCG)"
	case strings.HasPrefix(option, "buylist_"),
		strings.HasPrefix(option, "stock_"),
		strings.HasPrefix(option, "ck_buy"):
		return "(CK)"
	default:
		return "(" + option + ")"
	}
}

// SleepersTargetsJSON returns the static sleepers page views.
func SleepersTargetsJSON() template.JS {
	out := []NavTarget{
		{Value: "reprint", Label: "Long Time No Reprint"},
		{Value: "mismatch", Label: "Market Mismatch"},
		{Value: "gap", Label: "Ocean Gap"},
		{Value: "hotlist", Label: "Highest Buylist Growth"},
		{Value: "velocity", Label: "Sales Velocity"},
		{Value: "rising", Label: "Rising Sales"},
	}
	data, _ := json.Marshal(out)
	return template.JS(data)
}

// ArbitTargetsJSON produces the targets the arbitrage pages share: their
// sort options.
func ArbitTargetsJSON() template.JS {
	out := ArbitTargets{
		Sorts: []NavTarget{
			{Value: "profitability", Label: "Profitability"},
			{Value: "spread", Label: "Spread %"},
			{Value: "diff", Label: "Price Difference"},
			{Value: "available", Label: "Quantity"},
			{Value: "sell_price", Label: "Sell Price"},
			{Value: "buy_price", Label: "Buy Price"},
			{Value: "edition", Label: "Edition"},
			{Value: "alpha", Label: "Alphabetical"},
		},
	}
	data, _ := json.Marshal(out)
	return template.JS(data)
}

// SealedMetaResponse describes one sealed product for the frontend.
type SealedMetaResponse struct {
	Name        string `json:"name"`
	Found       bool   `json:"found"`
	UUID        string `json:"uuid,omitempty"`
	SetCode     string `json:"setCode,omitempty"`
	HasContents bool   `json:"hasContents"`
	HasPicks    bool   `json:"hasPicks"`
}

// Sealed reports availability of contents-mode and pack-pull-mode searches
// for a sealed product, used by the palette to gate action rows.
func (s *Service) Sealed(w http.ResponseWriter, r *http.Request) {
	b := s.Backend()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")

	escaped := strings.TrimPrefix(r.URL.EscapedPath(), "/api/palette/sealed/")
	if escaped == "" {
		json.NewEncoder(w).Encode(SealedMetaResponse{Found: false})
		return
	}
	decoded, err := url.PathUnescape(escaped)
	if err != nil {
		decoded = escaped
	}
	name := strings.ReplaceAll(decoded, "+", " ")

	resp := SealedMetaResponse{Name: name}

	// Direct UUID lookup first; fall back to name resolution via the sealed-name index.
	co, err := b.GetUUID(name)
	if err != nil || co == nil {
		co, err = b.GetUUID(s.sealedname2uuid(b, name))
		if err != nil || co == nil {
			json.NewEncoder(w).Encode(resp)
			return
		}
	}
	if !co.Sealed {
		json.NewEncoder(w).Encode(resp)
		return
	}

	resp.Found = true
	resp.UUID = co.UUID
	resp.SetCode = co.SetCode

	// hasContents and hasPicks both check actual data availability via matcher;
	// a "found+sealed" product can still legitimately have neither (e.g., a Case that
	// contains other sealed products but no decklist of its own).
	if _, contentsErr := sealed.ProductDecklist(b, co.SetCode, co.UUID); contentsErr == nil {
		resp.HasContents = true
	}
	// Pack-pull mode shows one opening, so it is offered where an opening can
	// hold something. The counts say so without drawing one, and a product
	// with nothing to open, or only accessories, lists none.
	counts, countsErr := sealed.ProductCounts(b, co.SetCode, co.UUID)
	if countsErr == nil && len(counts) > 0 {
		resp.HasPicks = true
	}

	json.NewEncoder(w).Encode(resp)
}

// sealedname2uuid resolves a sealed product name to its uuid, or "".
func (s *Service) sealedname2uuid(b *matcher.Backend, name string) string {
	name = strings.TrimSpace(strings.Trim(name, "\""))
	res, err := b.SearchSealedEquals(name)
	if err != nil {
		return ""
	}
	return res[0]
}
