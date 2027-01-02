package main

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/matcher/sealed"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/internal/suggest"
)

type SearchConfig struct {
	// The search strategy to be used
	SearchMode string
	// DefaultMode says SearchMode is the game's default, not one the query chose.
	DefaultMode bool

	// Sort strategy
	SortMode string
	// SortReverse is SortMode run backwards, as -sort: asks
	SortReverse bool

	// Only for SearchMode == "hashing"
	UUIDs []string

	// Name of the card being searched (may be blank)
	CleanQuery string

	// Full query searched (may be blank)
	FullQuery string

	// Raw filter tokens found in the query (eg "s:lea", "f:foil"),
	// used to suggest broader searches when nothing is found
	AppliedFilters []string

	// The terms a collector number read off the words stands for,
	// "cn:7029" after a name or "s:NEO cn:234", which neither CleanQuery
	// nor AppliedFilters holds
	NumberTerms string

	// The sealed product a contents:/decklist:/variable: query asked about,
	// and which of the three readings it asked for. Set so the page can offer
	// the other two.
	ContentsProduct string
	ContentsMode    string

	// The finish a trailing shorthand became: nonfoil, foil, etched or altfoil
	FinishSuffix string

	// The shorthand the query was rewritten from, for the counters
	Syntax []string

	// Chain of filters to be applied to card filtering
	CardFilters []FilterElem

	// Chain of filters to be applied to scraper filtering
	StoreFilters []FilterStoreElem

	// Chain of filters to be applied to single prices
	PriceFilters []*FilterPriceElem

	// Chain of filters to be applied to entries
	EntryFilters []FilterEntryElem

	// Chain of filters to be applied after the search
	PostFilters []FilterPostElem

	// Skip retail searches entirely
	SkipRetail bool

	// Skip buylist searches entirely
	SkipBuylist bool

	// Leave out sealed products, for a key not sold the sealed mode
	SkipSealed bool

	// Search the sellers of slabs alone, and list only the cards they offer
	GradedOnly bool
	// Leave out the sellers of slabs
	SkipGraded bool
	// GradedSales keeps a card GradedOnly would leave out where a slab of it
	// sold; nil for a reader who may not see the slabs' sales
	GradedSales *salesvelocity.GradedSnapshot
	// GradedLots keeps a card GradedOnly would leave out where an auction
	// house has a lot of it open; set by the Graded page for a reader it
	// shows the lots to
	GradedLots bool

	// Append the reader's custom buylist, set by a handler that has checked
	// the reader's signature
	CustomBuylist bool

	// Allow sorting by sales velocity, set by a handler that has checked the
	// reader's tier
	VelocitySort bool

	// The sales the request shows and sorts by, read once where it starts;
	// unlockVelocity hands the filters the same
	Sales *salesvelocity.Snapshot
}

type FilterElem struct {
	Name   string
	Negate bool
	Values []string

	// List of additional filters that are run *before* the main filter
	// and determine whether to run it or not
	Subfilters []FilterElem

	// List of SetCode the filter should be applied to
	ApplyTo []string

	// Regexp is Values[0] compiled, for the filters that carry a pattern.
	// The filter is built once and then run against every candidate, so
	// compiling here rather than at the comparison is the difference
	// between one compile and one per card.
	Regexp *regexp.Regexp

	// Value is Values[0] parsed, for the filters that compare a number, so
	// the parse runs once rather than once per card.
	Value float64

	// Pool is the sub-search a pool filter is the members of, as parsed.
	// The search resolves it, with the datastore in hand, into Members.
	Pool    *SearchConfig
	Members map[string]bool

	// Sales is what a velocity filter judges cards by, set by unlockVelocity.
	Sales *salesvelocity.Snapshot
	// Graded is what is:lastsold judges cards by, set by unlockLastSold.
	Graded *salesvelocity.GradedSnapshot
}

type FilterStoreElem struct {
	Name   string
	Negate bool
	Values []string

	// Whether or not the filter should treat index scrapers differently
	IncludeIndex bool

	OnlyForSeller bool
	OnlyForVendor bool
}

type FilterPriceElem struct {
	Name   string
	Negate bool
	Value  float64

	// Function used to derive a store price
	Price4Store func(*prices, string, string) float64

	// All stores sources (shorthands) present in the map
	Stores []string
	// Multiplier scales what Stores price a card at; zero leaves it as is
	Multiplier float64

	// List of stores the filter should be applied to
	ApplyTo []string

	OnlyForSeller bool
	OnlyForVendor bool
}

type FilterEntryElem struct {
	Name   string
	Negate bool
	Values []string
	// ValuesInt and ValuesFloat64 hold the numbers a filter compares in
	// place of Values, parsed once rather than once per entry: whole for
	// qty, a percentage for ratio, a slab's grade for score.
	ValuesInt     []int
	ValuesFloat64 []float64

	OnlyForSeller bool
	OnlyForVendor bool
}

type FilterPostElem struct {
	Name   string
	Values []string

	OnlyForSeller bool
	OnlyForVendor bool
}

// Return a comma-separated string of set codes, from a comma-separated
// list of codes or edition names. If no match is found, the input code
// segment is returned as-is.
func fixupEditionNG(b *matcher.Backend, code string) []string {
	var out []string

	code = strings.TrimSpace(code)
	for _, field := range suggest.SplitList(code) {
		field = strings.Trim(field, "\"")

		set, err := b.GetSet(field)
		if err == nil {
			out = append(out, set.Code)
			continue
		}
		set, err = b.GetSetByName(field)
		if err == nil {
			out = append(out, set.Code)
			continue
		}
		// Not found, return as-is
		out = append(out, field)
	}
	return out
}

// namesASet reports whether a word names an edition this datastore has, by
// code or by name. A run with nothing loaded answers yes to everything: no
// code names a set there, which is not the same as a code naming no set, and
// a query is not reinterpreted over an empty shelf.
func namesASet(b *matcher.Backend, value string) bool {
	_, err := b.GetSetByName(strings.Trim(strings.TrimSpace(value), `"`))
	return err == nil || errors.Is(err, matcher.ErrDatastoreEmpty)
}

// setFilterNamesNothing reports whether a field reads as a set filter - s:,
// e:, set:, edition: - that no edition answers to, and so is words rather than
// a filter.
//
// A card name can be filter syntax. Yu-Gi-Oh names a card S:P Little Knight,
// and reading its opening as s:P asked for an edition no printing is in, so
// every search carrying that name came to nothing at all - not a wider answer,
// no answer. That is a person typing the name, and it is also every link the
// site writes for the card, since genQuery gives each result its own name and
// filters, so the card could not be reached from anywhere.
//
// Only a filter that can match nothing is given up, and only where the
// datastore can be asked: set codes are the one filter vocabulary it holds, so
// this is the only key that can tell a name from a filter rather than guess.
// A negated one is left alone - -s:P excludes an edition nothing is in, which
// is every card, and that is an answer rather than a dead end.
func setFilterNamesNothing(b *matcher.Backend, field string) bool {
	index := strings.IndexAny(field, ":<>")
	if index == -1 {
		return false
	}
	key := field[:index]
	if strings.HasPrefix(key, "-") {
		return false
	}
	switch strings.ToLower(key) {
	case "s", "e", "set", "edition":
	default:
		return false
	}
	for _, value := range suggest.SplitList(field[index+1:]) {
		if namesASet(b, value) {
			return false
		}
	}
	return true
}

// unknownSets are the query's set filters that name no set.
func unknownSets(b *matcher.Backend, query string) []string {
	return slices.DeleteFunc(re.FindAllString(filterText(query), -1), func(field string) bool {
		return !setFilterNamesNothing(b, field)
	})
}

// poolSpan is one in: term lifted out of a query before the filter regexp
// reads it.
type poolSpan struct {
	// Raw is the term as typed, for AppliedFilters: "-in:(s:CMR r:rare)".
	Raw string
	// Value is what in: was given, parentheses or quotes removed.
	Value string
	// Paren says the value was a parenthesised subquery, not a set code
	// or a product name.
	Paren  bool
	Negate bool
}

// protectedMark stands in for a quoted span of free text while the filter
// regexp reads the query; restoreProtected puts the text back.
const protectedMark = "\uE000"

// poolMark stands in for an in: term the same way; the parser puts the
// term back where it was when it drops the pool.
const poolMark = "\uE001"

// splitQuery lifts out of a query what the filter regexp cannot read: in:
// terms, whose value may be a parenthesised subquery, and quoted free text
// that follows no key. Each lifted span leaves its mark in rest; a
// protected span is kept with its quotes.
func splitQuery(query string) (pools []poolSpan, protected []string, rest string) {
	var sb strings.Builder
	i := 0
	for i < len(query) {
		if start, ok := poolKeyAt(query, i); ok {
			end, value, paren := poolValue(query, start)
			pools = append(pools, poolSpan{
				Raw:    query[i:end],
				Value:  value,
				Paren:  paren,
				Negate: query[i] == '-',
			})
			sb.WriteString(poolMark)
			i = end
			continue
		}
		if query[i] == '"' {
			if (i > 0 && strings.IndexByte(filterOperators, query[i-1]) != -1) || followsBar(query, i) {
				// A filter value, or a Pricefall |"Set" the | branch makes
				// one of, with any comma-joined quoted values after it:
				// the regexp reads these.
				end := skipQuotedValue(query, i)
				sb.WriteString(query[i:end])
				i = end
				continue
			}
			end := strings.IndexByte(query[i+1:], '"')
			if end == -1 {
				// A quote with no partner is a character of the text.
				sb.WriteByte('"')
				i++
				continue
			}
			protected = append(protected, query[i:i+1+end+1])
			i = i + 1 + end + 1
			sb.WriteString(" " + protectedMark + " ")
			continue
		}
		sb.WriteByte(query[i])
		i++
	}
	return pools, protected, sb.String()
}

// followsBar reports whether the quote at i comes after a Pricefall |,
// spaces aside.
func followsBar(query string, i int) bool {
	j := i - 1
	for j >= 0 && query[j] == ' ' {
		j--
	}
	return j >= 0 && query[j] == '|'
}

// poolKeyAt reports whether an in: term, negated or not and in any case,
// starts at i on a word boundary, and where its value begins.
func poolKeyAt(query string, i int) (int, bool) {
	if i > 0 && !unicode.IsSpace(rune(query[i-1])) {
		return 0, false
	}
	j := i
	if j < len(query) && query[j] == '-' {
		j++
	}
	if j+3 > len(query) || !strings.EqualFold(query[j:j+2], "in") || query[j+2] != ':' {
		return 0, false
	}
	return j + 3, true
}

// poolValue reads an in: value at start: a parenthesised subquery to its
// matching paren, a quoted value to its closing quote, or a run of non-space
// characters. An unbalanced one closes at the end of the query.
func poolValue(query string, start int) (end int, value string, paren bool) {
	if start >= len(query) {
		return start, "", false
	}
	switch query[start] {
	case '(':
		depth, quoted := 0, false
		for k := start; k < len(query); k++ {
			switch query[k] {
			case '"':
				// After a key a quote opens a value; a bare one opens a
				// span only when its closing quote comes before the next
				// paren, else it is a character of a pattern.
				switch closing, paren := strings.IndexByte(query[k+1:], '"'), strings.IndexByte(query[k+1:], ')'); {
				case quoted:
					quoted = false
				case strings.IndexByte(filterOperators, query[k-1]) != -1:
					quoted = true
				case closing != -1 && (paren == -1 || closing < paren):
					quoted = true
				}
			case '(':
				if !quoted {
					depth++
				}
			case ')':
				if !quoted {
					depth--
					if depth == 0 {
						return k + 1, query[start+1 : k], true
					}
				}
			}
		}
		return len(query), query[start+1:], true
	case '"':
		closing := strings.IndexByte(query[start+1:], '"')
		if closing == -1 {
			return len(query), query[start+1:], false
		}
		return start + 1 + closing + 1, query[start+1 : start+1+closing], false
	}
	space := strings.IndexFunc(query[start:], unicode.IsSpace)
	if space == -1 {
		return len(query), query[start:], false
	}
	return start + space, query[start : start+space], false
}

// skipQuotedValue returns the index past a filter's quoted value at i and
// past any comma-joined quoted values after it: s:"A B","C D".
func skipQuotedValue(query string, i int) int {
	for {
		closing := strings.IndexByte(query[i+1:], '"')
		if closing == -1 {
			return len(query)
		}
		i = i + 1 + closing + 1
		if i+1 < len(query) && query[i] == ',' && query[i+1] == '"' {
			i++
			continue
		}
		return i
	}
}

// dropFilters is query without its filters on the options named, negated or
// not. A pool's own filters and quoted text stay.
func dropFilters(query string, options ...string) string {
	var kept []string
	for i := 0; i < len(query); {
		if query[i] == ' ' {
			i++
			continue
		}
		start := i
		for i < len(query) && query[i] != ' ' {
			pool, ok := poolKeyAt(query, i)
			switch {
			case ok:
				i, _, _ = poolValue(query, pool)
			case query[i] == '"':
				i = skipQuotedValue(query, i)
			default:
				i++
			}
		}
		option, _, _, _, ok := splitFilterToken(query[start:i])
		if !ok || !slices.Contains(options, option) {
			kept = append(kept, query[start:i])
		}
	}
	return strings.Join(kept, " ")
}

// restoreProtected puts the quoted free text splitQuery lifted back where
// it was, along with the spaces splitQuery padded it with. The quotes come
// off unless verbatim: in a regexp they are characters of the pattern.
func restoreProtected(query string, protected []string, verbatim bool) string {
	padded := " " + protectedMark + " "
	for _, text := range protected {
		if !verbatim {
			text = strings.TrimSuffix(strings.TrimPrefix(text, `"`), `"`)
		}
		mark := protectedMark
		if strings.Contains(query, padded) {
			mark = padded
		}
		query = strings.Replace(query, mark, text, 1)
	}
	return query
}

// fixupOnNG splits an on: value into the lists it names, each lowered and
// unquoted, as backpackNameKey reads a backpack's name.
func fixupOnNG(code string) []string {
	var out []string
	for _, field := range strings.Split(code, ",") {
		out = append(out, backpackNameKey(field))
	}
	return out
}

// cutMultiplier takes the "*0.9" off the end of a price filter's stores,
// quoted or not. One that is no number above zero takes every store with it,
// so the filter compares against nothing.
func cutMultiplier(code string) (string, float64) {
	stores, factor, found := strings.Cut(code, "*")
	if !found {
		return code, 0
	}
	multiplier, err := strconv.ParseFloat(strings.TrimSuffix(factor, `"`), 64)
	if err != nil || !(multiplier > 0) || math.IsInf(multiplier, 0) {
		return "", 0
	}
	return stores, multiplier
}

// Return a list of shorthands representing the selected stores
func fixupStoreCodeNG(p *prices, code string) []string {
	code = strings.TrimSpace(code)
	code = strings.ToLower(code)

	filters := strings.Split(code, ",")
	for i := range filters {
		filters[i] = strings.Trim(filters[i], "\"")

		// Validate the input against the registered scrapers
		for _, seller := range p.storeSellers() {
			if filters[i] != strings.ToLower(p.scraperName(seller.Info().Shorthand)) &&
				filters[i] != strings.ToLower(seller.Info().Shorthand) {
				continue
			}
			filters[i] = strings.ToLower(seller.Info().Shorthand)
			break
		}
		for _, vendor := range p.vendors {
			if filters[i] != strings.ToLower(p.scraperName(vendor.Info().Shorthand)) &&
				filters[i] != strings.ToLower(vendor.Info().Shorthand) {
				continue
			}
			filters[i] = strings.ToLower(vendor.Info().Shorthand)
			break
		}

		// The manual renames from search.go
		switch filters[i] {
		case "TCGplayer":
			filters[i] = strings.ToLower("TCGPlayer")
		case "TCGplayer Direct":
			filters[i] = strings.ToLower("TCGDirect")
		}
	}
	return filters
}

// fixupRarityNG reads the rarities a search names, separated by commas, as
// matcher.RarityName spells them. A single letter names every rarity of
// the game it begins, "c" common; one that begins none stays as written.
func fixupRarityNG(b *matcher.Backend, code string) []string {
	var names []string
	for _, word := range strings.Split(code, ",") {
		name := matcher.RarityName(word)
		begun := len(names)
		if len(name) == 1 {
			for _, rarity := range b.Rarities {
				if strings.HasPrefix(rarity, name) {
					names = append(names, rarity)
				}
			}
		}
		if len(names) == begun {
			names = append(names, name)
		}
	}
	return names
}

// rarityBound narrows the rarities a comparison names to the one bounding
// it. Several read as any of them, as r: reads them, so r> is bounded by the
// commonest and r< by the rarest: Lorcana's "s" is special and super rare,
// and r>s keeps what is rarer than super rare. Names the game does not rank
// are left as they are.
func rarityBound(b *matcher.Backend, names []string, rarer bool) []string {
	var bound string
	limit := -1
	for _, name := range names {
		rank, ranked := b.RarityRank(name)
		if !ranked {
			continue
		}
		if limit < 0 || (rarer && rank > limit) || (!rarer && rank < limit) {
			bound, limit = name, rank
		}
	}
	if limit < 0 {
		return names
	}
	return []string{bound}
}

// fixupNumberNG spells a number query the way the card it will be compared
// against is spelled, for the filter opt names. A strict query is compared
// against the number as the catalog writes it, padding and marks and all. A
// loose one in digits alone is reduced to the plain number by the loaded
// game, the reduction its loader stored as PlainNumber; one carrying letters
// or marks names a printing and is kept as typed, so that cn:HNT222 is not
// every set's card 222. A comparison's bound is always reduced, as it is
// compared against the plain number.
func fixupNumberNG(b *matcher.Backend, code, opt string) []string {
	filters := strings.Split(code, ",")
	for i := range filters {
		reduce := opt != "number_strict" &&
			(opt != "number" || !strings.ContainsFunc(filters[i], isNotDigit))
		if reduce {
			// Before the case is folded, not after: the mark a number
			// carries is spelled the way the catalog spells it.
			filters[i] = b.PlainNumber(filters[i])
		}
		filters[i] = strings.ToLower(filters[i])
	}
	return filters
}

// fixupNumberTotal prepares a cn: list in which some numbers carry the set
// total their card prints, "222/236". The number is prepared as cn: prepares
// it and the total loses its padding; a value with no slash, or with two, is
// a number alone.
func fixupNumberTotal(b *matcher.Backend, code string) []string {
	filters := strings.Split(code, ",")
	for i := range filters {
		number, total := filters[i], ""
		if namesSetTotal(filters[i]) {
			number, total, _ = strings.Cut(filters[i], "/")
		}
		if total != "" {
			number = strings.TrimPrefix(number, "#")
		}
		filters[i] = fixupNumberNG(b, number, "number")[0]
		if total != "" {
			filters[i] += "/" + plainTotal(total)
		}
	}
	return filters
}

// namesSetTotal reports whether a cn: value can be a number with the set
// total its card prints, "222/236". Two slashes are always a number of their
// own, the way Flesh and Blood writes a double-faced card's.
func namesSetTotal(value string) bool {
	return strings.Count(value, "/") == 1
}

// typesSetTotal reports whether a word in a query is a number written with
// its set total, "222/236": a digit somewhere, so that a name with a slash
// in it is still read as a name.
func typesSetTotal(token string) bool {
	number, total, _ := strings.Cut(token, "/")
	return namesSetTotal(token) && number != "" && total != "" &&
		strings.ContainsAny(token, "0123456789")
}

// plainTotal is a set total as cn: compares it: case folded and without
// the zero padding, so "017" is "17" and "SV122" is "sv122".
func plainTotal(total string) string {
	return strings.ToLower(strings.TrimLeft(total, "0"))
}

// fixupPatternNG takes the quotes off a pattern query. Nothing else comes
// off: every other character could be part of the pattern.
func fixupPatternNG(code string) string {
	return strings.Trim(code, "\"")
}

func fixupFinishNG(code string) []string {
	filters := strings.Split(strings.ToLower(code), ",")
	for i := range filters {
		// Spell the query the way a finish is stored: one lowercase word, no
		// separators. That is what makes "Rainbow Foil", "rainbow-foil" and
		// "rainbowfoil" one query, and it leaves the shared names alone -
		// foil, etched, nonfoil and the short forms are already one word.
		filters[i] = matcher.PromoTypeSlug(filters[i])
	}
	return filters
}

func fixupTypeNG(code string) []string {
	filters := strings.Split(code, ",")
	for i := range filters {
		filters[i] = strings.Trim(filters[i], "\"")
		filters[i] = matcher.Title(filters[i])
	}
	return filters
}

// fixupDateNG reads a date: or year: value into the first and the last day it
// covers: a day is both, "2024-05" covers its month, "2024" its year, and a set
// code is the day the set came out. year: takes the whole year of any of them.
// A value that is none of these covers nothing.
func fixupDateNG(b *matcher.Backend, code string, wholeYear bool) []string {
	if code == "now" || code == "today" {
		code = time.Now().Format("2006-01-02")
	}
	set, err := b.GetSet(strings.ToUpper(code))
	if err == nil {
		code = set.ReleaseDate
	}
	if wholeYear {
		code, _, _ = strings.Cut(code, "-")
	}
	first, err := parseDate(code)
	if err != nil {
		return []string{""}
	}
	last := first
	switch strings.Count(code, "-") {
	case 0:
		last = first.AddDate(1, 0, -1)
	case 1:
		last = first.AddDate(0, 1, -1)
	}
	return []string{first.Format("2006-01-02"), last.Format("2006-01-02")}
}

func parseDate(code string) (time.Time, error) {
	date, err := time.Parse("2006-01-02", code)
	if err != nil {
		date, err = time.Parse("2006-01", code)
		if err != nil {
			return time.Parse("2006", code)
		}
	}
	return date, nil
}

var colorMap = map[string][]string{
	"c":           {},
	"colorless":   {},
	"white":       {"white"},
	"blue":        {"blue"},
	"black":       {"black"},
	"red":         {"red"},
	"green":       {"green"},
	"azorius":     {"white", "blue"},
	"dimir":       {"blue", "black"},
	"rakdos":      {"black", "red"},
	"gruul":       {"red", "green"},
	"selesnya":    {"green", "white"},
	"orzhov":      {"white", "black"},
	"izzet":       {"blue", "red"},
	"golgari":     {"black", "green"},
	"boros":       {"red", "white"},
	"simic":       {"green", "blue"},
	"bant":        {"green", "white", "blue"},
	"esper":       {"white", "blue", "black"},
	"grixis":      {"blue", "black", "red"},
	"jund":        {"black", "green", "red"},
	"naya":        {"red", "green", "white"},
	"abzan":       {"white", "black", "green"},
	"jeskai":      {"blue", "red", "white"},
	"sultai":      {"black", "green", "blue"},
	"mardu":       {"red", "white", "black"},
	"temur":       {"green", "blue", "red"},
	"lorehold":    {"red", "white"},
	"prismari":    {"blue", "red"},
	"quandrix":    {"green", "blue"},
	"silverquill": {"white", "black"},
	"witherbloom": {"black", "green"},
	"chaos":       {"black", "green", "red", "blue"},
	"aggression":  {"black", "green", "red", "white"},
	"altruism":    {"green", "red", "blue", "white"},
	"growth":      {"black", "green", "blue", "white"},
	"artifice":    {"black", "red", "blue", "white"},
	"m":           {"white", "blue", "black", "red", "green"},
	"multi":       {"white", "blue", "black", "red", "green"},
	"multicolor":  {"white", "blue", "black", "red", "green"},
}

// colorLetters are the letters a Magic query may write its colours as,
// "c:wu" for white and blue.
var colorLetters = map[string]string{
	"w": "white", "u": "blue", "b": "black", "r": "red", "g": "green",
}

func fixupColorNG(code string) []string {
	code = strings.ToLower(code)
	colors, found := colorMap[code]
	if found {
		return colors
	}
	_, found = colorValues[code]
	if found {
		return []string{code}
	}
	letters := strings.Split(code, "")
	for i, letter := range letters {
		if name, found := colorLetters[letter]; found {
			letters[i] = name
		}
	}
	return letters
}

// fixupColorName reads a colour the way every game but Magic publishes it,
// by name; only the colorless and multicolor words mean what they do in
// colorMap.
func fixupColorName(code string) []string {
	code = strings.ToLower(code)
	switch code {
	case "c", "colorless", "m", "multi", "multicolor":
		return colorMap[code]
	}
	return []string{code}
}

// fixupColors reads the colours a search names in its game's words, a
// comma-separated list as one set, so that c:w,u is c:wu. Beside others,
// colorless and multicolor stay words, which only a game printing them as a
// colour has cards of.
func fixupColors(game matcher.Game, code string) []string {
	var out []string
	words := strings.Split(code, ",")
	for _, word := range words {
		colors := fixupColorName(word)
		if game == matcher.GameMagic {
			colors = fixupColorNG(word)
		}
		if len(words) == 1 {
			return colors
		}
		if len(colors) == 0 || len(colors) == 5 {
			colors = []string{strings.ToLower(word)}
		}
		for _, color := range colors {
			if !slices.Contains(out, color) {
				out = append(out, color)
			}
		}
	}
	return out
}

// Validate UUIDs, convert them to mtgban format
func fixupIDs(b *matcher.Backend, code string) []string {
	fields := strings.Split(code, ",")
	for i, field := range fields {
		_, err := b.GetUUID(field)
		if err == nil {
			continue
		}
		// A "space:id" value names the id space to convert through - "tcg"
		// for short, anything else as the matcher spells it - which is what
		// reaches a space the spaceless walk must skip, like multiverse
		prefix, id, qualified := strings.Cut(field, ":")
		if qualified {
			space := matcher.IDSpace(prefix)
			if prefix == "tcg" {
				space = matcher.IDSpaceTCGplayer
			}
			uuid := b.ConvertID(space, id)
			if uuid != "" {
				fields[i] = uuid
			}
			continue
		}
		// XXX: id funcs report the first finish available
		uuid := externalUUID(b, field)
		if uuid != "" {
			fields[i] = uuid
			continue
		}
	}
	return fields
}

func sealedname2uuid(b *matcher.Backend, name string) string {
	name = strings.TrimSpace(strings.Trim(name, "\""))
	res, err := b.SearchSealedEquals(name)
	if err != nil {
		return ""
	}
	return res[0]
}

func cardobject2sources(co *matcher.CardObject) []string {
	var values []string
	if co.Sealed {
		values = co.SourceProducts["sealed"]
	} else if co.Etched {
		values = co.SourceProducts["etched"]
		// Due to how `card` is represented in mtg-sealed-content,
		// some etched cards get mapped to plain foil finish
		if values == nil {
			values = co.SourceProducts["foil"]
		}
	} else if co.Foil {
		values = co.SourceProducts["foil"]
	} else {
		values = co.SourceProducts["nonfoil"]
	}
	return values
}

func fixupPicks(b *matcher.Backend, code string) []string {
	co, err := b.GetUUID(code)
	if err != nil {
		co, err = b.GetUUID(sealedname2uuid(b, code))
		if err != nil {
			return []string{}
		}
	}
	if !co.Sealed {
		return []string{}
	}

	picks, err := sealed.ProductPicks(b, co.SetCode, co.UUID)
	if err != nil {
		return []string{}
	}

	return picks
}

// fixupContents resolves a contents:/variable: value to the sealed products
// it names. A comma-separated list of quoted names (mirroring
// fixupEditionNG) names more than one product, and every one of them is
// resolved and merged into the result.
func fixupContents(b *matcher.Backend, code string) []string {
	var uuids []string
	seen := map[string]bool{}
	for _, field := range suggest.SplitList(code) {
		field = strings.Trim(strings.TrimSpace(field), "\"")
		if field == "" {
			continue
		}
		for _, uuid := range resolveSealedProducts(b, field) {
			if seen[uuid] {
				continue
			}
			seen[uuid] = true
			uuids = append(uuids, uuid)
		}
	}
	return uuids
}

// resolveSealedProducts resolves one contents:/variable: term to sealed
// product uuids: the single product it names exactly, by id or by name, or -
// failing that - every product whose name contains it. That fallback is what
// lets a product-type word like "Scene Box" reach every product of that type
// across every set, rather than only the one exact listing.
func resolveSealedProducts(b *matcher.Backend, name string) []string {
	co, err := b.GetUUID(name)
	if err != nil {
		co, err = b.GetUUID(sealedname2uuid(b, name))
	}
	if err == nil && co.Sealed {
		return []string{co.UUID}
	}

	uuids, err := b.SearchSealedContains(name)
	if err != nil {
		return nil
	}
	return uuids
}

func fixupContainer(b *matcher.Backend, code string) []string {
	co, err := b.GetUUID(magic.CurrentID(b, code))
	if err != nil {
		results, err := b.SearchEquals(code)
		if err != nil {
			return []string{}
		}

		var sources []string
		for _, result := range results {
			co, err := b.GetUUID(result)
			if err != nil {
				continue
			}
			sources = append(sources, cardobject2sources(co)...)
		}
		return sources
	}

	return cardobject2sources(co)
}

func price4seller(p *prices, cardID, shorthand string) float64 {
	inv, err := p.sellerInventory(shorthand)
	if err != nil {
		return 0
	}
	entries, found := inv[cardID]
	if !found {
		return 0
	}
	return entries[0].Price
}

func price4vendor(p *prices, cardID, shorthand string) float64 {
	bl, err := p.vendorBuylist(shorthand)
	if err != nil {
		return 0
	}
	entries, found := bl[cardID]
	if !found {
		return 0
	}
	return entries[0].BuyPrice
}

var re *regexp.Regexp

// filterOperators are the characters a filter's operation is spelled with.
const filterOperators = ":<>="

// comparisonNames is what each comparison adds to the name of its filter.
var comparisonNames = map[string]string{
	">":  "_greater_than",
	">=": "_at_least",
	"<":  "_less_than",
	"<=": "_at_most",
}

// compared reports whether a value passes the comparison its filter's name
// ends with, order being how it sorts against the value the filter names.
func compared(name string, order int) bool {
	switch {
	case strings.HasSuffix(name, "_greater_than"):
		return order > 0
	case strings.HasSuffix(name, "_at_least"):
		return order >= 0
	case strings.HasSuffix(name, "_less_than"):
		return order < 0
	case strings.HasSuffix(name, "_at_most"):
		return order <= 0
	}
	panic(name + " comparison not found")
}

// compareCents orders two amounts to the hundredth, as the page prints them:
// a price converted from another currency carries more digits than it shows.
func compareCents(a, b float64) int {
	return cmp.Compare(math.Round(a*100), math.Round(b*100))
}

var (
	valueOperations = []string{":", "=", ">", ">=", "<", "<="}
	boundOperations = []string{">", ">=", "<", "<="}
)

var FilterOperations = map[string][]string{
	"format":    {":"},
	"legal":     {":"},
	"sm":        {":"},
	"skip":      {":"},
	"sort":      {":"},
	"edition":   {":"},
	"set":       {":"},
	"e":         {":"},
	"s":         {":"},
	"se":        {":"},
	"ee":        {":"},
	"number":    valueOperations,
	"cn":        valueOperations,
	"cns":       {":"},
	"cne":       {":"},
	"date":      valueOperations,
	"year":      valueOperations,
	"name":      {":"},
	"namee":     {":"},
	"r":         valueOperations,
	"t":         {":"},
	"f":         {":"},
	"c":         {":"},
	"color":     {":"},
	"unpack":    {":"},
	"contents":  {":"},
	"container": {":"},
	"decklist":  {":"},
	"variable":  {":"},
	"ci":        {":"},
	"identity":  {":"},
	"cond":      valueOperations,
	"condr":     valueOperations,
	"condb":     valueOperations,
	"grader":    {":"},
	"score":     valueOperations,
	"id":        {":"},
	"is":        {":"},
	"not":       {":"},
	"on":        {":"},
	"price":     boundOperations,
	"buy_price": boundOperations,
	"arb_price": boundOperations,
	"rev_price": boundOperations,
	"ratio":     boundOperations,
	"store":     {":"},
	"seller":    {":"},
	"vendor":    {":"},
	"region":    {":"},
	"quantity":  boundOperations,
	"qty":       boundOperations,
	"v":         boundOperations,
	"velocity":  boundOperations,
}

func init() {
	var regexpOptions string
	var opts []string

	for key := range FilterOperations {
		opts = append(opts, key)
	}
	// Sort keys by shorter and alphabetical (since they may be the more common)
	sort.Slice(opts, func(i, j int) bool {
		if len(opts[i]) == len(opts[j]) {
			return opts[i] < opts[j]
		}
		return len(opts[i]) < len(opts[j])
	})

	// The value is either a run of non-space characters, or one quoted
	// string followed by zero or more comma-joined quoted strings - so a
	// multi-word value can be comma-listed ("A B","C D") without the space
	// inside each one closing the match early. No space around the comma
	// itself, matching every other multi-value key already parsed this way.
	// A price filter's multiplier may follow the closing quote.
	regexpOptions = fmt.Sprintf(`-?(%s|%s)(?:[<>]=?|[:=])("([^"]+)"(,"([^"]+)")*(?:\*\S+)?|\S+)`, strings.Join(opts, "|"), strings.ToUpper(strings.Join(opts, "|")))

	re = regexp.MustCompile(regexpOptions)
}

// fixupFormatNG normalizes a comma-separated list of format names to the
// lowercase keys used in a card's legalities map, mapping a couple of aliases.
func fixupFormatNG(code string) []string {
	var out []string
	for _, format := range strings.Split(strings.ToLower(code), ",") {
		format = strings.TrimSpace(format)
		switch format {
		case "":
			continue
		case "edh":
			format = "commander"
		case "pdh":
			format = "paupercommander"
		}
		out = append(out, format)
	}
	return out
}

// isNotDigit reports whether a rune is anything but an ASCII digit. It is
// what tells a collector number that names one printing - 17a, 107†, 074a,
// C16-177 - from one that names the family a set files under it.
func isNotDigit(r rune) bool {
	return r < '0' || r > '9'
}

// namesASetCode reports whether a token is a set code. It is what tells
// "neo 10e", two set codes and so a name search, from "neo 234", which
// names a printing.
//
// A code ending in "a" does not count: 30A is both a set code and the
// shape a collector number with a letter suffix takes, and as the second
// token of a two-token query it reads as the number. This is the rule
// ExtractNumberAny applied on its own behalf until go-mtgban v0.8.4 made
// it read its argument and nothing else; it moves here unchanged so the
// queries that worked keep working.
func namesASetCode(b *matcher.Backend, token string) bool {
	if strings.HasSuffix(strings.ToLower(token), "a") {
		return false
	}
	_, err := b.GetSet(token)
	return err == nil
}

// splitPrintedNumber reads a word written the way Yu-Gi-Oh prints a card's
// number, set code and ordinal joined by a dash with an optional region code
// before the ordinal, into its set code and ordinal: "info-067" and
// "info-en067" both give "info 067". A word of any other shape is not one.
func splitPrintedNumber(b *matcher.Backend, token string) ([]string, bool) {
	code, number, found := strings.Cut(token, "-")
	if !found || number == "" {
		return nil, false
	}
	region := strings.IndexFunc(number, func(r rune) bool { return !isLetter(r) })
	if region < 0 || region > 2 || strings.ContainsFunc(number[region:], isNotDigit) {
		return nil, false
	}
	_, err := b.GetSet(code)
	if err != nil {
		return nil, false
	}
	return []string{code, number[region:]}, true
}

// numberValue is how a word typed as a collector number is asked for: the
// number filter, "number", "number_strict" or "number_total", and the value
// it is given. Both are "" when the word is no number.
//
// A number saying more than a plain one is asked for exactly as typed,
// against the number the catalog writes. A spelling no card carries reaches
// nothing, which is what it should say. What is left after ExtractNumberAny
// decides which of the two it is, and the word as typed is what gets asked
// for. So "#234" is the plain number it means, the extraction having taken
// the # off, while "#17a" is asked for whole and is no card's number - as
// against 17a, which is one's. A number given with its set total is asked
// for with it.
func numberValue(b *matcher.Backend, numbers *numbersSnapshot, token string) (opt, value string) {
	number := matcher.ExtractNumberAny(token)
	if (number == "" && !numbers.typesSetTotal(token)) || namesASetCode(b, token) {
		return "", ""
	}
	switch {
	case numbers.typesSetTotal(token):
		return "number_total", token
	case strings.ContainsFunc(number, isNotDigit):
		return "number_strict", token
	}
	return "number", number
}

// numberTerm is the cn: or cns: term numberValue's reading of a word is
// typed as, or "" when the word is no number.
func numberTerm(b *matcher.Backend, numbers *numbersSnapshot, token string) string {
	opt, value := numberValue(b, numbers, token)
	switch opt {
	case "":
		return ""
	case "number_strict":
		return "cns:" + value
	}
	return "cn:" + value
}

// bareNumberFilters reads a query that is a collector number and nothing
// else, "123", "#123" or "17a", as numberValue reads it, when a card carries
// that number. A card's own name, Yu-Gi-Oh's "7", stays a name, and a number
// no card carries is left to the id and name readings, so a TCGplayer
// product id reaches its product. Without a numbers snapshot it reads
// nothing.
func bareNumberFilters(b *matcher.Backend, numbers *numbersSnapshot, query string) []FilterElem {
	tokens := strings.Fields(query)
	if len(tokens) != 1 || typesSetTotal(tokens[0]) {
		return nil
	}
	token := tokens[0]
	filters := carriedNumberFilters(b, numbers, token)
	if filters == nil {
		return nil
	}
	_, err := b.SearchEquals(token)
	if err == nil {
		return nil
	}
	return filters
}

// trailingNumberFilters reads a card's name followed by a collector number,
// "command tower 7029", as the name with that number, when the whole query
// finds no card the way its game searches names and a card carries the
// number. It returns the name and the number's filter, or the query
// untouched and nil.
func trailingNumberFilters(b *matcher.Backend, numbers *numbersSnapshot, query string) (string, []FilterElem) {
	tokens := strings.Fields(query)
	if len(tokens) < 2 {
		return query, nil
	}
	filters := carriedNumberFilters(b, numbers, tokens[len(tokens)-1])
	if filters == nil {
		return query, nil
	}
	name := strings.Join(tokens[:len(tokens)-1], " ")
	_, err := b.SearchEquals(name)
	if err != nil {
		return query, nil
	}
	// Magic searches a name by prefix and other games by substring, so
	// "pyromancy 10" (Pyromancy 101) and Yu-Gi-Oh's "skyscraper 2"
	// (Skyscraper 2 - Hero City) stay names. b.Game is the deployment's
	// game, the one that picks the "any" mode in parseSearchOptionsNG.
	if b.Game == matcher.GameMagic {
		_, err = b.SearchHasPrefix(query)
	} else {
		_, err = b.SearchContains(query)
	}
	if err == nil {
		return query, nil
	}
	return name, filters
}

// carriedNumberFilters is the cn: or cns: filter for a word spelled as a
// collector number, as numberValue reads it, when a card carries that
// number. Without a numbers snapshot it reads nothing.
func carriedNumberFilters(b *matcher.Backend, numbers *numbersSnapshot, token string) []FilterElem {
	if numbers == nil || !writtenAsNumber(token) {
		return nil
	}
	opt, value := numberValue(b, numbers, token)
	if opt != "number" && opt != "number_strict" {
		return nil
	}
	// A plain number here is digits alone, which the loose index holds;
	// numberSeedUUIDs reads strict too, for a cn: given letters.
	bucket := numbers.loose
	if opt == "number_strict" {
		bucket = numbers.strict
	}
	filter := FilterElem{Name: opt, Values: fixupNumberNG(b, value, opt)}
	for _, value := range filter.Values {
		if len(bucket[value]) != 0 {
			return []FilterElem{filter}
		}
	}
	return nil
}

// writtenAsNumber reports whether a word is spelled the way a collector
// number is: digits, after a # if any, then at most a few marks or letters,
// "123", "#17a", "107★". An id that starts with a digit is not one.
func writtenAsNumber(token string) bool {
	token = strings.TrimPrefix(token, "#")
	rest := strings.TrimLeft(token, "0123456789")
	return len(rest) < len(token) && !strings.ContainsFunc(rest, unicode.IsDigit) &&
		utf8.RuneCountInString(rest) <= 3
}

// setPrintsNumber reports whether a card of the set carries number exactly,
// compared the way cns: compares it.
func setPrintsNumber(b *matcher.Backend, code, number string) bool {
	set, err := b.GetSet(code)
	if err != nil {
		return false
	}
	number = strings.ToLower(number)
	return slices.ContainsFunc(set.Cards, func(card matcher.Card) bool {
		return strings.ToLower(card.Number) == number
	})
}

func isLetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

// parseSearchQuery reads a query a reader typed into a SearchConfig, with the
// datastore's numbers snapshot at hand: a number searched alone is the
// collector number a card carries.
func parseSearchQuery(ds *datastore, p *prices, query string, blocklistRetail, blocklistBuylist []string, miscSearchOpts []string) SearchConfig {
	budget := maxPools
	return parseSearchOptionsDepth(ds.backend, p, ds.numbers, false, query, blocklistRetail, blocklistBuylist, miscSearchOpts, 0, &budget)
}

// parseSearchOptionsNG reads a query into a SearchConfig without the numbers
// snapshot, so a number searched alone is an id or a name, never a collector
// number. The outer query is depth zero; parseSearchOptionsDepth counts the
// in: pools nested in it.
func parseSearchOptionsNG(b *matcher.Backend, p *prices, query string, blocklistRetail, blocklistBuylist []string, miscSearchOpts []string) SearchConfig {
	budget := maxPools
	return parseSearchOptionsDepth(b, p, nil, false, query, blocklistRetail, blocklistBuylist, miscSearchOpts, 0, &budget)
}

// maxPoolDepth is how deep in: pools nest. A pool found at depth
// maxPoolDepth is read as words, the way a set filter naming no set is.
const maxPoolDepth = 3

// maxPools is how many in: pools one query may carry across every depth;
// the rest are read as words the way a pool past maxPoolDepth is.
const maxPools = 8

// stripMarks removes a typed sentinel, so only the scanner's own marks
// reach restoreProtected and the pool loop.
var stripMarks = strings.NewReplacer(protectedMark, "", poolMark, "")

// comparesNothing reports whether a token compares with no value, "cn>=",
// which leaves it words.
func comparesNothing(field string) bool {
	index := strings.IndexAny(field, filterOperators)
	return index != -1 && (field[index:] == ">=" || field[index:] == "<=")
}

// splitFilterToken reads one token the filter regexp matched.
// ok is false when the token has no operator or the operator does not take the operation.
func splitFilterToken(field string) (option, operation, code string, negate, ok bool) {
	index := strings.IndexAny(field, filterOperators)
	// Safety check
	if index == -1 {
		return "", "", "", false, false
	}

	option = strings.ToLower(field[:index])
	operation = string(field[index])
	code = field[index+1:]
	if operation == "<" || operation == ">" {
		rest, orEqual := strings.CutPrefix(code, "=")
		if orEqual {
			operation, code = operation+"=", rest
		}
	}

	if strings.HasPrefix(option, "-") {
		option = strings.TrimPrefix(option, "-")
		negate = true
	}

	// Check the operation is allowed on the given option
	if !slices.Contains(FilterOperations[option], operation) {
		return "", "", "", false, false
	}
	if operation == "=" && slices.Contains(FilterOperations[option], ":") {
		operation = ":"
	}
	return option, operation, code, negate, true
}

// parseSearchOptionsDepth reads a query with the numbers snapshot given;
// with bareIDs a number searched alone stays an id or a name's words even
// so, while a number after a name is still a collector number.
func parseSearchOptionsDepth(b *matcher.Backend, p *prices, numbers *numbersSnapshot, bareIDs bool, query string, blocklistRetail, blocklistBuylist []string, miscSearchOpts []string, depth int, budget *int) (config SearchConfig) {
	alone := numbers
	if bareIDs {
		alone = nil
	}
	query = stripMarks.Replace(query)
	rawQuery := query
	var filters []FilterElem
	var filterStores []FilterStoreElem
	var filterPrices []*FilterPriceElem
	var filterEntries []FilterEntryElem
	var filterPost []FilterPostElem

	// Apply blocklists as if they were options, need to pass them through
	// the fixup due to upper/lower casing
	// This needs to be the first element for performance and for supporting
	// hashing searches
	if blocklistRetail != nil {
		filterStores = append(filterStores, FilterStoreElem{
			Name:          "seller",
			Negate:        true,
			Values:        fixupStoreCodeNG(p, strings.Join(blocklistRetail, ",")),
			OnlyForSeller: true,
		})
	}
	if blocklistBuylist != nil {
		filterStores = append(filterStores, FilterStoreElem{
			Name:          "vendor",
			Negate:        true,
			Values:        fixupStoreCodeNG(p, strings.Join(blocklistBuylist, ",")),
			OnlyForVendor: true,
		})
	}

	// Support our UUID style when there are no options to parse. A number
	// a card carries is that collector number, though it can be a TCGplayer
	// product id too; id: asks for the id.
	noOptions := !strings.Contains(query, ":") && !strings.Contains(query, "|")
	if noOptions && bareNumberFilters(b, alone, query) == nil {
		// XXX should use the idlookup filter
		uuids := fixupIDs(b, query)
		for _, uuid := range uuids {
			co, err := b.GetUUID(uuid)
			if err != nil {
				continue
			}

			// Save the last name found
			config.CleanQuery = co.Name
			// Rebuild the full query for this card
			config.FullQuery = genQuery(co)

			// Set the special search mode and its data source
			config.SearchMode = "hashing"
			config.UUIDs = append(config.UUIDs, uuid)
		}

		// Early return if hash was found
		if config.SearchMode != "" {
			// When multiple fields are requested it's impossible to rebuild
			// the query, so just ignore it
			if len(config.UUIDs) != 1 {
				config.CleanQuery = ""
				config.FullQuery = ""
			}
			config.StoreFilters = filterStores
			return
		}
	}

	// Clean any special characters from the main query, handle it later.
	// An empty query has no last character and nothing below to parse out of
	// it, but it still carries the blocklists gathered above: the search page
	// reaches here with one whenever the pinned bar is doing the searching,
	// and so does an export url with no name in it (/search/export/retail/.csv).
	var lastChar string
	if query != "" {
		switch query[len(query)-1] {
		case '&', '*', '~', '`':
			lastChar = query[len(query)-1:]
			query = strings.TrimRight(query, "&*~`")
		}
	}

	// in: terms and quoted free text come out first: the filter regexp has
	// no nested region, so a subquery's filters would read as this query's
	// and a key inside a quoted name as a filter.
	pools, protected, rest := splitQuery(query)
	query = rest

	// Iterate over the various possible filters. A set filter no edition
	// answers to is dropped first, so the words it is made of stay in the
	// query and are read as part of the name - see setFilterNamesNothing. So
	// is a comparison with no value. One whose key does not take its operator,
	// "price:10" or "s=NEO", is taken out and filters nothing.
	fields := slices.DeleteFunc(re.FindAllString(query, -1), func(field string) bool {
		return setFilterNamesNothing(b, field) || comparesNothing(field)
	})
	config.AppliedFilters = fields
	for _, field := range fields {
		query = strings.Replace(query, field, "", 1)

		option, operation, code, negate, ok := splitFilterToken(field)
		if !ok {
			continue
		}

		switch option {
		// Options that modify the search engine
		case "sm":
			config.SearchMode = strings.ToLower(code)
			// Scryfall is a Magic service, and what it returns is keyed by
			// Scryfall ids that only a Magic datastore resolves, so anywhere
			// else the mode spends a paginated network round trip to map
			// every hit to nothing. Drop it and let the game's own default
			// take the query, the way an unrecognised mode is already
			// dropped by the search itself.
			if config.SearchMode == "scryfall" && b.Game != DefaultGame {
				config.SearchMode = ""
			}
		case "skip":
			for _, skipped := range strings.Split(strings.ToLower(code), ",") {
				switch skipped {
				case "retail":
					config.SkipRetail = true
				case "buylist":
					config.SkipBuylist = true
				case "empty", "emptyretail", "emptybuylist":
					filterPost = append(filterPost, FilterPostElem{
						Name:          "empty",
						OnlyForSeller: skipped == "emptyretail",
						OnlyForVendor: skipped == "emptybuylist",
					})
				case "index", "indexretail", "indexbuylist":
					filterStores = append(filterStores, FilterStoreElem{
						Name:          "index",
						Negate:        negate,
						OnlyForSeller: skipped == "indexretail",
						OnlyForVendor: skipped == "indexbuylist",
					})
				}
			}
		case "sort":
			code = strings.ToLower(code)
			switch code {
			case "chrono", "hybrid", "alpha", "number", "retail", "buylist", "velocity":
				config.SortMode = code
				config.SortReverse = negate
			}

		// This option loads a specific set of uuids from a deck list, which is similar
		// to "unpack", but with the difference that identical ids are not skipped
		case "decklist":
			uuids := fixupContents(b, code)
			if len(uuids) < 1 {
				continue
			}
			// Retrieve the data to search from the first uuid
			co, err := b.GetUUID(uuids[0])
			if err != nil {
				continue
			}
			// Only what the product always holds, which is one of three
			// readings the page can switch between
			if !negate {
				config.ContentsProduct = co.UUID
				config.ContentsMode = ContentsFixed
			}
			// Retrieve decklist
			uuids, err = sealed.ProductDecklist(b, co.SetCode, co.UUID)
			// Assign data so that on error the entire db is returned
			config.UUIDs = uuids
			config.SearchMode = "hashing"
			// Check error
			if err != nil {
				continue
			}

		// Options that modify the card searches
		case "name":
			filters = append(filters, FilterElem{
				Name:   "name",
				Negate: negate,
				// No fixup because names will be normalized
				Values: []string{code},
			})
		case "namee":
			pattern := fixupPatternNG(code)
			re, _ := regexp.Compile(pattern)
			filters = append(filters, FilterElem{
				Name:   "name_regexp",
				Negate: negate,
				Values: []string{pattern},
				Regexp: re,
			})
		case "s", "set", "edition", "e":
			filters = append(filters, FilterElem{
				Name:   "edition",
				Negate: negate,
				Values: fixupEditionNG(b, code),
			})
		case "se", "ee":
			pattern := fixupPatternNG(code)
			re, _ := regexp.Compile(pattern)
			filters = append(filters, FilterElem{
				Name:   "edition_regexp",
				Negate: negate,
				Values: []string{pattern},
				Regexp: re,
			})
		case "cn", "cns", "number":
			opt := "number"
			if option == "cns" {
				opt = "number_strict"
			}
			if operation != ":" {
				opt = "number" + comparisonNames[operation]
			}

			var applyToSets []string
			var subfilters []FilterElem
			if strings.Contains(code, ":") {
				codes := strings.Split(code, ":")
				applyToSets = fixupEditionNG(b, codes[0])
				code = codes[1]
			}
			if strings.Contains(code, "-") {
				codes := strings.Split(code, "-")
				// Treat as a range only when both ends are plain numbers in
				// ascending order, so that dashed collector numbers (PLST's
				// "SET-123" or year-prefixed promos like "2002-1") keep
				// matching literally
				first, errFirst := strconv.Atoi(codes[0])
				second, errSecond := strconv.Atoi(codes[1])
				if errFirst == nil && errSecond == nil && first < second {
					code = codes[0]
					opt = "number_at_least"
					subfilters = append(subfilters, FilterElem{
						Name:    opt,
						Values:  fixupNumberNG(b, code, opt),
						ApplyTo: applyToSets,
					})
					// Reset options to reuse the filter addition below
					code = codes[1]
					opt = "number_at_most"
				}
			}

			// "222/236" names the number and the set total the card's face
			// prints beside it, which is how a game with no set code on
			// its cards tells one 222 from another.
			if opt == "number" && slices.ContainsFunc(strings.Split(code, ","), namesSetTotal) {
				opt = "number_total"
			}

			values := fixupNumberNG(b, code, opt)
			if opt == "number_total" {
				values = fixupNumberTotal(b, code)
			}
			filters = append(filters, FilterElem{
				Name:       opt,
				Negate:     negate,
				Values:     values,
				Subfilters: subfilters,
				ApplyTo:    applyToSets,
			})
		case "cne":
			pattern := fixupPatternNG(code)
			re, _ := regexp.Compile(pattern)
			filters = append(filters, FilterElem{
				Name:   "number_regexp",
				Negate: negate,
				Values: []string{pattern},
				Regexp: re,
			})
		case "r":
			values := fixupRarityNG(b, code)
			if operation != ":" {
				values = rarityBound(b, values, operation[0] == '>')
			}
			filters = append(filters, FilterElem{
				Name:   "rarity" + comparisonNames[operation],
				Negate: negate,
				Values: values,
			})
		case "f":
			filters = append(filters, FilterElem{
				Name:   "finish",
				Negate: negate,
				Values: fixupFinishNG(code),
			})
		case "t":
			filters = append(filters, FilterElem{
				Name:   "type",
				Negate: negate,
				Values: fixupTypeNG(code),
			})
		case "is", "not":
			if option == "not" {
				negate = !negate
			}
			// It reads the slabs' sales, which only some readers may see.
			if strings.EqualFold(code, "lastsold") {
				filters = append(filters, FilterElem{Name: lockedLastSold, Negate: negate})
				continue
			}
			values := strings.Split(strings.ToLower(code), ",")
			// is:graded is the Graded page's search, of graded stores alone,
			// and not:graded leaves them out; the last one asked wins, and no
			// card property answers either.
			if slices.Contains(values, "graded") {
				if negate {
					config.SkipGraded = true
					config.GradedOnly = false
				} else {
					gradedSearch(&config)
				}
				values = slices.DeleteFunc(values, func(value string) bool { return value == "graded" })
				if len(values) == 0 {
					continue
				}
			}
			filters = append(filters, FilterElem{
				Name:   "is",
				Negate: negate,
				Values: values,
			})
		case "on":
			filters = append(filters, FilterElem{
				Name:   "on",
				Negate: negate,
				Values: fixupOnNG(code),
			})
		case "format", "legal":
			filters = append(filters, FilterElem{
				Name:   "format",
				Negate: negate,
				Values: fixupFormatNG(code),
			})
		case "date", "year":
			filters = append(filters, FilterElem{
				Name:   "date" + comparisonNames[operation],
				Negate: negate,
				Values: fixupDateNG(b, code, option == "year"),
			})
		case "c", "color", "ci", "identity":
			opt := "color"
			if option == "ci" || option == "identity" {
				opt = "color_identity"
			}
			filters = append(filters, FilterElem{
				Name:   opt,
				Negate: negate,
				Values: fixupColors(b.Game, code),
			})
		case "id":
			filters = append(filters, FilterElem{
				Name:   "idlookup",
				Negate: negate,
				Values: fixupIDs(b, code),
			})
		case "unpack":
			filters = append(filters, FilterElem{
				Name:   "idlookup",
				Negate: negate,
				Values: fixupPicks(b, code),
			})
		case "contents":
			config.SearchMode = "mixed"
			uuids := fixupContents(b, code)
			// Everything the product can hold. Remembered so the page can
			// offer the other two readings; a negated query asks for none of
			// them.
			if len(uuids) == 1 && !negate {
				config.ContentsProduct = uuids[0]
				config.ContentsMode = ContentsAll
			}
			filters = append(filters, FilterElem{
				Name:   "contents",
				Negate: negate,
				Values: uuids,
			})
		// What the product can hold minus what it always holds: the same
		// filter as contents, with the guaranteed cards taken back out. No
		// list is built for it - the two filters compose, and the second one
		// is the decklist the case above searches for on its own.
		case "variable":
			config.SearchMode = "mixed"
			uuids := fixupContents(b, code)
			// Everything the product can hold goes in first, whatever comes
			// of the rest: a product with nothing guaranteed has nothing to
			// take back out, so all of its contents are variable, and a name
			// that names no product matches nothing, as contents: has it. A
			// case that left no filter behind was answered with the whole
			// datastore.
			filters = append(filters, FilterElem{
				Name:   "contents",
				Negate: negate,
				Values: uuids,
			})
			if len(uuids) < 1 {
				continue
			}
			// The switch between readings names one product; more than one
			// leaves it unset, the same rule contents: follows just above.
			if len(uuids) == 1 && !negate {
				if co, err := b.GetUUID(uuids[0]); err == nil {
					config.ContentsProduct = co.UUID
					config.ContentsMode = ContentsVariable
				}
			}
			// Every named product's own guaranteed cards come back out, not
			// only the first's - a second product named alongside it still
			// means what it does not guarantee, not everything it holds.
			var picks []string
			for _, uuid := range uuids {
				co, err := b.GetUUID(uuid)
				if err != nil {
					continue
				}
				deck, err := sealed.ProductDecklist(b, co.SetCode, co.UUID)
				if err != nil {
					continue
				}
				picks = append(picks, deck...)
			}
			filters = append(filters, FilterElem{
				Name:   "idlookup",
				Negate: !negate,
				Values: picks,
			})
		case "container":
			// Without this, a standalone container: query left CleanQuery
			// empty and SearchMode unset, so searchAndFilter fell to its
			// default card-name search - which never seeds a sealed
			// product as a candidate at all, regardless of what the
			// idlookup filter below asks for. mixed is what contents: and
			// variable: already use for the same reason: it unions cards
			// and sealed products into the candidate pool the filter then
			// narrows down.
			config.SearchMode = "mixed"
			filters = append(filters, FilterElem{
				Name:   "idlookup",
				Negate: negate,
				Values: fixupContainer(b, code),
			})

		// Options that modify the searched scrapers
		case "store", "seller", "vendor":
			subCodes := strings.Split(code, ":")
			subOpt := "any"
			if len(subCodes) > 1 {
				code = subCodes[1]
				subOpt = "empty"
			}

			stores := fixupStoreCodeNG(p, code)

			// If this option is negated, we assume that users just want to hide a store
			// ingoring the values-if-present function
			if negate {
				filterPost = append(filterPost, FilterPostElem{
					Name:          "empty",
					OnlyForSeller: option == "seller",
					OnlyForVendor: option == "vendor",
				})
			} else {
				filterPost = append(filterPost, FilterPostElem{
					Name:          subOpt,
					Values:        stores,
					OnlyForSeller: option == "seller",
					OnlyForVendor: option == "vendor",
				})
			}
			if subOpt == "empty" || negate {
				// We want to leave the index scrapers be with this filter
				includeIndex := !negate

				filterStores = append(filterStores, FilterStoreElem{
					Name:          option,
					Negate:        negate,
					Values:        stores,
					IncludeIndex:  includeIndex,
					OnlyForSeller: option == "seller",
					OnlyForVendor: option == "vendor",
				})
			}

		case "region":
			filterStores = append(filterStores, FilterStoreElem{
				Name:   option,
				Negate: negate,
				Values: strings.Split(strings.ToLower(code), ","),
			})
			// Filter away any empty result
			filterPost = append(filterPost, FilterPostElem{
				Name: "empty",
			})

		// Pricing Options
		case "quantity", "qty":
			// Copies are whole, so a quantity is too.
			limit, err := strconv.Atoi(code)
			if err != nil {
				continue
			}
			filterEntries = append(filterEntries, FilterEntryElem{
				Name:      "qty" + comparisonNames[operation],
				Negate:    negate,
				ValuesInt: []int{limit},
			})

			// Remove any empty entry if no results
			filterPost = append(filterPost, FilterPostElem{
				Name: "empty",
			})

		case "cond", "condr", "condb":
			filterEntries = append(filterEntries, FilterEntryElem{
				Name:          "condition" + comparisonNames[operation],
				Negate:        negate,
				Values:        strings.Split(strings.ToUpper(code), ","),
				OnlyForSeller: option == "condr",
				OnlyForVendor: option == "condb",
			})
		case "grader", "score":
			filter := FilterEntryElem{
				Name:   option + comparisonNames[operation],
				Negate: negate,
			}
			if option == "grader" {
				filter.Values = strings.Split(code, ",")
			} else {
				filter.ValuesFloat64 = parseScores(code)
				if filter.ValuesFloat64 == nil {
					continue
				}
			}
			filterEntries = append(filterEntries, filter)

			// Only a slab has either, so asking for one is asking for the
			// Graded page, as is:graded does.
			if !negate {
				gradedSearch(&config)
			}
		case "ratio":
			limit, err := strconv.ParseFloat(code, 64)
			if err != nil || math.IsNaN(limit) || math.IsInf(limit, 0) {
				continue
			}
			filterEntries = append(filterEntries, FilterEntryElem{
				Name:          "ratio" + comparisonNames[operation],
				Negate:        negate,
				ValuesFloat64: []float64{limit},
				OnlyForVendor: true,
			})

			// Remove any empty entry if no results
			filterPost = append(filterPost, FilterPostElem{
				Name:          "empty",
				OnlyForVendor: true,
			})
		case "v", "velocity":
			limit, err := strconv.ParseFloat(code, 64)
			if err != nil || math.IsNaN(limit) || math.IsInf(limit, 0) {
				continue
			}
			filters = append(filters, FilterElem{
				Name:   "locked_velocity" + comparisonNames[operation],
				Negate: negate,
				Values: []string{code},
				Value:  limit,
			})
		case "price", "buy_price", "arb_price", "rev_price":
			var isSeller, isVendor bool
			var price4store func(*prices, string, string) float64
			// Each of these entries applies to either retail or buylist
			// and needs different price sources for comparisons
			switch option {
			case "price":
				isSeller = true
				price4store = price4seller
			case "buy_price":
				isVendor = true
				price4store = price4vendor
			case "arb_price":
				isSeller = true
				price4store = price4vendor
			case "rev_price":
				isVendor = true
				price4store = price4seller
			}

			filterPost = append(filterPost, FilterPostElem{
				Name:          "empty",
				OnlyForSeller: isSeller,
				OnlyForVendor: isVendor,
			})

			filter := &FilterPriceElem{
				Name:          option + comparisonNames[operation],
				Negate:        negate,
				OnlyForSeller: isSeller,
				OnlyForVendor: isVendor,
				Price4Store:   price4store,
			}

			// If code is a price, just keep it, otherwise parse stores later
			// (because this needs to know which card to compare against)
			price, err := strconv.ParseFloat(code, 64)
			if err == nil {
				filter.Value = price
			} else {
				code, filter.Multiplier = cutMultiplier(code)
				filter.Stores = fixupStoreCodeNG(p, code)
			}
			filterPrices = append(filterPrices, filter)
		}
	}

	// Leave as much as possible intact and ignore what was parsed
	if config.SearchMode == "scryfall" {
		query = strings.Replace(rawQuery, "sm:scryfall", "", -1)
		config.FullQuery = rawQuery
		filters = nil
	}

	// Check if we can apply a finish filter through the custom syntax
	// or restore the original regexp if it's the last element
	if lastChar != "" {
		lastElementIsRegexp := len(filters) > 0 && strings.HasSuffix(filters[len(filters)-1].Name, "regexp")
		if lastElementIsRegexp && len(filters[len(filters)-1].Values) > 0 {
			filters[len(filters)-1].Values[0] += lastChar
		} else {
			var finish string
			switch lastChar {
			case "&":
				finish = "nonfoil"
				config.FinishSuffix = "nonfoil"
			case "*":
				finish = "foil"
				config.FinishSuffix = "foil"
			case "~":
				finish = "etched"
				config.FinishSuffix = "etched"
			case "`":
				finish = "foil"
				config.FinishSuffix = "altfoil"

				filters = append(filters, FilterElem{
					Name:   "is",
					Values: []string{"altfoil"},
				})
			}
			filters = append(filters, FilterElem{
				Name:   "finish",
				Values: []string{finish},
			})
		}
	}

	// A pool is the members of a search of its own, parsed here and resolved
	// by the search. A bare value is a set when one answers to it, else a
	// product's contents. A scryfall search keeps no filter, pools included.
	// A term given nothing vanishes; one past the depth or the budget goes
	// back into the query as the words it is made of, the way a set filter
	// naming no set stays.
	emptyPool := false
	for _, pool := range pools {
		if pool.Value == "" {
			query = strings.Replace(query, poolMark, " ", 1)
			emptyPool = true
			continue
		}
		if depth >= maxPoolDepth || *budget == 0 || config.SearchMode == "scryfall" {
			query = strings.Replace(query, poolMark, pool.Raw, 1)
			continue
		}
		query = strings.Replace(query, poolMark, " ", 1)
		config.AppliedFilters = append(config.AppliedFilters, pool.Raw)
		*budget--
		sub := pool.Value
		if !pool.Paren {
			if _, err := b.GetSet(pool.Value); err == nil {
				sub = "s:" + pool.Value
			} else {
				sub = `contents:"` + pool.Value + `"`
			}
		}
		subConfig := parseSearchOptionsDepth(b, p, numbers, bareIDs, sub, nil, nil, nil, depth+1, budget)
		filters = append(filters, FilterElem{
			Name:   "pool",
			Negate: pool.Negate,
			Pool:   &subConfig,
		})
	}

	// Support Scryfall bot syntax only when the search mode is not set
	if config.SearchMode == "" && strings.Contains(query, "|") {
		config.Syntax = append(config.Syntax, "scryfall_bot")
		elements := strings.Split(query, "|")
		query = elements[0]
		extraQuery := strings.TrimSpace(elements[0])
		if len(elements) > 1 {
			extraQuery += " s:" + strings.TrimSpace(elements[1])
		}
		if len(elements) > 2 {
			extraQuery += " cn:" + strings.TrimSpace(elements[2])
		}
		if len(elements) > 3 {
			extraQuery += " f:" + strings.TrimSpace(elements[3])
		}
		if len(elements) > 4 {
			extraQuery += " cond:" + strings.TrimSpace(elements[4])
		}
		extraConfig := parseSearchOptionsNG(b, p, extraQuery, nil, nil, miscSearchOpts)
		filters = append(filters, extraConfig.CardFilters...)
	}

	// Rewrite bare "<set code> <number>" queries, eg "neo 234" or
	// "plst c16-177", either way round, to the equivalent s:CODE cn:NUMBER filters - cns:
	// where the number is spelled with more than digits.
	// ExtractNumberAny doubles as validator and normalizer: it strips
	// leading # and zeroes, keeps dashed and starred numbers whole, and
	// rejects ordinals and months. It rejected set-code-shaped tokens
	// too, until go-mtgban v0.8.4 made it pure - namesASetCode asks that
	// question here now, of the datastore this process holds.
	// The shorthand is meaningful only for singles: sealed products have
	// no collector numbers, and the sealed handler assigns its SearchMode
	// after this parse, so such queries cannot be told apart here
	if config.SearchMode == "" {
		tokens := strings.Fields(query)
		if len(tokens) == 1 {
			split, printed := splitPrintedNumber(b, tokens[0])
			// A word a card of its set carries is that number exactly
			// (LOB-E027 is not LOB-027); one none carries, like info-067,
			// is set and ordinal. Built rather than parsed as cns:, which
			// reads 1-10 as a range.
			if printed && setPrintsNumber(b, split[0], tokens[0]) {
				filters = append(filters, FilterElem{
					Name:   "edition",
					Values: fixupEditionNG(b, split[0]),
				}, FilterElem{
					Name:   "number_strict",
					Values: fixupNumberNG(b, tokens[0], "number_strict"),
				})
				config.NumberTerms = tokens[0]
				config.Syntax = append(config.Syntax, "set_number")
				query = ""
				tokens = nil
			} else if printed {
				tokens = split
			}
		}
		if len(tokens) == 1 {
			numbered := bareNumberFilters(b, alone, tokens[0])
			if numbered != nil {
				filters = append(filters, numbered...)
				config.NumberTerms = numberTerm(b, numbers, tokens[0])
				config.Syntax = append(config.Syntax, "bare_number")
				query = ""
			}
		}
		if len(tokens) == 2 {
			// "234 neo" is "neo 234" typed the other way round, unless the
			// first word is a set code too.
			code, number := tokens[0], tokens[1]
			_, err := b.GetSet(code)
			if err != nil {
				code, number = number, code
			}
			term := numberTerm(b, numbers, number)
			if term != "" {
				set, err := b.GetSet(code)
				if err == nil {
					terms := "s:" + set.Code + " " + term
					extraConfig := parseSearchOptionsNG(b, p, terms, nil, nil, nil)
					// A code that is a card's name too, Pokemon's MEW, is the
					// name when the set prints no such number.
					_, err = b.SearchEquals(code)
					if err != nil || len(filterUUIDs(b, p, b.GetUUIDsInSet(set.Code), extraConfig.CardFilters)) != 0 {
						config.NumberTerms = terms
						config.Syntax = append(config.Syntax, "set_number")
						filters = append(filters, extraConfig.CardFilters...)
						query = ""
					}
				}
			}
		}
		named, numbered := trailingNumberFilters(b, numbers, query)
		if numbered != nil {
			filters = append(filters, numbered...)
			words := strings.Fields(query)
			config.NumberTerms = numberTerm(b, numbers, words[len(words)-1])
			config.Syntax = append(config.Syntax, "name_number")
			query = named
		}
	}

	// A bare "222/236" is the number a card prints with its set total, the
	// way a game whose cards print no set code is looked up: cn:222/236.
	// Written after a name, it narrows the name.
	if config.SearchMode == "" {
		tokens := strings.Fields(query)
		if len(tokens) > 0 {
			last := tokens[len(tokens)-1]
			if numbers.typesSetTotal(last) {
				config.NumberTerms = "cn:" + last
				config.Syntax = append(config.Syntax, "set_total")
				extraConfig := parseSearchOptionsNG(b, p, "cn:"+last, nil, nil, nil)
				filters = append(filters, extraConfig.CardFilters...)
				query = strings.Join(tokens[:len(tokens)-1], " ")
			}
		}
	}

	// Apply any search not coming from the query itself
	for _, optName := range miscSearchOpts {
		switch optName {
		// Skip promotional entries (unless specified)
		case "hidePromos":
			var skipOption bool
			for _, filter := range filters {
				if (filter.Name == "is" && !filter.Negate) || (filter.Name == "not" && filter.Negate) {
					for _, value := range filter.Values {
						if value == "promo" {
							skipOption = true
						}
					}
				}
			}
			if !skipOption {
				filters = append(filters, FilterElem{
					Name:   "is",
					Negate: true,
					Values: []string{"promo"},
				})
			}
		case "hidePrelPack":
			var skipOption bool
			for _, filter := range filters {
				if (filter.Name == "is" && !filter.Negate) || (filter.Name == "not" && filter.Negate) {
					for _, value := range filter.Values {
						switch value {
						case "promo", "promopack", "prerelease", "playpromo":
							skipOption = true
						}
					}
				}
			}
			if !skipOption {
				filters = append(filters, FilterElem{
					Name:   "is",
					Negate: true,
					Values: []string{"prerelease"},
				})
				filters = append(filters, FilterElem{
					Name:   "is",
					Negate: true,
					Values: []string{"promopack"},
				})
				filters = append(filters, FilterElem{
					Name:   "is",
					Negate: true,
					Values: []string{"playpromo"},
				})
			}
		// Skip non-NM buylist prices
		case "hideBLconds":
			filterEntries = append(filterEntries, FilterEntryElem{
				Name:          "condition",
				Values:        []string{"NM"},
				OnlyForVendor: true,
			})
		// Skip results with no prices
		case "skipEmpty":
			filterPost = append(filterPost, FilterPostElem{
				Name: "empty",
			})
		// Skip results with suspicious prices
		case "noSussy":
			filterPrices = append(filterPrices, &FilterPriceElem{
				Name:        "invalid_direct",
				Price4Store: price4seller,
				Stores:      []string{"TCGMarket"},
				ApplyTo:     []string{"TCGDirect", "TCGDirectNet"},
			})
		case "oembed":
			// Skip any store based outside of the US
			filterStores = append(filterStores, FilterStoreElem{
				Name:   "region",
				Values: []string{"us"},
			})
			// Skip non-NM buylist prices
			filterEntries = append(filterEntries, FilterEntryElem{
				Name:          "condition",
				Values:        []string{"NM"},
				OnlyForVendor: true,
			})
		}
	}

	// A game other than Magic searches by substring unless the query said
	// otherwise. Its card names carry a subtitle - "Mickey Mouse - Brave
	// Little Tailor", "Monkey D. Luffy" - so the exact match the default mode
	// tries almost never lands on what someone typed, and the prefix widening
	// behind it only helps a query that started at the front of the name.
	// Magic names are searched whole, so it keeps the exact-then-prefix path.
	//
	// Last, so the modes parsed out of the query above win, and so the checks
	// above that read an unset mode - the Scryfall "|" syntax, the bare
	// "<set> <number>" shorthand - still see the state they were written for.
	if config.SearchMode == "" && b.Game != DefaultGame {
		config.SearchMode = "any"
		config.DefaultMode = true
	}

	config.CleanQuery = strings.TrimSpace(restoreProtected(query, protected, config.SearchMode == "regexp"))
	// An empty in: that leaves no text and no filter is a pool holding
	// nothing, resolved already, not a search of everything.
	if emptyPool && config.CleanQuery == "" && len(config.AppliedFilters) == 0 {
		filters = append(filters, FilterElem{Name: "pool", Members: map[string]bool{}})
	}
	config.CardFilters = filters
	config.StoreFilters = filterStores
	config.PriceFilters = filterPrices
	config.EntryFilters = filterEntries
	config.PostFilters = filterPost

	return
}

const LargestIntValue = int(^uint(0) >> 1)

// minPromoFallbackLen is the shortest query allowed to match a promo type by
// substring. Two characters sit inside most of the list, so below this only an
// exact token counts.
const minPromoFallbackLen = 3

// squeezePromo reduces a promo type or a query to the form they can be
// compared in. A type is a token that lost its spaces so it could be typed
// into a search ("cosmicfoil"), so the query gives up the same characters and
// "cosmic foil" reaches it.
func squeezePromo(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '_', '\'':
			return -1
		}
		return unicode.ToLower(r)
	}, s)
}

// promoTypeMatches names the promo types a bare query could have meant. An
// exact token stands alone - asking for "metal" is not asking for every type
// with "metal" inside it - and failing that every type carrying the query as a
// substring comes back, which is how "foil" reaches all sixteen of them.
func promoTypeMatches(b *matcher.Backend, query string) []string {
	needle := squeezePromo(query)
	if needle == "" {
		return nil
	}

	all := b.AllPromoTypes
	for _, promoType := range all {
		if squeezePromo(promoType) == needle {
			return []string{promoType}
		}
	}
	if len(needle) < minPromoFallbackLen {
		return nil
	}

	var out []string
	for _, promoType := range all {
		if strings.Contains(squeezePromo(promoType), needle) {
			out = append(out, promoType)
		}
	}
	return out
}

// setCodeMatches names the sets a bare query could have meant, for the fallback
// a search with no results takes. An exact code or an exact name stands alone;
// failing that every set whose name carries the query as a substring comes
// back, so "shadows" reaches both Shadows over Innistrad and its remaster.
func setCodeMatches(b *matcher.Backend, query string) []string {
	needle := squeezePromo(query)
	if len(needle) < minPromoFallbackLen {
		return nil
	}

	codes := b.GetAllSets()
	var contains []string
	for _, code := range codes {
		set, err := b.GetSet(code)
		if err != nil {
			continue
		}
		if squeezePromo(code) == needle || squeezePromo(set.Name) == needle {
			return []string{code}
		}
		if strings.Contains(squeezePromo(set.Name), needle) {
			contains = append(contains, code)
		}
	}
	return contains
}

// cardFilterNumberCompare keeps the cards whose plain number passes the
// comparison name ends with.
func cardFilterNumberCompare(name string, filters []string, co *matcher.CardObject) bool {
	if filters == nil {
		return false
	}
	var values [2]int

	for i, num := range []string{filters[0], co.PlainNumber} {
		ref, err := strconv.Atoi(num)
		if err != nil {
			ref, err = strconv.Atoi(matcher.ExtractNumberValue(num))
			if err != nil {
				// Exclude card in case the number is all letters
				ref = LargestIntValue
			}
		}
		values[i] = ref
	}

	return !compared(name, cmp.Compare(values[1], values[0]))
}

func findInDeck(b *matcher.Backend, sealedUUID, opt string) []string {
	var output []string

	sealed, err := b.GetUUID(sealedUUID)
	if err != nil {
		return nil
	}

	set, err := b.GetSet(sealed.SetCode)
	if err != nil {
		return nil
	}

	for _, product := range set.SealedProduct {
		if product.UUID != sealed.UUID {
			continue
		}
		contents, found := product.Contents["deck"]
		if !found {
			continue
		}
		for _, content := range contents {
			subset, err := b.GetSet(content.Set)
			if err != nil {
				continue
			}

			for _, deck := range subset.Decks {
				if deck.Name != content.Name {
					continue
				}

				var board []matcher.DeckCard
				switch opt {
				case "commander":
					board = deck.Commander
				case "main":
					board = deck.MainBoard
				case "display_commander":
					board = deck.DisplayCommander
				case "schemes":
					board = deck.Schemes
				case "planes":
					board = deck.Planes
				case "sideboard":
					board = deck.SideBoard
				case "tokens":
					board = deck.Tokens
				}

				isEtched := strings.HasSuffix(deck.Name, "etched")

				for _, card := range board {
					uuid, err := b.MatchID(card.UUID, card.IsFoil, isEtched)
					if err != nil {
						continue
					}
					output = append(output, uuid)
				}
			}
		}
	}

	return output
}

// cardFilterDate keeps the cards released within the days the filter covers.
func cardFilterDate(b *matcher.Backend, filters []string, co *matcher.CardObject) bool {
	return cardFilterDateCompare(b, "date_at_least", filters, co) || cardFilterDateCompare(b, "date_at_most", filters, co)
}

// cardFilterDateCompare keeps the cards whose release date passes the
// comparison name ends with: > and <= read the last day the filter covers, <
// and >= the first, so year>2004 starts in 2005 and year>=2004 in 2004.
func cardFilterDateCompare(b *matcher.Backend, name string, filters []string, co *matcher.CardObject) bool {
	if filters == nil {
		return false
	}
	value := filters[0]
	if name == "date_greater_than" || name == "date_at_most" {
		value = filters[len(filters)-1]
	}

	limit, err := parseDate(value)
	if err != nil {
		return true
	}

	cardDate, err := b.CardReleaseDate(co.UUID)
	if err != nil {
		return true
	}

	return !compared(name, cardDate.Compare(limit))
}

var isKnownPromo = map[string]string{
	// The one expansion that is not a Magic promo type. Extended art is a
	// frame effect on a Magic card and a promo type on the games that print
	// it as a treatment, so the case in cardFilterIs answers the first
	// reading and this lets the short form reach the second: without it "ea"
	// arrives at the promo types as itself, which no game names anything.
	"ea":        magic.FrameEffectExtendedArt,
	"bf":        magic.PromoTypeBoosterfun,
	"v":         magic.PromoTypeBoosterfun,
	"rewards":   magic.PromoTypePlayerRewards,
	"mpr":       magic.PromoTypePlayerRewards,
	"mps":       "premiereshop",
	"bab":       magic.PromoTypeBuyABox,
	"buyabox":   magic.PromoTypeBuyABox,
	"buy-a-box": magic.PromoTypeBuyABox,
	"arena":     magic.PromoTypeArenaLeague,
	"judge":     magic.PromoTypeJudgeGift,
	"confetti":  magic.PromoTypeConfettiFoil,
	"fracture":  magic.PromoTypeFractureFoil,
	"galaxy":    magic.PromoTypeGalaxyFoil,
	"halo":      magic.PromoTypeHaloFoil,
	"mana":      magic.PromoTypeManaFoil,
	"rainbow":   magic.PromoTypeRainbowFoil,
	"raised":    magic.PromoTypeRaisedFoil,
	"retro":     magic.PromoTypeRetroFrame,
	"ripple":    magic.PromoTypeRippleFoil,
	"silver":    magic.PromoTypeSilverFoil,
	"surge":     magic.PromoTypeSurgeFoil,
	"wpn":       magic.PromoTypeWPN,
	"pre":       magic.PromoTypePrerelease,
	"pp":        magic.PromoTypePromoPack,
	"neon":      magic.PromoTypeNeonInk,
	"thicc":     magic.PromoTypeThickDisplay,
	"display":   magic.PromoTypeThickDisplay,
}

var altFoilTags = []string{
	"chocobotrackfoil",
	"confettifoil",
	"cosmicfoil",
	"dazzlefoil",
	"doubleexposure",
	"doublerainbow",
	"dragonscalefoil",
	"embossed",
	"facetfoil",
	"firstplacefoil",
	"fracturefoil",
	"galaxyfoil",
	"gilded",
	"halofoil",
	"headliner",
	"invisibleink",
	"manafoil",
	"neonink",
	"oilslick",
	"rainbowfoil",
	"raisedfoil",
	"ripplefoil",
	"silverfoil",
	"silverscroll",
	"singularityfoil",
	"stepandcompleat",
	"surgefoil",
	"textured",
}

var specialTags = map[string]string{
	"Badlands":             "dual",
	"Bayou":                "dual",
	"Plateau":              "dual",
	"Savannah":             "dual",
	"Scrubland":            "dual",
	"Taiga":                "dual",
	"Tropical Island":      "dual",
	"Tundra":               "dual",
	"Underground Sea":      "dual",
	"Volcanic Island":      "dual",
	"Blackcleave Cliffs":   "fastland",
	"Blooming Marsh":       "fastland",
	"Botanical Sanctum":    "fastland",
	"Concealed Courtyard":  "fastland",
	"Copperline Gorge":     "fastland",
	"Darkslick Shores":     "fastland",
	"Inspiring Vantage":    "fastland",
	"Razorverge Thicket":   "fastland",
	"Seachrome Coast":      "fastland",
	"Spirebluff Canal":     "fastland",
	"Arid Mesa":            "fetchland",
	"Bloodstained Mire":    "fetchland",
	"Flooded Strand":       "fetchland",
	"Marsh Flats":          "fetchland",
	"Misty Rainforest":     "fetchland",
	"Polluted Delta":       "fetchland",
	"Scalding Tarn":        "fetchland",
	"Verdant Catacombs":    "fetchland",
	"Windswept Heath":      "fetchland",
	"Wooded Foothills":     "fetchland",
	"Adarkar Wastes":       "painland",
	"Battlefield Forge":    "painland",
	"Brushland":            "painland",
	"Caves of Koilos":      "painland",
	"Karplusan Forest":     "painland",
	"Llanowar Wastes":      "painland",
	"Shivan Reef":          "painland",
	"Sulfurous Springs":    "painland",
	"Underground River":    "painland",
	"Yavimaya Coast":       "painland",
	"Blood Crypt":          "shockland",
	"Breeding Pool":        "shockland",
	"Godless Shrine":       "shockland",
	"Hallowed Fountain":    "shockland",
	"Overgrown Tomb":       "shockland",
	"Sacred Foundry":       "shockland",
	"Steam Vents":          "shockland",
	"Stomping Ground":      "shockland",
	"Temple Garden":        "shockland",
	"Watery Grave":         "shockland",
	"Clifftop Retreat":     "checkland",
	"Dragonskull Summit":   "checkland",
	"Drowned Catacomb":     "checkland",
	"Glacial Fortress":     "checkland",
	"Hinterland Harbor":    "checkland",
	"Isolated Chapel":      "checkland",
	"Rootbound Crag":       "checkland",
	"Sulfur Falls":         "checkland",
	"Sunpetal Grove":       "checkland",
	"Woodland Cemetery":    "checkland",
	"Ancestral Recall":     "power9",
	"Black Lotus":          "power9",
	"Mox Emerald":          "power9",
	"Mox Jet":              "power9",
	"Mox Pearl":            "power9",
	"Mox Ruby":             "power9",
	"Mox Sapphire":         "power9",
	"Timetwister":          "power9",
	"Time Walk":            "power9",
	"Commercial District":  "surveilland",
	"Elegant Parlor":       "surveilland",
	"Hedge Maze":           "surveilland",
	"Lush Portico":         "surveilland",
	"Meticulous Archive":   "surveilland",
	"Raucous Theater":      "surveilland",
	"Shadowy Backstreet":   "surveilland",
	"Thundering Falls":     "surveilland",
	"Undercity Sewers":     "surveilland",
	"Underground Mortuary": "surveilland",
	"Cascading Cataracts":  "filterland",
	"Crystal Quarry":       "filterland",
	"Cascade Bluffs":       "filterland",
	"Fetid Heath":          "filterland",
	"Fire-Lit Thicket":     "filterland",
	"Flooded Grove":        "filterland",
	"Graven Cairns":        "filterland",
	"Mystic Gate":          "filterland",
	"Rugged Prairie":       "filterland",
	"Sunken Ruins":         "filterland",
	"Twilight Mire":        "filterland",
	"Wooded Bastion":       "filterland",
	"Darkwater Catacombs":  "filterland",
	"Desolate Mire":        "filterland",
	"Ferrous Lake":         "filterland",
	"Mossfire Valley":      "filterland",
	"Overflowing Basin":    "filterland",
	"Shadowblood Ridge":    "filterland",
	"Skycloud Expanse":     "filterland",
	"Sungrass Prairie":     "filterland",
	"Sunscorched Divide":   "filterland",
	"Viridescent Bog":      "filterland",
	"Floodfarm Verge":      "vergeland",
	"Gloomlake Verge":      "vergeland",
	"Blazemire Verge":      "vergeland",
	"Thornspire Verge":     "vergeland",
	"Hushwood Verge":       "vergeland",
	"Sunbillow Verge":      "vergeland",
	"Willowrush Verge":     "vergeland",
	"Bleachbone Verge":     "vergeland",
	"Riverpyre Verge":      "vergeland",
	"Wastewood Verge":      "vergeland",

	"Indatha Triome":           "triome",
	"Ketria Triome":            "triome",
	"Raugrin Triome":           "triome",
	"Savai Triome":             "triome",
	"Zagoth Triome":            "triome",
	"Jetmir's Garden":          "triome",
	"Raffine's Tower":          "triome",
	"Spara's Headquarters":     "triome",
	"Xander's Lounge":          "triome",
	"Ziatora's Proving Ground": "triome",
}

var specialEditionTags = map[string]string{
	"LEA": "abu4h",
	"LEB": "abu4h",
	"2ED": "abu4h",
	"ARN": "abu4h",
	"ATQ": "abu4h",
	"LEG": "abu4h",
	"DRK": "abu4h",
}

// applyCardFilter dispatches a card filter by name through a switch of
// named functions rather than a map of func values: shouldSkipCardNG calls
// this once per filter per examined uuid, and calling through an opaque
// func value forced the freshly copied CardObject to escape to the heap on
// every card examined (the dominant allocation of pool-scanning searches).
// Unknown names panic, preserving the old registry behavior.
func applyCardFilter(b *matcher.Backend, p *prices, name string, filters []string, co *matcher.CardObject) bool {
	switch name {
	case "name":
		return cardFilterName(filters, co)
	case "edition":
		return cardFilterEdition(filters, co)
	case "rarity":
		return cardFilterRarity(b, filters, co)
	case "format":
		return cardFilterFormat(filters, co)
	case "rarity_greater_than", "rarity_at_least", "rarity_less_than", "rarity_at_most":
		return cardFilterRarityCompare(b, name, filters, co)
	case "type":
		return cardFilterType(filters, co)
	case "color":
		return cardFilterColor(filters, co)
	case "color_identity":
		return cardFilterColorIdentity(filters, co)
	case "idlookup":
		return cardFilterIdlookup(filters, co)
	case "contents":
		return cardFilterContents(filters, co)
	case "number":
		return cardFilterNumber(filters, co)
	case "number_total":
		return cardFilterNumberTotal(filters, co)
	case "number_strict":
		return cardFilterNumberStrict(filters, co)
	case "number_greater_than", "number_at_least", "number_less_than", "number_at_most":
		return cardFilterNumberCompare(name, filters, co)
	case "finish":
		return cardFilterFinish(filters, co)
	case "date":
		return cardFilterDate(b, filters, co)
	case "date_greater_than", "date_at_least", "date_less_than", "date_at_most":
		return cardFilterDateCompare(b, name, filters, co)
	case "on":
		return cardFilterOn(p, filters, co)
	case "is":
		return cardFilterIs(b, filters, co)
	}
	panic(name + " option not found")
}

func cardFilterName(filters []string, co *matcher.CardObject) bool {
	return !matcher.Equals(filters[0], co.Name) && !matcher.Equals(filters[0], co.FlavorName)
}

// cardFilterRegexp is where every pattern filter compares. The pattern was
// compiled when the query was parsed, and a pattern that would not compile
// arrives nil and matches nothing - which is what the error discarded by the
// MatchString these filters used to call already said.
func cardFilterRegexp(name string, re *regexp.Regexp, co *matcher.CardObject) bool {
	if re == nil {
		return true
	}
	switch name {
	case "name_regexp":
		return !re.MatchString(co.Name) && !re.MatchString(co.FlavorName)
	case "edition_regexp":
		return !re.MatchString(co.Edition) && !re.MatchString(co.SetCode)
	case "number_regexp":
		return !re.MatchString(co.Number)
	}
	return true
}

func cardFilterEdition(filters []string, co *matcher.CardObject) bool {
	return !slices.Contains(filters, co.SetCode)
}

// cardFilterRarity keeps the cards at a rarity the query names: spelled as
// the card spells it, or at its place in the game's order, which is how
// "superrare" finds "Super Rare".
func cardFilterRarity(b *matcher.Backend, filters []string, co *matcher.CardObject) bool {
	rank, ranked := b.RarityRank(co.Rarity)
	for _, name := range filters {
		if name == co.Rarity {
			return false
		}
		named, found := b.RarityRank(name)
		if ranked && found && named == rank {
			return false
		}
	}
	return true
}

func cardFilterFormat(filters []string, co *matcher.CardObject) bool {
	// Keep the card if it's legal (or restricted) in any requested format.
	for _, value := range filters {
		switch co.Legalities[value] {
		case "Legal", "Restricted":
			return false
		}
	}
	return true
}

// cardFilterRarityCompare keeps the cards whose rarity passes the comparison
// name ends with, rarer being greater, by the game's own order; a rarity the
// game does not rank is commoner than all.
func cardFilterRarityCompare(b *matcher.Backend, name string, filters []string, co *matcher.CardObject) bool {
	limit, found := b.RarityRank(filters[0])
	if !found {
		return true
	}
	rank, ranked := b.RarityRank(co.Rarity)
	if !ranked {
		return !compared(name, -1)
	}
	return !compared(name, cmp.Compare(limit, rank))
}

func cardFilterType(filters []string, co *matcher.CardObject) bool {
	if co.Sealed {
		for _, value := range filters {
			value = strings.ToLower(strings.Replace(value, " ", "_", -1))
			if strings.Contains(strings.ToLower(co.Layout), value) ||
				strings.Contains(strings.ToLower(co.Side), value) ||
				strings.Contains(strings.ToLower(co.Name), value) {
				return false
			}
		}
	} else {
		for _, value := range filters {
			if slices.Contains(co.Subtypes, value) ||
				slices.Contains(co.Types, value) ||
				slices.Contains(co.Supertypes, value) ||
				co.PrintedType == value {
				return false
			}
		}
	}
	return true
}

func cardFilterColor(filters []string, co *matcher.CardObject) bool {
	if len(filters) == 0 {
		// Pokemon and Riftbound print colorless as a colour of its own,
		// beside the cards with none.
		return len(co.Colors) > 1 || (len(co.Colors) == 1 && co.Colors[0] != "colorless")
	}
	if len(filters) == 5 {
		return len(co.Colors) <= 1
	}
	for _, value := range filters {
		if !slices.Contains(co.Colors, value) {
			return true
		}
	}
	return false
}

func cardFilterColorIdentity(filters []string, co *matcher.CardObject) bool {
	if len(filters) == 0 {
		return len(co.ColorIdentity) != 0
	}
	if len(filters) == 5 {
		return len(co.ColorIdentity) <= 1
	}
	for _, value := range co.ColorIdentity {
		if !slices.Contains(filters, value) {
			return true
		}
	}
	return false
}

// cardFilterPool skips a card the pool does not hold. An unresolved pool
// holds nothing.
func cardFilterPool(members map[string]bool, co *matcher.CardObject) bool {
	return !members[co.UUID]
}

func cardFilterIdlookup(filters []string, co *matcher.CardObject) bool {
	return !slices.Contains(filters, co.UUID)
}

func cardFilterContents(filters []string, co *matcher.CardObject) bool {
	// A name that names no product leaves nothing to be the contents of: the
	// loop below has nothing to match on, and an answer of "everything" is
	// the whole datastore handed back for a typo.
	if len(filters) == 0 {
		return true
	}
	// filters can name more than one product - an explicit list, or every
	// product a product-type term like "Scene Box" matched - and a card
	// that came out of any one of them belongs in the results.
	values := cardobject2sources(co)
	for _, filter := range filters {
		if slices.Contains(values, filter) {
			return false
		}
	}
	return true
}

func cardFilterNumber(filters []string, co *matcher.CardObject) bool {
	return !slices.Contains(filters, strings.ToLower(co.PlainNumber)) &&
		!slices.Contains(filters, strings.ToLower(co.Number))
}

// cardFilterNumberTotal keeps a card whose number is in the list, as
// cardFilterNumber reads it, or whose number and set total are, "222/236".
// A value is compared whole first, for the numbers written with a slash.
func cardFilterNumberTotal(filters []string, co *matcher.CardObject) bool {
	plain := strings.ToLower(co.PlainNumber)
	printed := strings.ToLower(co.Number)
	for _, value := range filters {
		if value == plain || value == printed {
			return false
		}
		if !namesSetTotal(value) {
			continue
		}
		number, total, _ := strings.Cut(value, "/")
		if total == plainTotal(co.SetTotal) && (number == plain || number == printed) {
			return false
		}
	}
	return true
}

func cardFilterNumberStrict(filters []string, co *matcher.CardObject) bool {
	return !slices.Contains(filters, strings.ToLower(co.Number))
}

func cardFilterFinish(filters []string, co *matcher.CardObject) bool {
	for _, value := range filters {
		switch value {
		case "etched", "e":
			if co.Etched {
				return false
			}
		case "foil", "f":
			if co.Foil {
				return false
			}
		case "nonfoil", "nf":
			if !co.Foil && !co.Etched {
				return false
			}
		}

		if finishReaches(co, value) {
			return false
		}
	}
	return true
}

// finishReaches reports whether f: reaches the printing by a name, past its
// Foil and Etched flags. The name is:
//   - the finish its game names it by, which is all that tells Yu-Gi-Oh's
//     print runs apart;
//   - that finish with its print run taken off, so f:rainbowfoil reaches a
//     product whose only rainbow is the Unlimited printing;
//   - its print run with the treatment taken off, so f:unlimited reaches
//     Unlimited Edition Rainbow Foil and Unlimited Holofoil alike;
//   - a Magic foil treatment, which Magic files as a promo type, or its short
//     form: f:galaxy is f:galaxyfoil. altFoilTags names the promo types that
//     are foilings.
func finishReaches(co *matcher.CardObject, name string) bool {
	if co.Finish != "" && name == co.Finish {
		return true
	}
	finish, found := matcher.FinishOf(co.Finish)
	if found && finish.Treatment == name {
		return true
	}
	if found && finish.Run != "" && matcher.PromoTypeSlug(finish.Run) == name {
		return true
	}
	expanded, known := isKnownPromo[name]
	if known {
		name = expanded
	}
	// The card first: most printings carry no promo type at all
	return co.HasPromoType(name) && slices.Contains(altFoilTags, name)
}

// finishNames are the names finishReaches accepts for the printing, for the
// finish list and the offline catalog, which list them rather than ask about
// one. Each is one of the printing's own words or a short form of one, so
// these are all of them.
func finishNames(co *matcher.CardObject) []string {
	finish, _ := matcher.FinishOf(co.Finish)
	candidates := []string{co.Finish, finish.Treatment, matcher.PromoTypeSlug(finish.Run)}
	for _, promoType := range co.PromoTypes {
		candidates = append(candidates, promoType)
		candidates = append(candidates, promoShortForms[promoType]...)
	}
	var names []string
	for _, name := range candidates {
		if name != "" && !slices.Contains(names, name) && finishReaches(co, name) {
			names = append(names, name)
		}
	}
	return names
}

// promoShortForms is isKnownPromo turned around: the short forms each promo
// type answers to.
var promoShortForms = func() map[string][]string {
	out := map[string][]string{}
	for short, promoType := range isKnownPromo {
		out[promoType] = append(out[promoType], short)
	}
	for _, shorts := range out {
		slices.Sort(shorts)
	}
	return out
}()

func cardFilterOn(p *prices, filters []string, co *matcher.CardObject) bool {
	for _, value := range filters {
		switch value {
		case "mtgstocks":
			inv, _ := p.sellerInventory("STKS")
			_, found := inv[co.UUID]
			if found {
				return false
			}
		case "tcgsyp", "syp":
			bl, _ := p.vendorBuylist("SYP")
			_, found := bl[co.UUID]
			if found {
				return false
			}
		case "hotlist":
			_, atHigh := GetInfos()["hotlist"][co.UUID]
			_, newHigh := GetInfos()["newhigh"][co.UUID]
			if atHigh || newHigh {
				return false
			}
		case "newhigh":
			_, found := GetInfos()["newhigh"][co.UUID]
			if found {
				return false
			}
		case "cksell":
			// Cards whose Card Kingdom offer is worth taking now (ckbuylist.go).
			if ckSignalForCard(co).State == "sell" {
				return false
			}
		case "ckwait":
			// Cards CK is likely to pay more for soon (ckbuylist.go).
			if ckSignalForCard(co).State == "wait" {
				return false
			}
		case "newspaper":
			if uuids := GetNewspaperUUIDs(); uuids != nil {
				if _, found := uuids[co.UUID]; found {
					return false
				}
			}
		}
	}
	return true
}

// PTC is intentionally included with the World Championship Deck family.
var wcSets = []string{"PTC", "WC97", "WC98", "WC99", "WC00", "WC01", "WC02", "WC03", "WC04"}

func cardFilterIs(b *matcher.Backend, filters []string, co *matcher.CardObject) bool {
	for _, value := range filters {
		switch value {
		case "foil":
			if co.Foil || co.Etched {
				return false
			}
		case "nonfoil":
			if !co.Foil && !co.Etched {
				return false
			}
		case "reserved":
			if co.IsReserved {
				return false
			}
		case "token":
			if co.Layout == "token" {
				return false
			}
		case "oversize", "oversized":
			if co.IsOversized {
				return false
			}
		case "funny":
			if co.IsFunny {
				return false
			}
		case "wcd":
			if slices.Contains(wcSets, co.SetCode) {
				return false
			}
		case "gold":
			if co.BorderColor == "gold" {
				return false
			}
		case "fullart", "fa":
			if co.IsFullArt {
				return false
			}
		case "promo":
			if co.IsPromo {
				return false
			}
		case "gamechanger", "gc":
			if co.IsGameChanger {
				return false
			}
		case "extendedart", "ea":
			if co.HasFrameEffect(magic.FrameEffectExtendedArt) {
				return false
			}
		case "showcase", "sc", "sh":
			if co.HasFrameEffect(magic.FrameEffectShowcase) {
				return false
			}
		case "borderless", "bd", "bl":
			if co.BorderColor == magic.BorderColorBorderless {
				return false
			}
		case "future":
			if co.FrameVersion == "future" {
				return false
			}
		case "reskin":
			if co.FlavorName != "" {
				return false
			}
		case "japanese", "jpn", "jp", "ja":
			if co.Language == magic.LanguageJapanese {
				return false
			}
		case "phyrexian", "ph":
			if co.Language == magic.LanguagePhyrexian {
				return false
			}
		case "commander":
			values := cardobject2sources(co)
			for _, sealedUUID := range values {
				res := findInDeck(b, sealedUUID, "commander")
				if slices.Contains(res, co.UUID) {
					return false
				}
			}
		case "productless":
			if cardobject2sources(co) == nil {
				return false
			}
		case "ampersand":
			if co.SetCode != "PAFR" {
				continue
			}
			if co.HasPromoType(magic.PromoTypeEmbossed) {
				return false
			}
		case "p9":
			customTag, found := specialTags[co.Name]
			if found && customTag == "power9" {
				return false
			}
		case "altfoil":
			for _, tag := range altFoilTags {
				if co.HasPromoType(tag) {
					return false
				}
			}
		default:
			// Finally check any leftover tags
			customTag, found := specialTags[co.Name]
			if found && customTag == value {
				return false
			}

			// same for set code tags
			customTag, found = specialEditionTags[co.SetCode]
			if found && customTag == value {
				return false
			}
		}

		// Every value reaches the promo types, including the ones a case
		// above already asked about. Several names mean a Magic frame effect
		// and another game's promo type at once - "extendedart" is a frame
		// effect on a Magic card and a printing's own tag on a Flesh and
		// Blood one - and while the case answered first, the second meaning
		// was unreachable: is:extendedart asked a Flesh and Blood card for a
		// frame effect it never carries and matched nothing, which not:
		// turned into excluding nothing.
		//
		// A case that matched has already returned, so arriving here means
		// its own reading did not hold and the promo type is the reading left.
		newValue, found := isKnownPromo[value]
		if found {
			value = newValue
		}
		if slices.Contains(b.AllPromoTypes, value) {
			if co.HasPromoType(value) {
				return false
			}
		}
	}
	return true
}

func shouldSkipCardNG(b *matcher.Backend, p *prices, cardID string, filters []FilterElem) bool {
	co, err := b.GetUUID(cardID)
	if err != nil {
		return true
	}
	return shouldSkipCard(b, p, co, filters)
}

// shouldSkipCard is shouldSkipCardNG for a card already looked up.
func shouldSkipCard(b *matcher.Backend, p *prices, co *matcher.CardObject, filters []FilterElem) bool {
	for i := range filters {
		skip := shouldSkipCard(b, p, co, filters[i].Subfilters)
		if skip {
			// A negated filter drops only what it holds whole
			if filters[i].Negate {
				continue
			}
			return true
		}

		// Filter out any SetCode that wasn't selected
		if filters[i].ApplyTo != nil && !slices.Contains(filters[i].ApplyTo, co.SetCode) {
			continue
		}

		var res bool
		switch filters[i].Name {
		case "locked_velocity_greater_than", "locked_velocity_at_least", "locked_velocity_less_than", "locked_velocity_at_most",
			lockedLastSold:
			// Nothing, negated too.
			return true
		case "lastsold":
			res = filters[i].Graded.For(co.UUID) == nil
		case "name_regexp", "edition_regexp", "number_regexp":
			res = cardFilterRegexp(filters[i].Name, filters[i].Regexp, co)
		case "pool":
			res = cardFilterPool(filters[i].Members, co)
		case "on":
			// Members holds the cards of the backpacks it names.
			res = cardFilterOn(p, filters[i].Values, co) && !filters[i].Members[co.UUID]
		case "velocity_greater_than", "velocity_at_least", "velocity_less_than", "velocity_at_most":
			res = cardFilterVelocity(filters[i].Name, filters[i].Sales, filters[i].Value, co)
		default:
			res = applyCardFilter(b, p, filters[i].Name, filters[i].Values, co)
		}
		if filters[i].Negate {
			res = !res
		}
		if res {
			return true
		}
	}

	return false
}

// Check whether the scraper is in the filtered region
// Index scrapers are always global
func localizeScraper(filters []string, scraper mtgban.Scraper) bool {
	for _, value := range filters {
		switch value {
		case "us":
			if scraper.Info().CountryFlag == "" {
				return false
			}
		case "eu":
			if scraper.Info().CountryFlag == "EU" {
				return false
			}
		case "jp":
			if scraper.Info().CountryFlag == "JP" {
				return false
			}
		}
	}
	return true
}

// Note that generic store functions should always return the index scrapers
// Those can be filtered out with the explicit index option
func storeFilterIndex(filters []string, scraper mtgban.Scraper, includeIndex bool) bool {
	return scraper.Info().MetadataOnly
}

func storeFilterStore(filters []string, scraper mtgban.Scraper, includeIndex bool) bool {
	if includeIndex && scraper.Info().MetadataOnly {
		return false
	}
	return !slices.Contains(filters, strings.ToLower(scraper.Info().Shorthand))
}

func storeFilterSeller(filters []string, scraper mtgban.Scraper, includeIndex bool) bool {
	if includeIndex && scraper.Info().MetadataOnly {
		return false
	}
	_, ok := scraper.(mtgban.Seller)
	return ok && !slices.Contains(filters, strings.ToLower(scraper.Info().Shorthand))
}

func storeFilterVendor(filters []string, scraper mtgban.Scraper, includeIndex bool) bool {
	if includeIndex && scraper.Info().MetadataOnly {
		return false
	}
	_, ok := scraper.(mtgban.Vendor)
	return ok && !slices.Contains(filters, strings.ToLower(scraper.Info().Shorthand))
}

func storeFilterRegion(filters []string, scraper mtgban.Scraper, includeIndex bool) bool {
	if includeIndex && scraper.Info().MetadataOnly {
		return false
	}
	return localizeScraper(filters, scraper)
}

// applyStoreFilter dispatches a store filter by name, mirroring
// applyCardFilter. Unknown names panic, preserving the old registry
// behavior.
func applyStoreFilter(name string, filters []string, scraper mtgban.Scraper, includeIndex bool) bool {
	switch name {
	case "index":
		return storeFilterIndex(filters, scraper, includeIndex)
	case "store":
		return storeFilterStore(filters, scraper, includeIndex)
	case "seller":
		return storeFilterSeller(filters, scraper, includeIndex)
	case "vendor":
		return storeFilterVendor(filters, scraper, includeIndex)
	case "region":
		return storeFilterRegion(filters, scraper, includeIndex)
	}
	panic(name + " option not found")
}

func shouldSkipStoreNG(scraper mtgban.Scraper, filters []FilterStoreElem) bool {
	_, isSeller := scraper.(mtgban.Seller)
	_, isVendor := scraper.(mtgban.Vendor)

	for i := range filters {
		// Do not call functions that do not apply to certain elements,
		// or the negate step might thwart results
		if filters[i].OnlyForSeller && !isSeller {
			continue
		} else if filters[i].OnlyForVendor && !isVendor {
			continue
		}

		res := applyStoreFilter(filters[i].Name, filters[i].Values, scraper, filters[i].IncludeIndex)
		if filters[i].Negate {
			res = !res
		}
		if res {
			return true
		}
	}

	return false
}

// storeSelected reports whether a store:, seller: or vendor: filter names
// the store, on the side it applies to, so its rows can stand out.
func storeSelected(filters []FilterPostElem, shorthand string, seller bool) bool {
	shorthand = strings.ToLower(shorthand)
	for _, f := range filters {
		if (seller && f.OnlyForVendor) || (!seller && f.OnlyForSeller) {
			continue
		}
		if slices.Contains(f.Values, shorthand) {
			return true
		}
	}
	return false
}

// refuseStores returns the search without the stores its reader may not see,
// given by side: a price filter naming one compares with no price, as one
// naming an unknown store does, and a pool of one holds no cards. Stores a
// reader hid from their own results are not among them: those stay fair to
// compare against. config is left as it was.
func (config SearchConfig) refuseStores(retail, buylist []string) SearchConfig {
	config.PriceFilters = slices.Clone(config.PriceFilters)
	for i, filter := range config.PriceFilters {
		var refused []string
		switch strings.SplitAfter(filter.Name, "price")[0] {
		case "price", "rev_price":
			refused = retail
		case "buy_price", "arb_price":
			refused = buylist
		}
		allowed := *filter
		allowed.Stores = slices.Clone(filter.Stores)
		for j := range allowed.Stores {
			if listsStore(refused, allowed.Stores[j]) {
				allowed.Stores[j] = ""
			}
		}
		config.PriceFilters[i] = &allowed
	}
	config.CardFilters = slices.Clone(config.CardFilters)
	for i := range config.CardFilters {
		if config.CardFilters[i].Pool == nil {
			continue
		}
		pool := config.CardFilters[i].Pool.refuseStores(retail, buylist)
		pool.StoreFilters = append(slices.Clip(pool.StoreFilters), FilterStoreElem{
			Name:          "seller",
			Negate:        true,
			Values:        strings.Split(strings.ToLower(strings.Join(retail, ",")), ","),
			OnlyForSeller: true,
		}, FilterStoreElem{
			Name:          "vendor",
			Negate:        true,
			Values:        strings.Split(strings.ToLower(strings.Join(buylist, ",")), ","),
			OnlyForVendor: true,
		})
		config.CardFilters[i].Pool = &pool
	}
	return config
}

// priceFilterCompare keeps the prices that pass the comparison name ends with
// against any of the prices it is given.
func priceFilterCompare(name string, filters []float64, refPrice float64) bool {
	for i := range filters {
		if compared(name, compareCents(refPrice, filters[i])) {
			return false
		}
	}
	return true
}

// priceFilterInvalidDirect doubles the check price, filtering out anything
// (above 1usd) that is at least twice as much the market price
func priceFilterInvalidDirect(filters []float64, refPrice float64) bool {
	if len(filters) > 0 && filters[0] < 1 {
		return false
	}
	for i := range filters {
		if filters[i] >= refPrice/2 {
			return false
		}
	}
	return true
}

// applyPriceFilter runs a price filter by name: the check on Direct's prices,
// or a comparison.
func applyPriceFilter(name string, filters []float64, refPrice float64) bool {
	if name == "invalid_direct" {
		return priceFilterInvalidDirect(filters, refPrice)
	}
	return priceFilterCompare(name, filters, refPrice)
}

// unpriced reports whether p is no price at all: zero, or a NaN or an
// infinity, which no JSON response can carry.
func unpriced(p float64) bool {
	return p == 0 || math.IsNaN(p) || math.IsInf(p, 0)
}

// appendPrices appends to out the prices the filter compares a card's offers
// with: its set value, or what its stores price the card at, a store with no
// price left out.
func (f *FilterPriceElem) appendPrices(out []float64, p *prices, cardID string) []float64 {
	if len(f.Stores) == 0 {
		return append(out, f.Value)
	}
	for _, store := range f.Stores {
		price := f.Price4Store(p, cardID, store)
		if price == 0 {
			continue
		}
		if f.Multiplier != 0 {
			price *= f.Multiplier
		}
		out = append(out, price)
	}
	return out
}

func shouldSkipPrice[T mtgban.GenericEntry](p *prices, cardID string, entry T, filters []*FilterPriceElem, shorthand string) bool {
	if unpriced(entry.Pricing()) {
		return true
	}

	_, isSeller := any(entry).(mtgban.InventoryEntry)
	_, isVendor := any(entry).(mtgban.BuylistEntry)

	for i := range filters {
		// Do not call functions that do not apply to certain elements
		if filters[i].OnlyForSeller && !isSeller {
			continue
		} else if filters[i].OnlyForVendor && !isVendor {
			continue
		}

		// Filter out any store that wasn't selected
		if filters[i].ApplyTo != nil && !slices.Contains(filters[i].ApplyTo, shorthand) {
			continue
		}

		var buf [4]float64
		prices := filters[i].appendPrices(buf[:0], p, cardID)

		res := applyPriceFilter(filters[i].Name, prices, entry.Pricing())
		if filters[i].Negate {
			res = !res
		}
		if res {
			return true
		}
	}

	return false
}

var conditionMap = map[mtgban.Condition]int{
	mtgban.NM: 4,
	mtgban.SP: 3,
	mtgban.MP: 2,
	mtgban.HP: 1,
	mtgban.PO: 0,
}

func entryFilterCondition[T mtgban.GenericEntry](filters []string, entry T) bool {
	return !slices.Contains(filters, string(entry.Condition()))
}

// entryFilterConditionCompare keeps the entries whose condition passes the
// comparison name ends with, better being greater.
func entryFilterConditionCompare[T mtgban.GenericEntry](name string, filters []string, entry T) bool {
	condIndex, found := conditionMap[mtgban.Condition(filters[0])]
	if !found {
		return true
	}
	return !compared(name, cmp.Compare(conditionMap[entry.Condition()], condIndex))
}

// entryFilterQty skips the entries that state no quantity.
func entryFilterQty[T mtgban.GenericEntry](name string, filters []int, entry T) bool {
	return entry.Qty() == 0 || !compared(name, cmp.Compare(entry.Qty(), filters[0]))
}

// entryFilterRatio skips the entries with no ratio, any retail one included.
func entryFilterRatio[T mtgban.GenericEntry](name string, filters []float64, entry T) bool {
	buylist, ok := any(entry).(mtgban.BuylistEntry)
	if !ok || buylist.PriceRatio == 0 {
		return true
	}
	return !compared(name, compareCents(buylist.PriceRatio, filters[0]))
}

// parseScores reads the comma-separated grades a score filter names, nil when
// one of them is no number.
func parseScores(code string) []float64 {
	var out []float64
	for _, value := range strings.Split(code, ",") {
		score, err := strconv.ParseFloat(value, 64)
		if err != nil || math.IsNaN(score) || math.IsInf(score, 0) {
			return nil
		}
		out = append(out, score)
	}
	return out
}

// entrySlab is the slab of a graded copy on sale, nil for any other entry.
func entrySlab[T mtgban.GenericEntry](entry T) *mtgban.Slab {
	listed, ok := any(entry).(mtgban.InventoryEntry)
	if !ok {
		return nil
	}
	return listed.Slab
}

// entryFilterGrader keeps the slabs of the graders named.
func entryFilterGrader[T mtgban.GenericEntry](filters []string, entry T) bool {
	slab := entrySlab(entry)
	return slab == nil || !slices.ContainsFunc(filters, func(grader string) bool {
		return strings.EqualFold(grader, slab.Grader)
	})
}

// entryFilterScore keeps the slabs of the scores named, or passing the
// comparison name ends with; one that states no score passes neither.
func entryFilterScore[T mtgban.GenericEntry](name string, filters []float64, entry T) bool {
	slab := entrySlab(entry)
	if slab == nil || slab.Score == 0 {
		return true
	}
	if name == "score" {
		return !slices.Contains(filters, slab.Score)
	}
	return !compared(name, cmp.Compare(slab.Score, filters[0]))
}

// applyEntryFilter dispatches an entry filter by name, mirroring
// applyCardFilter. Unknown names panic, preserving the old registry
// behavior.
func applyEntryFilter[T mtgban.GenericEntry](filter *FilterEntryElem, entry T) bool {
	switch filter.Name {
	case "condition":
		return entryFilterCondition(filter.Values, entry)
	case "condition_greater_than", "condition_at_least", "condition_less_than", "condition_at_most":
		return entryFilterConditionCompare(filter.Name, filter.Values, entry)
	case "qty_greater_than", "qty_at_least", "qty_less_than", "qty_at_most":
		return entryFilterQty(filter.Name, filter.ValuesInt, entry)
	case "ratio_greater_than", "ratio_at_least", "ratio_less_than", "ratio_at_most":
		return entryFilterRatio(filter.Name, filter.ValuesFloat64, entry)
	case "grader":
		return entryFilterGrader(filter.Values, entry)
	case "score", "score_greater_than", "score_at_least", "score_less_than", "score_at_most":
		return entryFilterScore(filter.Name, filter.ValuesFloat64, entry)
	}
	panic(filter.Name + " option not found")
}

func shouldSkipEntryNG[T mtgban.GenericEntry](entry T, filters []FilterEntryElem) bool {
	_, isSeller := any(entry).(mtgban.InventoryEntry)
	_, isVendor := any(entry).(mtgban.BuylistEntry)

	for i := range filters {
		if filters[i].OnlyForSeller && !isSeller {
			continue
		} else if filters[i].OnlyForVendor && !isVendor {
			continue
		}

		res := applyEntryFilter(&filters[i], entry)
		if filters[i].Negate {
			res = !res
		}
		if res {
			return true
		}
	}

	return false
}

// postFilterEmpty returns the cards in pending the side offers nothing for,
// an INDEX quote alone counting as nothing.
func postFilterEmpty(filters []string, pending []string, stores *postStores, seller bool) []string {
	if seller {
		return stores.withoutSellerOffers(pending)
	}
	return stores.withoutVendorOffers(pending)
}

// postFilterAny returns the cards in pending none of the stores in filters
// offers on the side.
func postFilterAny(filters []string, pending []string, stores *postStores, seller bool) []string {
	if seller {
		return stores.withoutSellerListings(pending, filters)
	}
	return stores.withoutVendorListings(pending, filters)
}

// applyPostFilter dispatches a post-search filter by name, mirroring
// applyCardFilter. Unknown names panic, preserving the old registry
// behavior.
func applyPostFilter(name string, filters []string, pending []string, stores *postStores, seller bool) []string {
	switch name {
	case "empty":
		return postFilterEmpty(filters, pending, stores, seller)
	case "any":
		return postFilterAny(filters, pending, stores, seller)
	}
	panic(name + " option not found")
}

// postFilterKept returns the cards in cardIDs filter keeps, in order: all
// but those its side fails, or both sides for a filter bound to neither.
// The cards are split over a goroutine per core; a share whose walk panics
// keeps all of its cards.
func postFilterKept(cardIDs []string, stores *postStores, filter FilterPostElem) []string {
	size := len(cardIDs)/runtime.GOMAXPROCS(0) + 1
	shares := slices.Collect(slices.Chunk(cardIDs, size))

	var wg sync.WaitGroup
	for i := range shares {
		wg.Go(func() {
			defer recoverJob("search post filter")
			skips := postFilterShare(slices.Clone(shares[i]), stores, filter)
			skipped := make(map[string]struct{}, len(skips))
			for _, cardID := range skips {
				skipped[cardID] = struct{}{}
			}

			kept := make([]string, 0, len(shares[i])-len(skips))
			for _, cardID := range shares[i] {
				_, found := skipped[cardID]
				if !found {
					kept = append(kept, cardID)
				}
			}
			shares[i] = kept
		})
	}
	wg.Wait()

	return slices.Concat(shares...)
}

// postFilterShare returns the cards in pending filter drops, asking the
// seller side first and the vendor side about what the sellers left.
// pending is reused.
func postFilterShare(pending []string, stores *postStores, filter FilterPostElem) []string {
	if !filter.OnlyForVendor {
		pending = applyPostFilter(filter.Name, filter.Values, pending, stores, true)
	}
	if !filter.OnlyForSeller {
		pending = applyPostFilter(filter.Name, filter.Values, pending, stores, false)
	}
	return pending
}

// PostSearchFilter keeps the cards the post filters pass, each filter asking
// the stores about the cards the ones before it kept.
func PostSearchFilter(config SearchConfig, allKeys []string, stores *postStores) []string {
	// An any filter asks only the stores it names, and an empty one every
	// store about each card it drops, so the empty ones get what is left
	filters := slices.Clone(config.PostFilters)
	slices.SortStableFunc(filters, func(a, b FilterPostElem) int {
		return cmp.Compare(btoi(a.Name == "empty"), btoi(b.Name == "empty"))
	})

	// Past the cards a search can show, asking every store about each
	// costs more than the ranges that rule most of them out
	if len(allKeys) > MaxSearchTotalResults {
		stores.ranges = stores.prices.offerRanges()
	}

	keepIDs := allKeys
	for _, filter := range filters {
		keepIDs = postFilterKept(keepIDs, stores, filter)
	}

	return keepIDs
}
