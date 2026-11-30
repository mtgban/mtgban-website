package main

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
)

func TestFormatFilter(t *testing.T) {
	skip := func(filters []string, co *matcher.CardObject) bool {
		return applyCardFilter(backend(), currentPrices(), "format", filters, co)
	}

	co := &matcher.CardObject{}
	co.Legalities = map[string]string{
		"standard": "Legal",
		"vintage":  "Restricted",
		"modern":   "Banned",
	}

	tests := []struct {
		name     string
		formats  []string
		wantSkip bool
	}{
		{"legal is kept", []string{"standard"}, false},
		{"restricted is kept", []string{"vintage"}, false},
		{"banned is skipped", []string{"modern"}, true},
		{"absent format is skipped", []string{"legacy"}, true},
		{"any legal format keeps the card", []string{"modern", "standard"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := skip(tt.formats, co); got != tt.wantSkip {
				t.Errorf("skip = %v, want %v", got, tt.wantSkip)
			}
		})
	}
}

func TestFixupFormatNG(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"Standard", []string{"standard"}},
		{"edh", []string{"commander"}},
		{"pdh", []string{"paupercommander"}},
		{"modern, legacy", []string{"modern", "legacy"}},
		{"", nil},
	}
	for _, tt := range tests {
		got := fixupFormatNG(tt.in)
		if len(got) != len(tt.want) {
			t.Errorf("fixupFormatNG(%q) = %v, want %v", tt.in, got, tt.want)
			continue
		}
		for i := range tt.want {
			if got[i] != tt.want[i] {
				t.Errorf("fixupFormatNG(%q)[%d] = %q, want %q", tt.in, i, got[i], tt.want[i])
			}
		}
	}
}

func TestCollectorNumberRange(t *testing.T) {
	findFilter := func(config SearchConfig, name string) *FilterElem {
		for i := range config.CardFilters {
			if config.CardFilters[i].Name == name {
				return &config.CardFilters[i]
			}
		}
		return nil
	}

	t.Run("ascending numbers parse as a range", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "cn:7000-7010", nil, nil, nil)
		elem := findFilter(config, "number_less_than")
		if elem == nil {
			t.Fatal("missing number_less_than filter")
		}
		if len(elem.Values) != 1 || elem.Values[0] != "7010" {
			t.Errorf("upper bound = %v, want [7010]", elem.Values)
		}
		if len(elem.Subfilters) != 1 || elem.Subfilters[0].Name != "number_greater_than" {
			t.Fatalf("subfilters = %+v, want a single number_greater_than", elem.Subfilters)
		}
		if len(elem.Subfilters[0].Values) != 1 || elem.Subfilters[0].Values[0] != "7000" {
			t.Errorf("lower bound = %v, want [7000]", elem.Subfilters[0].Values)
		}
	})

	t.Run("year-prefixed number stays literal", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "cn:2002-1", nil, nil, nil)
		elem := findFilter(config, "number")
		if elem == nil {
			t.Fatal("missing number filter")
		}
		if len(elem.Values) != 1 || elem.Values[0] != "2002-1" {
			t.Errorf("values = %v, want [2002-1]", elem.Values)
		}
		if findFilter(config, "number_less_than") != nil {
			t.Error("unexpected range filter for a year-prefixed number")
		}
	})

	t.Run("lettered number stays literal", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "cn:akh-127", nil, nil, nil)
		elem := findFilter(config, "number")
		if elem == nil {
			t.Fatal("missing number filter")
		}
		if len(elem.Values) != 1 || elem.Values[0] != "akh-127" {
			t.Errorf("values = %v, want [akh-127]", elem.Values)
		}
	})
}

func TestCollectorNumberPLST(t *testing.T) {
	// The List mirrors the original printing's set code in its collector
	// numbers (eg "AKH-127") - the dashed shape the range parser must not
	// split, and that range comparisons reduce to the embedded value.
	co := &matcher.CardObject{}
	co.Number = "AKH-127"
	co.PlainNumber = "AKH-127"

	config := parseSearchOptionsNG(backend(), currentPrices(), "cn:akh-127", nil, nil, nil)
	var elem *FilterElem
	for i := range config.CardFilters {
		if config.CardFilters[i].Name == "number" {
			elem = &config.CardFilters[i]
		}
	}
	if elem == nil {
		t.Fatal("missing number filter")
	}
	if skip := applyCardFilter(backend(), currentPrices(), "number", elem.Values, co); skip {
		t.Error("cn:akh-127 should match a card numbered AKH-127")
	}
	if skip := applyCardFilter(backend(), currentPrices(), "number", fixupNumberNG(backend(), "akh-50", "number"), co); !skip {
		t.Error("cn:akh-50 should not match a card numbered AKH-127")
	}

	// Ranges compare the number embedded after the prefix (127), so the
	// card falls outside 7000-7010 but within 100-200.
	if skip := applyCardFilter(backend(), currentPrices(), "number_greater_than", []string{"7000"}, co); !skip {
		t.Error("AKH-127 should be excluded by cn>7000")
	}
	if skip := applyCardFilter(backend(), currentPrices(), "number_greater_than", []string{"100"}, co); skip {
		t.Error("AKH-127 should be kept by cn>100")
	}
	if skip := applyCardFilter(backend(), currentPrices(), "number_less_than", []string{"200"}, co); skip {
		t.Error("AKH-127 should be kept by cn<200")
	}
}

func TestSetNumberShorthand(t *testing.T) {
	if _, err := backend().GetSet("PLST"); err != nil {
		t.Skip("datastore not loaded")
	}

	findFilter := func(config SearchConfig, name string) *FilterElem {
		for i := range config.CardFilters {
			if config.CardFilters[i].Name == name {
				return &config.CardFilters[i]
			}
		}
		return nil
	}

	checkValues := func(t *testing.T, elem *FilterElem, filterName, want string) {
		t.Helper()
		if elem == nil {
			t.Fatalf("missing %s filter", filterName)
		}
		if len(elem.Values) != 1 || elem.Values[0] != want {
			t.Errorf("%s = %v, want [%s]", filterName, elem.Values, want)
		}
	}

	checkNameSearch := func(t *testing.T, query string) {
		t.Helper()
		config := parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil)
		if findFilter(config, "edition") != nil {
			t.Error("unexpected edition filter")
		}
		if config.CleanQuery != query {
			t.Errorf("CleanQuery = %q, want %q", config.CleanQuery, query)
		}
	}

	t.Run("set code and number rewrite to filters", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "neo 234", nil, nil, nil)
		checkValues(t, findFilter(config, "edition"), "edition", "NEO")
		checkValues(t, findFilter(config, "number"), "number", "234")
		if config.CleanQuery != "" {
			t.Errorf("CleanQuery = %q, want empty", config.CleanQuery)
		}
		// Synthesized filters must not leak into AppliedFilters: the
		// suggestion engine removes those tokens from the raw query,
		// where they never appear
		if len(config.AppliedFilters) != 0 {
			t.Errorf("AppliedFilters = %v, want empty", config.AppliedFilters)
		}
	})

	t.Run("number then set code reads the same", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "234 neo", nil, nil, nil)
		checkValues(t, findFilter(config, "edition"), "edition", "NEO")
		checkValues(t, findFilter(config, "number"), "number", "234")
		if config.CleanQuery != "" {
			t.Errorf("CleanQuery = %q, want empty", config.CleanQuery)
		}
		config = parseSearchOptionsNG(backend(), currentPrices(), "c16-177 plst", nil, nil, nil)
		checkValues(t, findFilter(config, "edition"), "edition", "PLST")
		checkValues(t, findFilter(config, "number_strict"), "number_strict", "c16-177")
	})

	t.Run("two set codes keep the name search either way round", func(t *testing.T) {
		checkNameSearch(t, "10e neo")
		checkNameSearch(t, "30a 10e")
	})

	// The number survives whole either way; what the set code in front of
	// it decides is that the query is asked as written.
	t.Run("PLST prefixed numbers stay in one piece", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "plst c16-177", nil, nil, nil)
		checkValues(t, findFilter(config, "edition"), "edition", "PLST")
		checkValues(t, findFilter(config, "number_strict"), "number_strict", "c16-177")
	})

	t.Run("set reading wins over prefix reading", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "c16 177", nil, nil, nil)
		checkValues(t, findFilter(config, "edition"), "edition", "C16")
		checkValues(t, findFilter(config, "number"), "number", "177")
	})

	t.Run("ascending numbers still parse as a range", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "neo 1-10", nil, nil, nil)
		checkValues(t, findFilter(config, "edition"), "edition", "NEO")
		elem := findFilter(config, "number_less_than")
		checkValues(t, elem, "number_less_than", "10")
		if len(elem.Subfilters) != 1 || elem.Subfilters[0].Name != "number_greater_than" {
			t.Fatalf("subfilters = %+v, want a single number_greater_than", elem.Subfilters)
		}
	})

	t.Run("shorthand composes with other filters", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "neo 234 f:foil", nil, nil, nil)
		checkValues(t, findFilter(config, "edition"), "edition", "NEO")
		checkValues(t, findFilter(config, "number"), "number", "234")
		checkValues(t, findFilter(config, "finish"), "finish", "foil")
		if len(config.AppliedFilters) != 1 || config.AppliedFilters[0] != "f:foil" {
			t.Errorf("AppliedFilters = %v, want [f:foil]", config.AppliedFilters)
		}
	})

	t.Run("shorthand composes with finish suffixes", func(t *testing.T) {
		// The trailing */&/~ is peeled into a finish filter before the
		// shorthand sees the query, leaving a clean two-token rewrite
		config := parseSearchOptionsNG(backend(), currentPrices(), "neo 123*", nil, nil, nil)
		checkValues(t, findFilter(config, "edition"), "edition", "NEO")
		checkValues(t, findFilter(config, "number"), "number", "123")
		checkValues(t, findFilter(config, "finish"), "finish", "foil")
	})

	t.Run("hash and zero prefixes normalize away", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "neo #234", nil, nil, nil)
		checkValues(t, findFilter(config, "number"), "number", "234")
		config = parseSearchOptionsNG(backend(), currentPrices(), "neo 0234", nil, nil, nil)
		checkValues(t, findFilter(config, "number"), "number", "234")
	})

	// Yu-Gi-Oh prints "INFO-EN067" and a reader types it whole or without
	// the region code; both are the two words "info 067".
	t.Run("a printed number reads as set code and number", func(t *testing.T) {
		for _, query := range []string{"neo-234", "NEO-EN234", "neo-e234"} {
			config := parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil)
			checkValues(t, findFilter(config, "edition"), "edition", "NEO")
			checkValues(t, findFilter(config, "number"), "number", "234")
			if config.CleanQuery != "" {
				t.Errorf("%q: CleanQuery = %q, want empty", query, config.CleanQuery)
			}
		}
	})

	t.Run("a dashed word that is no printed number keeps the name search", func(t *testing.T) {
		for _, query := range []string{"neo-abc234", "neo-en", "neo-234a", "lightning-148", "Will-o'-the-Wisp"} {
			checkNameSearch(t, query)
		}
	})

	t.Run("unknown set code keeps the name search", func(t *testing.T) {
		checkNameSearch(t, "lightning 148")
	})

	t.Run("non numeric second token keeps the name search", func(t *testing.T) {
		checkNameSearch(t, "neo dragon")
	})

	t.Run("ordinal second token keeps the name search", func(t *testing.T) {
		checkNameSearch(t, "neo 4th")
	})

	t.Run("set-code-shaped second token keeps the name search", func(t *testing.T) {
		checkNameSearch(t, "neo 10e")
	})

	t.Run("explicit search mode disables the shorthand", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "neo 234 sm:prefix", nil, nil, nil)
		if findFilter(config, "edition") != nil {
			t.Error("unexpected edition filter")
		}
		if config.CleanQuery != "neo 234" {
			t.Errorf("CleanQuery = %q, want %q", config.CleanQuery, "neo 234")
		}
	})

	// A number saying more than the plain one behind it is asked for as
	// written. cn: reads a number down to that plain one and answers with
	// every printing filed under it, which is the right reading for whoever
	// writes cn: and the wrong one for whoever typed two words: SPG files
	// eight Mana Crypts under 17, and "spg 17a" names exactly one of them.
	t.Run("a suffix asks for the printing wearing it", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "spg 17a", nil, nil, nil)
		checkValues(t, findFilter(config, "edition"), "edition", "SPG")
		checkValues(t, findFilter(config, "number_strict"), "number_strict", "17a")
		if findFilter(config, "number") != nil {
			t.Error("unexpected loose number filter")
		}

		keys, err := searchAndFilter(currentDatastore(), currentPrices(), config)
		if err != nil {
			t.Fatal(err)
		}
		var numbers []string
		seen := map[string]bool{}
		for _, key := range keys {
			co, err := backend().GetUUID(key)
			if err != nil || seen[co.Number] {
				continue
			}
			seen[co.Number] = true
			numbers = append(numbers, co.Number)
		}
		if len(numbers) != 1 || numbers[0] != "17a" {
			t.Errorf("spg 17a reached %v, want only [17a]", numbers)
		}
	})

	// A mark is a suffix like any other: 4ED files Thoughtlace at 107 and
	// Drudge Skeletons at 107†, and cn: answers both.
	t.Run("a mark asks for the marked printing", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "4ed 107†", nil, nil, nil)
		checkValues(t, findFilter(config, "number_strict"), "number_strict", "107†")

		keys, err := searchAndFilter(currentDatastore(), currentPrices(), config)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			co, err := backend().GetUUID(key)
			if err != nil {
				continue
			}
			if co.Number != "107†" {
				t.Errorf("4ed 107† reached #%s", co.Number)
			}
		}
		if len(keys) == 0 {
			t.Error("4ed 107† reached no printing")
		}
	})

	t.Run("a plain number still answers the family", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "spg 17", nil, nil, nil)
		checkValues(t, findFilter(config, "number"), "number", "17")

		keys, err := searchAndFilter(currentDatastore(), currentPrices(), config)
		if err != nil {
			t.Fatal(err)
		}
		numbers := map[string]bool{}
		for _, key := range keys {
			co, err := backend().GetUUID(key)
			if err != nil {
				continue
			}
			numbers[co.Number] = true
		}
		if len(numbers) < 2 {
			t.Errorf("spg 17 reached %d distinct numbers, want the family", len(numbers))
		}
	})

	// A prefixed number is asked as written like any other, and reaches the
	// one printing it names.
	t.Run("a prefixed number reaches its printing", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "plst c16-177", nil, nil, nil)
		keys, err := searchAndFilter(currentDatastore(), currentPrices(), config)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			co, err := backend().GetUUID(key)
			if err != nil {
				continue
			}
			if !strings.EqualFold(co.Number, "C16-177") {
				t.Errorf("plst c16-177 reached #%s", co.Number)
			}
		}
		if len(keys) == 0 {
			t.Error("plst c16-177 reached no printing")
		}
	})

	// Writing cn: out asks for a lettered number as typed, as the
	// shorthand does.
	t.Run("writing cn: asks for a lettered number as typed", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "s:spg cn:17a", nil, nil, nil)
		checkValues(t, findFilter(config, "number"), "number", "17a")
	})

	// ExtractNumberAny drops a # along with the parens and padding it
	// cleans off a vendor's listing, so "#234" arrives as the plain number
	// it means and reads loosely. It is what is left after that which
	// picks the reading, while the token as typed is what gets asked for -
	// so "#17a" is asked for whole, and no card is numbered that.
	t.Run("a hash on a suffixed number is no number at all", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "spg #17a", nil, nil, nil)
		checkValues(t, findFilter(config, "number_strict"), "number_strict", "#17a")

		keys, err := searchAndFilter(currentDatastore(), currentPrices(), config)
		if err != nil {
			t.Fatal(err)
		}
		if len(keys) != 0 {
			t.Errorf("spg #17a reached %d printings, want none", len(keys))
		}
	})

	// NEO carries no 30a. The shorthand used to drop the letter and hand
	// back #30; answering nothing says what is true, and the plain number
	// is still one keystroke away.
	t.Run("a suffix the set does not carry reaches nothing", func(t *testing.T) {
		config := parseSearchOptionsNG(backend(), currentPrices(), "neo 30a", nil, nil, nil)
		checkValues(t, findFilter(config, "number_strict"), "number_strict", "30a")

		keys, err := searchAndFilter(currentDatastore(), currentPrices(), config)
		if err != nil {
			t.Fatal(err)
		}
		if len(keys) != 0 {
			t.Errorf("neo 30a reached %d printings, want none", len(keys))
		}
	})
}

// cn compares a plain query against the plain number, so it finds the
// decorated printings too; a decorated query names its printing either way,
// and cns keeps even a plain query verbatim.
func TestCollectorNumberStrict(t *testing.T) {
	// The loaded game's rules reduce a loose number; an empty backend has none.
	skipWithoutDatastore(t)
	co := &matcher.CardObject{}
	co.Number = "107★"
	co.PlainNumber = "107"

	config := parseSearchOptionsNG(backend(), currentPrices(), "cn:107", nil, nil, nil)
	elem := findNumberFilter(t, config, "number")
	if skip := applyCardFilter(backend(), currentPrices(), "number", elem.Values, co); skip {
		t.Error("cn:107 should match the starred printing")
	}

	config = parseSearchOptionsNG(backend(), currentPrices(), "cn:107★", nil, nil, nil)
	elem = findNumberFilter(t, config, "number")
	if len(elem.Values) != 1 || elem.Values[0] != "107★" {
		t.Errorf("cn should keep a decorated query as typed, got %v", elem.Values)
	}
	plain := &matcher.CardObject{}
	plain.Number = "107"
	plain.PlainNumber = "107"
	if skip := applyCardFilter(backend(), currentPrices(), "number", elem.Values, plain); !skip {
		t.Error("cn:107★ should not match the plain printing")
	}

	config = parseSearchOptionsNG(backend(), currentPrices(), "cns:107★", nil, nil, nil)
	elem = findNumberFilter(t, config, "number_strict")
	if len(elem.Values) != 1 || elem.Values[0] != "107★" {
		t.Errorf("cns should keep the query verbatim, got %v", elem.Values)
	}
	if skip := applyCardFilter(backend(), currentPrices(), "number_strict", elem.Values, co); skip {
		t.Error("cns:107★ should match the starred printing")
	}

	config = parseSearchOptionsNG(backend(), currentPrices(), "cns:107", nil, nil, nil)
	elem = findNumberFilter(t, config, "number_strict")
	if skip := applyCardFilter(backend(), currentPrices(), "number_strict", elem.Values, co); !skip {
		t.Error("cns:107 should not match the starred printing")
	}
}

func findNumberFilter(t *testing.T, config SearchConfig, name string) *FilterElem {
	t.Helper()
	for i := range config.CardFilters {
		if config.CardFilters[i].Name == name {
			return &config.CardFilters[i]
		}
	}
	t.Fatalf("missing %s filter", name)
	return nil
}

func TestStoreSelected(t *testing.T) {
	filters := []FilterPostElem{
		{Name: "empty"},
		{Name: "any", Values: []string{"ck"}},
		{Name: "any", Values: []string{"tcgplayer"}, OnlyForSeller: true},
		{Name: "empty", Values: []string{"abu"}, OnlyForVendor: true},
	}
	tests := []struct {
		shorthand string
		seller    bool
		want      bool
	}{
		{"CK", true, true},
		{"CK", false, true},
		{"TCGPlayer", true, true},
		{"TCGPlayer", false, false},
		{"ABU", true, false},
		{"ABU", false, true},
		{"SCG", true, false},
	}
	for _, tc := range tests {
		got := storeSelected(filters, tc.shorthand, tc.seller)
		if got != tc.want {
			t.Errorf("storeSelected(%q, seller=%v) = %v, want %v", tc.shorthand, tc.seller, got, tc.want)
		}
	}
}

// Which words are a set filter and which are a card's name, decided against
// the datastore the suite already has loaded.
func TestSetFilterNamesNothing(t *testing.T) {
	skipWithoutDatastore(t)
	if _, err := backend().GetSet("LEA"); err != nil {
		t.Skip("this datastore has no LEA")
	}

	for _, tc := range []struct {
		field string
		want  bool
		why   string
	}{
		{"s:LEA", false, "a set that exists is a filter"},
		{"e:LEA", false, "under either spelling of the key"},
		{"edition:LEA", false, "or the long one"},
		{"s:LEA,ARN", false, "and a list of them"},
		{"s:LEA,NOPE", false, "one real code is enough to keep the filter"},
		{"s:P", true, "a set that does not exist is not a filter"},
		{"S:P", true, "whatever case it is written in"},
		{"-s:P", false, "a negated one still answers - it excludes nothing"},
		{"cns:LEA", false, "another key's value is not a set code"},
		{"f:foil", false, "nor is a finish"},
		{"r:mythic", false, "nor a rarity"},
	} {
		t.Run(tc.why, func(t *testing.T) {
			if got := setFilterNamesNothing(backend(), tc.field); got != tc.want {
				t.Errorf("setFilterNamesNothing(%q) = %v, want %v", tc.field, got, tc.want)
			}
		})
	}

	// The parse asks it too: the words stay in the query rather than
	// becoming an edition filter no printing is in.
	config := parseSearchOptionsNG(backend(), currentPrices(), "S:P Little Knight", nil, nil, nil)
	for _, filter := range config.CardFilters {
		if filter.Name == "edition" {
			t.Errorf("S:P was read as an edition filter %v", filter.Values)
		}
	}
}

// A card whose name is filter syntax is reached by every route that names it.
//
// Yu-Gi-Oh names a card S:P Little Knight. The parser took its opening for
// s:P, an edition no printing is in, and lifted it out of the query - so the
// name a person typed found nothing, and so did the query the site writes for
// each result, which is that same name with the card's own filters after it.
//
// The queries are run rather than the predicate asked, because a check written
// against the predicate passes while the search is broken.
func TestNameThatIsFilterSyntaxIsStillFound(t *testing.T) {
	t.Parallel()
	for game := range gameDatastores {
		t.Run(string(game), func(t *testing.T) {
			t.Parallel()
			ds := gameDatastore(t, game)

			var checked int
			for _, uuid := range ds.backend.GetUUIDs() {
				co, err := ds.backend.GetUUID(uuid)
				if err != nil || co.Sealed || !re.MatchString(co.Name) {
					continue
				}
				checked++

				// The name alone, the way a person searches for it, and the
				// query the site writes to link this very printing.
				//
				// A printing with no number is left to the first of those: its
				// genQuery carries a bare "cns:" that no filter matches, so the
				// two characters stay in the query and spoil the name. That is
				// genQuery's own fault and predates this - 136 Yu-Gi-Oh
				// printings are numberless - and is not what this fixes.
				queries := []string{co.Name}
				if co.Number != "" {
					queries = append(queries, genQuery(co))
				}
				for _, query := range queries {
					keys, err := searchAndFilter(ds, currentPrices(), parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil))
					if err != nil {
						t.Errorf("%q does not run: %v", query, err)
						continue
					}
					var found bool
					for _, key := range keys {
						if key == uuid {
							found = true
							break
						}
					}
					if !found {
						t.Errorf("%q does not find %s, %s #%s (%d results)",
							query, uuid, co.SetCode, co.Number, len(keys))
					}
				}
			}
			t.Logf("%d printings named like a filter, every route to them answering", checked)
		})
	}
}

// gameDatastores names each game by the variable its datastore path lives in.
// They are local builds, so a run without them skips rather than bundling a
// trimmed copy of any of them.
var gameDatastores = map[matcher.Game]string{
	"lorcana":       "LORCANA_PATH",
	"riftbound":     "RIFTBOUND_PATH",
	"onepiece":      "ONEPIECE_PATH",
	"pokemon":       "POKEMON_PATH",
	"yugioh":        "YUGIOH_PATH",
	"fleshandblood": "FLESHANDBLOOD_PATH",
	"gundam":        "GUNDAM_PATH",
	"palworld":      "PALWORLD_PATH",
}

// gameLoads opens each game's datastore once a run, on first use. What they
// build is read-only, so the tests below share it and run side by side, after
// the package's sequential tests.
var gameLoads = func() map[matcher.Game]func() (*datastore, error) {
	loads := map[matcher.Game]func() (*datastore, error){}
	for game, envVar := range gameDatastores {
		loads[game] = sync.OnceValues(func() (*datastore, error) {
			f, err := os.Open(os.Getenv(envVar))
			if err != nil {
				return nil, err
			}
			defer f.Close()
			b, err := matcher.Open(game, f)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", game, err)
			}
			return testSite.newDatastore(b, time.Now()), nil
		})
	}
	return loads
}()

// gameDatastore returns the game's shared datastore, skipping the test when
// the variable naming it is unset.
func gameDatastore(t *testing.T, game matcher.Game) *datastore {
	t.Helper()
	envVar := gameDatastores[game]
	if os.Getenv(envVar) == "" {
		t.Skip(envVar + " is not set")
	}
	ds, err := gameLoads[game]()
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

// Whenever the shorthand tightens a number, the tightened query has to reach
// the printing it named - in every game the site is deployed for, not only
// the one the suite loads.
//
// The tightening hands the number to a filter comparing it against the number
// as the catalog writes it, and a miss there is not a wider answer but no
// answer at all. That is why the token is asked for as typed: ExtractNumberAny
// strips a catalog's padding (Pokemon's 074a becomes 74a) and reduces a
// number rather than trimming it (One Piece's ST01-001 becomes ST01-1), and
// neither is a number the catalog writes.
//
// Only the printings this change tightens are checked, because they are the
// only ones it answers for - Palworld's shorthand, for one, already reaches
// nothing on master. And it runs the real queries rather than reasoning about
// the predicate, because a check written against the predicate passed while
// the search was broken.
func TestShorthandTighteningReachesItsPrintingInEveryGame(t *testing.T) {
	t.Parallel()
	for game := range gameDatastores {
		t.Run(string(game), func(t *testing.T) {
			t.Parallel()
			ds := gameDatastore(t, game)

			var tightened int
			for _, uuid := range ds.backend.GetUUIDs() {
				co, err := ds.backend.GetUUID(uuid)
				if err != nil || co.Sealed || co.SetCode == "" || co.Number == "" {
					continue
				}
				if matcher.ExtractNumberAny(co.Number) == "" ||
					!strings.ContainsFunc(co.Number, isNotDigit) {
					continue
				}
				_, err = ds.backend.GetSet(co.SetCode)
				if err != nil {
					continue
				}
				tightened++

				query := co.SetCode + " " + co.Number
				keys, err := searchAndFilter(ds, currentPrices(), parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil))
				if err != nil {
					t.Errorf("%s: %q: %v", game, query, err)
					continue
				}
				if len(keys) == 0 {
					t.Errorf("%s: %q was tightened and reaches no printing", game, query)
				}
				if tightened >= 50 {
					break
				}
			}
			// A number typed without its padding is not checked: no printing
			// carries it, so it reaches nothing, the same answer "neo 30a"
			// gets and for the same reason. 54 of Pokemon's numbers and 88 of
			// Palworld's can be typed that way.
			t.Logf("%-14s %d tightened numbers checked", game, tightened)
		})
	}
}

// A lettered cn: number names a printing, in every game: it reaches the card
// numbered that way and nothing numbered otherwise. Flesh and Blood's
// cn:HNT222 used to be reduced to 222 and reach every set's card 222.
func TestLetteredNumberReachesItsPrintingInEveryGame(t *testing.T) {
	t.Parallel()
	for game := range gameDatastores {
		t.Run(string(game), func(t *testing.T) {
			t.Parallel()
			ds := gameDatastore(t, game)

			var checked int
			for _, uuid := range ds.backend.GetUUIDs() {
				co, err := ds.backend.GetUUID(uuid)
				// A query ending in & * ~ or ` asks for a finish, so
				// Riftbound's 227* is read as 227 in foil.
				if err != nil || co.Sealed || co.Number == "" ||
					!strings.ContainsFunc(co.Number, isNotDigit) ||
					strings.ContainsAny(co.Number, ",: ") ||
					strings.ContainsAny(co.Number[len(co.Number)-1:], "&*~`") {
					continue
				}
				checked++

				query := "cn:" + co.Number
				keys, err := searchAndFilter(ds, currentPrices(), parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil))
				if err != nil {
					t.Errorf("%s: %q: %v", game, query, err)
					continue
				}
				if !slices.Contains(keys, uuid) {
					t.Errorf("%s: %q does not reach its printing", game, query)
				}
				for _, key := range keys {
					other, err := ds.backend.GetUUID(key)
					if err != nil {
						continue
					}
					if !strings.EqualFold(other.Number, co.Number) &&
						!strings.EqualFold(other.PlainNumber, co.Number) {
						t.Errorf("%s: %q reached #%s", game, query, other.Number)
						break
					}
				}
				if checked >= 50 {
					break
				}
			}
			t.Logf("%-14s %d lettered numbers checked", game, checked)
		})
	}
}

// A number typed with the set total its card prints, "222/236", reaches that
// printing and only printings carrying both, in every game whose cards print
// a total.
func TestNumberWithTotalReachesItsPrintingInEveryGame(t *testing.T) {
	t.Parallel()
	for game := range gameDatastores {
		t.Run(string(game), func(t *testing.T) {
			t.Parallel()
			ds := gameDatastore(t, game)

			var checked int
			for _, uuid := range ds.backend.GetUUIDs() {
				co, err := ds.backend.GetUUID(uuid)
				if err != nil || co.Sealed || co.Number == "" || co.SetTotal == "" ||
					strings.Contains(co.Number+co.SetTotal, "/") {
					continue
				}
				checked++

				// Bare only where it has a digit, so a word with a slash in
				// it is still read as a name.
				query := co.Number + "/" + co.SetTotal
				if !strings.ContainsAny(query, "0123456789") {
					query = "cn:" + query
				}
				keys, err := searchAndFilter(ds, currentPrices(), parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil))
				if err != nil {
					t.Errorf("%q: %v", query, err)
					continue
				}
				if !slices.Contains(keys, uuid) {
					t.Errorf("%q does not reach %s %s", query, co.SetCode, co.Name)
				}
				for _, key := range keys {
					hit, err := ds.backend.GetUUID(key)
					if err != nil {
						continue
					}
					sameNumber := strings.EqualFold(hit.Number, co.Number) ||
						strings.EqualFold(hit.PlainNumber, co.PlainNumber)
					if !sameNumber || plainTotal(hit.SetTotal) != plainTotal(co.SetTotal) {
						t.Errorf("%q reaches %s %s #%s/%s", query, hit.SetCode, hit.Name, hit.Number, hit.SetTotal)
					}
				}
			}
			t.Logf("%-14s %d numbers with a total checked", game, checked)
		})
	}
}

// A number typed the way its card prints it, "INFO-EN067", reaches that
// printing and no other in every game whose numbers carry their set's code:
// LOB-E027 is not LOB-027, though both are ordinal 27. Typed without its
// region, "info-067", it reaches the printing too, unless a card of the set
// carries that very number. A number carrying another set's code, as Magic's
// List and One Piece's promos do, is read as that other set's card and is not
// checked.
func TestPrintedNumberReachesItsPrintingInEveryGame(t *testing.T) {
	// The printings each number has to reach, and nothing else.
	examples := map[matcher.Game]map[string]string{
		"yugioh":   {"LOB-E027": "The Furious Sea King", "LOB-027": "Aqua Madoor", "info-067": "That's 10!"},
		"gundam":   {"GD01-001": "Gundam"},
		"onepiece": {"OP03-003": "Izo"},
	}

	t.Parallel()
	for game := range gameDatastores {
		t.Run(string(game), func(t *testing.T) {
			t.Parallel()
			ds := gameDatastore(t, game)

			for query, name := range examples[game] {
				_, hits := searchHits(t, ds, query)
				if len(hits) == 0 {
					t.Errorf("%q reaches nothing", query)
				}
				for _, hit := range hits {
					if hit.Name != name {
						t.Errorf("%q reaches %s %s %s, not %s", query, hit.SetCode, hit.Number, hit.Name, name)
					}
				}
			}

			var checked int
			for _, uuid := range ds.backend.GetUUIDs() {
				co, err := ds.backend.GetUUID(uuid)
				if err != nil || co.Sealed {
					continue
				}
				split, printed := splitPrintedNumber(ds.backend, co.Number)
				if !printed || !strings.EqualFold(split[0], co.SetCode) ||
					matcher.ExtractNumberAny(split[1]) == "" {
					continue
				}
				checked++

				keys, hits := searchHits(t, ds, co.Number)
				if !slices.Contains(keys, uuid) {
					t.Errorf("%q does not reach %s", co.Number, co.Name)
				}
				for _, hit := range hits {
					if !strings.EqualFold(hit.Number, co.Number) {
						t.Errorf("%q reaches %s %s %s", co.Number, hit.SetCode, hit.Number, hit.Name)
					}
				}

				ordinal := split[0] + "-" + split[1]
				if setPrintsNumber(ds.backend, split[0], ordinal) {
					continue
				}
				keys, _ = searchHits(t, ds, ordinal)
				if !slices.Contains(keys, uuid) {
					t.Errorf("%q does not reach %s", ordinal, co.Name)
				}
			}
			t.Logf("%-14s %d printed numbers checked", game, checked)
		})
	}
}

// searchHits runs a query and returns the keys it reaches with their cards.
func searchHits(t *testing.T, ds *datastore, query string) ([]string, []*matcher.CardObject) {
	t.Helper()
	keys, err := searchAndFilter(ds, currentPrices(), parseSearchOptionsNG(ds.backend, currentPrices(), query, nil, nil, nil))
	if err != nil {
		t.Errorf("%q: %v", query, err)
	}
	var hits []*matcher.CardObject
	for _, key := range keys {
		hit, err := ds.backend.GetUUID(key)
		if err == nil {
			hits = append(hits, hit)
		}
	}
	return keys, hits
}

// A number typed alone or after a name reaches what cn: does in every game,
// padded the way Pokemon pads it or not, unless a card is named by it:
// Yu-Gi-Oh's "7", or a name holds the words: "skyscraper 2".
func TestBareNumberInEveryGame(t *testing.T) {
	t.Parallel()
	// The cn: query each number reaches what, or "" for a name.
	examples := map[matcher.Game]map[string]string{
		"pokemon": {"017": "cn:17", "17": "cn:17", "#123": "cn:123", "charizard 4": "charizard cn:4"},
		"lorcana": {"204": "cn:204"},
		"yugioh":  {"7": "", "skyscraper 2": ""},
		"gundam":  {"ptolemaios 2": "", "gundam 02": ""},
	}
	for game, queries := range examples {
		t.Run(string(game), func(t *testing.T) {
			t.Parallel()
			ds := gameDatastore(t, game)
			checkBareNumbersAgreeWithSeed(t, ds)
			checkNumberedNamesStayNames(t, ds)
			for query, as := range queries {
				config := parseSearchQuery(ds, currentPrices(), query, nil, nil, nil)
				if as == "" {
					if config.CleanQuery != query || len(config.CardFilters) != 0 {
						t.Errorf("%q is not read as a name: %+v", query, config.CardFilters)
					}
					continue
				}
				got, err := searchAndFilter(ds, currentPrices(), config)
				if err != nil {
					t.Fatalf("%q: %v", query, err)
				}
				want, err := searchAndFilter(ds, currentPrices(), parseSearchQuery(ds, currentPrices(), as, nil, nil, nil))
				if err != nil || len(want) == 0 {
					t.Fatalf("%q reaches nothing: %v", as, err)
				}
				slices.Sort(got)
				slices.Sort(want)
				if !slices.Equal(got, want) {
					t.Errorf("%q reaches %d cards, %q reaches %d", query, len(got), as, len(want))
				}
			}
		})
	}
}

// TestCollectorNumberPlainForm pins a loose number query to the plain number
// the loaded game reduces to. The query was folded by the search itself out
// of the Magic suffix constants, which is a game's vocabulary in a filter
// serving nine of them, and which spelled the phi in a case no number carries
// so that "cn:635Φ" reached nothing.
func TestCollectorNumberPlainForm(t *testing.T) {
	skipWithoutDatastore(t)
	for _, tt := range []struct {
		desc, query, number, original string
		want                          bool
	}{
		{
			desc:  "the number the card prints reaches it",
			query: "cn:635Φ", number: "635Φ", original: "635", want: true,
		},
		{
			desc:  "and so does the plain number behind the mark",
			query: "cn:635", number: "635Φ", original: "635", want: true,
		},
		{
			desc:  "the letters that name a printing read the same way",
			query: "cn:139s", number: "139s", original: "139", want: true,
		},
		{
			desc:  "a number a game writes with a slash of its own is not cut",
			query: "cn:AAZ030//AAZ031", number: "AAZ030//AAZ031",
			original: "AAZ030//AAZ031", want: true,
		},
		{
			desc:  "and another number is still refused",
			query: "cn:636", number: "635Φ", original: "635", want: false,
		},
		{
			desc:  "a number written with its set code reaches that printing",
			query: "cn:hnt222", number: "HNT222", original: "222", want: true,
		},
		{
			desc:  "and not the same ordinal in another set",
			query: "cn:hnt222", number: "MST222", original: "222", want: false,
		},
		{
			desc:  "nor does a letter tail reach the printing without it",
			query: "cn:139s", number: "139", original: "139", want: false,
		},
		{
			desc:  "a lettered number still reaches the plain form the game keeps",
			query: "cn:ogn-001", number: "OGN-001*", original: "OGN-001", want: true,
		},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			co := &matcher.CardObject{}
			co.Number = tt.number
			co.PlainNumber = tt.original

			config := parseSearchOptionsNG(backend(), currentPrices(), tt.query, nil, nil, nil)
			elem := findNumberFilter(t, config, "number")
			skip := applyCardFilter(backend(), currentPrices(), "number", elem.Values, co)
			if skip == tt.want {
				t.Errorf("%s against %q: matched=%v, want %v",
					tt.query, tt.number, !skip, tt.want)
			}
		})
	}
}

// TestCollectorNumberStrictIsVerbatim pins the strict query to the number as
// the catalog writes it. It used to have its padding trimmed like a loose
// one, so "cns:021" asked for 21 and reached no card of the 8,531 Pokemon
// numbers written with the padding their face carries.
func TestCollectorNumberStrictIsVerbatim(t *testing.T) {
	for _, tt := range []struct {
		desc, query, number string
		want                bool
	}{
		{"the number as written reaches the printing", "cns:021", "021", true},
		{"and the plain number does not", "cns:21", "021", false},
		{"a mark is kept rather than trimmed", "cns:107★", "107★", true},
		{"so the plain number misses the marked printing", "cns:107", "107★", false},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			co := &matcher.CardObject{}
			co.Number = tt.number
			co.PlainNumber = tt.number

			config := parseSearchOptionsNG(backend(), currentPrices(), tt.query, nil, nil, nil)
			elem := findNumberFilter(t, config, "number_strict")
			skip := applyCardFilter(backend(), currentPrices(), "number_strict", elem.Values, co)
			if skip == tt.want {
				t.Errorf("%s against %q: matched=%v, want %v",
					tt.query, tt.number, !skip, tt.want)
			}
		})
	}
}

// TestCollectorNumberWithTotal pins a number written with the set total its
// card prints, "222/236", to cards carrying both. Pokemon and Lorcana print
// no set code on their cards, so the total is what tells one 222 from
// another.
func TestCollectorNumberWithTotal(t *testing.T) {
	skipWithoutDatastore(t)
	for _, tt := range []struct {
		desc, query, number, total string
		want                       bool
	}{
		{"the number and total reach the card", "cn:222/236", "222", "236", true},
		{"and so does the bare query", "222/236", "222", "236", true},
		{"or the bare query after a name", "Mewtwo 222/236", "222", "236", true},
		{"padding on either side is dropped", "cn:#0222/0236", "222", "236", true},
		{"a total with letters is compared folded", "cn:TG01/tg30", "TG01", "TG30", true},
		{"another total is refused", "222/236", "222", "214", false},
		{"so is a card printing no total", "222/236", "222", "", false},
		{"a number in the list without one still matches", "cn:1/102,222", "222", "214", true},
		{"a number written with a slash matches whole", "cn:MON219/MON220", "MON219/MON220", "", true},
	} {
		t.Run(tt.desc, func(t *testing.T) {
			co := &matcher.CardObject{}
			co.Number = tt.number
			co.PlainNumber = tt.number
			co.SetTotal = tt.total

			config := parseSearchOptionsNG(backend(), currentPrices(), tt.query, nil, nil, nil)
			elem := findNumberFilter(t, config, "number_total")
			skip := applyCardFilter(backend(), currentPrices(), "number_total", elem.Values, co)
			if skip == tt.want {
				t.Errorf("%s against %s/%s: matched=%v, want %v",
					tt.query, tt.number, tt.total, !skip, tt.want)
			}
		})
	}
}

// TestBareNumberAgreesWithTheSeed checks bareNumberFilters against Magic's
// catalog; TestBareNumberInEveryGame does the same for the other games.
func TestBareNumberAgreesWithTheSeed(t *testing.T) {
	skipWithoutDatastore(t)
	checkBareNumbersAgreeWithSeed(t, testSite.datastore())
}

// checkBareNumbersAgreeWithSeed reads every number the catalog carries alone
// and checks that bareNumberFilters takes it as its cn:/cns: term parses, and
// exactly when searchAndFilter's number seed finds a card for that term.
func checkBareNumbersAgreeWithSeed(t *testing.T, ds *datastore) {
	t.Helper()
	b := ds.backend
	var checked, failed int
	for _, index := range []map[string][]string{ds.numbers.loose, ds.numbers.strict} {
		for number := range index {
			if !writtenAsNumber(number) || typesSetTotal(number) {
				continue
			}
			checked++
			got := bareNumberFilters(b, ds.numbers, number)
			var want []FilterElem
			term := numberTerm(b, number)
			_, named := b.SearchEquals(number)
			if term != "" && named != nil {
				parsed := parseSearchOptionsNG(b, currentPrices(), term, nil, nil, nil).CardFilters
				uuids, _ := numberSeedUUIDs(ds.numbers, parsed)
				if len(uuids) != 0 {
					want = parsed
				}
			}
			same := len(got) == len(want) && (len(got) == 0 ||
				got[0].Name == want[0].Name && slices.Equal(got[0].Values, want[0].Values))
			if !same {
				failed++
				if failed <= 10 {
					t.Errorf("%q reads as %+v, its term %q as %+v", number, got, term, want)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no numbers checked")
	}
	if failed > 0 {
		t.Errorf("%d of %d numbers disagree", failed, checked)
	}
}

// A number typed alone is a collector number: "123" reaches what cn:123
// does, though 123 is a TCGplayer product id too, which id:123 still reaches.
// A number no card carries is still read as the id it can be.
func TestBareNumberIsACollectorNumber(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()
	search := func(config SearchConfig) []string {
		t.Helper()
		keys, err := searchAndFilter(ds, currentPrices(), config)
		if err != nil {
			t.Fatalf("%q: %v", config.CleanQuery, err)
		}
		slices.Sort(keys)
		return keys
	}
	typed := func(query, scope string) []string {
		t.Helper()
		config := parseSearchQuery(ds, currentPrices(), query, nil, nil, nil)
		applySearchScope(&config, scopeConfig(ds, currentPrices(), scope, false, false))
		return search(config)
	}

	for _, tt := range []struct{ query, scope, as string }{
		{"123", "", "cn:123"},
		{"#123", "", "cn:123"},
		{"0123", "", "cn:123"},
		{"17a", "", "cns:17a"},
		{"1★", "", "cns:1★"},
		{"123*", "", "cn:123 f:foil"},
		{"s:mmq 123", "", "s:mmq cn:123"},
		{"123", "s:LTR", "s:ltr cn:123"},
		{"", "123", "cn:123"},
	} {
		want := typed(tt.as, "")
		if len(want) == 0 {
			t.Fatalf("%q reaches nothing", tt.as)
		}
		if got := typed(tt.query, tt.scope); !slices.Equal(got, want) {
			t.Errorf("%q pinned %q reaches %d cards, %q reaches %d", tt.query, tt.scope, len(got), tt.as, len(want))
		}
	}

	// A pinned number no card carries is no filter, which the bar reports.
	if len(ds.numbers.loose["99999"]) != 0 {
		t.Fatal("a card carries 99999")
	}
	if pinned := scopeFilters(ds, currentPrices(), "99999", false, false); pinned != nil {
		t.Errorf("pinned 99999 is %+v, want no filter", pinned)
	}

	// A TCGplayer id that is also a collector number, and one that is not.
	var carried, uncarried string
	for _, uuid := range ds.backend.GetUUIDs() {
		co, err := ds.backend.GetUUID(uuid)
		if err != nil || slices.Contains(filteredEditions, co.SetCode) {
			continue
		}
		id := co.Identifiers["tcgplayerProductId"]
		if id == "" || ds.backend.ConvertID(matcher.IDSpaceTCGplayer, id) != uuid {
			continue
		}
		numbered := len(ds.numbers.loose[id]) != 0 || len(ds.numbers.strict[id]) != 0
		if numbered && carried == "" {
			carried = id
		} else if !numbered && uncarried == "" {
			uncarried = id
		}
	}
	if carried == "" || uncarried == "" {
		t.Fatalf("no TCGplayer ids to check: %q %q", carried, uncarried)
	}

	if config := parseSearchQuery(ds, currentPrices(), carried, nil, nil, nil); config.SearchMode == "hashing" {
		t.Errorf("%q is read as a TCGplayer id, not a collector number", carried)
	}
	idlookup := parseSearchQuery(ds, currentPrices(), "id:"+carried, nil, nil, nil)
	if len(idlookup.CardFilters) != 1 || idlookup.CardFilters[0].Name != "idlookup" {
		t.Errorf("id:%s is not an id lookup: %+v", carried, idlookup.CardFilters)
	}
	uuid := ds.backend.ConvertID(matcher.IDSpaceTCGplayer, uncarried)
	if config := parseSearchQuery(ds, currentPrices(), uncarried, nil, nil, nil); !slices.Equal(config.UUIDs, []string{uuid}) {
		t.Errorf("%q reaches %v, want the TCGplayer id's %s", uncarried, config.UUIDs, uuid)
	}

	// A sealed search reads a number that is no id as words of a product's
	// name, though cards carry it as their collector number.
	var word string
	for _, uuid := range ds.backend.GetSealedUUIDs() {
		co, err := ds.backend.GetUUID(uuid)
		if err != nil {
			continue
		}
		for _, field := range strings.Fields(co.Name) {
			if word == "" && writtenAsNumber(field) && len(ds.numbers.loose[field]) != 0 &&
				externalUUID(ds.backend, field) == "" {
				word = field
			}
		}
	}
	if word == "" {
		t.Fatal("no sealed product names a number a card carries")
	}
	sealed := parseSearchPage(ds, currentPrices(), word, true, false, nil, nil, nil)
	sealed.SearchMode = "sealed"
	if keys, err := searchAndFilter(ds, currentPrices(), sealed); err != nil || len(keys) == 0 {
		t.Errorf("sealed %q reaches no product: %v", word, err)
	}
	if pinned := scopeFilters(ds, currentPrices(), word, true, false); pinned != nil {
		t.Errorf("sealed pinned %q is %+v, want no filter", word, pinned)
	}

	// Without the snapshot a number is an id or a name, and the bot embeds
	// the product its id names.
	carriedUUID := ds.backend.ConvertID(matcher.IDSpaceTCGplayer, carried)
	if config := parseSearchOptionsNG(ds.backend, currentPrices(), carried, nil, nil, nil); !slices.Equal(config.UUIDs, []string{carriedUUID}) {
		t.Errorf("%q without the snapshot reaches %v, want the TCGplayer id's %s", carried, config.UUIDs, carriedUUID)
	}
	if config := parseSearchOptionsNG(ds.backend, currentPrices(), "17a", nil, nil, nil); config.CleanQuery != "17a" || len(config.CardFilters) != 0 {
		t.Errorf("17a without the snapshot is %q %+v, want a name", config.CleanQuery, config.CardFilters)
	}
	if res, msg := parseMessage(ds, currentPrices(), carried, false); res == nil || res.Invalid || res.CardID != carriedUUID {
		t.Errorf("the bot reads %q as %+v %q, want its product %s", carried, res, msg, carriedUUID)
	}
}

// A number typed after a card's name narrows the name as cn: would:
// "command tower 7029" reaches what "command tower cn:7029" does. A name
// that ends in a number stays that name.
func TestNameThenNumber(t *testing.T) {
	skipWithoutDatastore(t)
	ds := testSite.datastore()
	for _, tt := range []struct{ query, as string }{
		{"command tower 7029", "command tower cn:7029"},
		{"llanowar elves 1", "llanowar elves cn:1"},
		{"lightning bolt 141*", "lightning bolt cn:141 f:foil"},
		{"command tower 7029 s:sld", "command tower cn:7029 s:sld"},
	} {
		want, err := searchAndFilter(ds, currentPrices(), parseSearchQuery(ds, currentPrices(), tt.as, nil, nil, nil))
		if err != nil || len(want) == 0 {
			t.Fatalf("%q reaches nothing: %v", tt.as, err)
		}
		got, err := searchAndFilter(ds, currentPrices(), parseSearchQuery(ds, currentPrices(), tt.query, nil, nil, nil))
		if err != nil {
			t.Fatalf("%q: %v", tt.query, err)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%q reaches %d cards, %q reaches %d", tt.query, len(got), tt.as, len(want))
		}
	}

	// A number another card carries, but no card of the name, is a miss,
	// with no card of a longer name pulled in.
	miss := parseSearchQuery(ds, currentPrices(), "lightning bolt 7029", nil, nil, nil)
	if len(miss.CardFilters) == 0 {
		t.Errorf("lightning bolt 7029 is not split: %q", miss.CleanQuery)
	}
	if keys, err := searchAndFilter(ds, currentPrices(), miss); err != nil || len(keys) != 0 {
		t.Errorf("lightning bolt 7029 reaches %d cards: %v", len(keys), err)
	}

	// The start of a longer name stays a name: Pyromancy 101.
	prefix := parseSearchQuery(ds, currentPrices(), "pyromancy 10", nil, nil, nil)
	if len(prefix.CardFilters) != 0 {
		t.Errorf("pyromancy 10 is read as %q %+v", prefix.CleanQuery, prefix.CardFilters)
	}

	checkNumberedNamesStayNames(t, ds)

	// A number no card carries, or no snapshot, leaves the query a name.
	if len(ds.numbers.loose["99999"]) != 0 {
		t.Fatal("a card carries 99999")
	}
	for _, config := range []SearchConfig{
		parseSearchQuery(ds, currentPrices(), "command tower 99999", nil, nil, nil),
		parseSearchOptionsNG(ds.backend, currentPrices(), "command tower 7029", nil, nil, nil),
	} {
		if len(config.CardFilters) != 0 {
			t.Errorf("%q is read as %+v, want a name", config.CleanQuery, config.CardFilters)
		}
	}
}

// checkNumberedNamesStayNames checks that every card name ending in a
// number, "Overseer of Vault 76", is searched as that name.
func checkNumberedNamesStayNames(t *testing.T, ds *datastore) {
	t.Helper()
	seen := map[string]bool{}
	for _, uuid := range ds.backend.GetUUIDs() {
		co, err := ds.backend.GetUUID(uuid)
		if err != nil || seen[co.Name] {
			continue
		}
		seen[co.Name] = true
		tokens := strings.Fields(co.Name)
		if len(tokens) < 2 || !writtenAsNumber(tokens[len(tokens)-1]) {
			continue
		}
		config := parseSearchQuery(ds, currentPrices(), co.Name, nil, nil, nil)
		if len(config.CardFilters) != 0 || (config.SearchMode != "" && !config.DefaultMode) {
			t.Errorf("%q is read as %q %+v", co.Name, config.CleanQuery, config.CardFilters)
		}
	}
}

// TestPatternKeepsItsBrackets pins the brackets to the pattern. They used to
// be trimmed off the sides of a name pattern along with the quotes, which
// reads a pair as a wrapper: a matched pair is no wrapper, since "(635)"
// already matches what "635" matches, and half a pair is a pattern that
// cannot compile and so answers for no card at all.
func TestPatternKeepsItsBrackets(t *testing.T) {
	for _, tt := range []struct {
		query, filter, want string
	}{
		{`namee:"^Toxin"`, "name_regexp", "^Toxin"},
		{`namee:^Toxin`, "name_regexp", "^Toxin"},
		{`namee:(Toxin)(Sliver)`, "name_regexp", "(Toxin)(Sliver)"},
		{`namee:(Toxin|Plague)`, "name_regexp", "(Toxin|Plague)"},
		{`cne:(6|7)5`, "number_regexp", "(6|7)5"},
		{`cne:"635"`, "number_regexp", "635"},
		{`cne:(00)?635`, "number_regexp", "(00)?635"},
		{`ee:"^Secret"`, "edition_regexp", "^Secret"},
		{`ee:(Secret|Special)`, "edition_regexp", "(Secret|Special)"},
	} {
		t.Run(tt.query, func(t *testing.T) {
			config := parseSearchOptionsNG(backend(), currentPrices(), tt.query, nil, nil, nil)
			var elem *FilterElem
			for i := range config.CardFilters {
				if config.CardFilters[i].Name == tt.filter {
					elem = &config.CardFilters[i]
				}
			}
			if elem == nil {
				t.Fatalf("missing %s filter", tt.filter)
			}
			if elem.Values[0] != tt.want {
				t.Errorf("pattern = %q, want %q", elem.Values[0], tt.want)
			}
			if elem.Regexp == nil {
				t.Errorf("pattern %q did not compile", elem.Values[0])
			}
		})
	}
}

// TestPatternWithBracketsMatches walks the whole way through, so the pattern
// is graded on the card it reaches rather than on how it is spelled.
func TestPatternWithBracketsMatches(t *testing.T) {
	co := &matcher.CardObject{}
	co.Number = "635"
	co.Name = "Toxin Sliver"
	co.Edition = "Secret Lair Drop"
	co.SetCode = "SLD"

	for _, tt := range []struct {
		query, filter string
		wantMatch     bool
	}{
		// "(6|7)5" is six-or-seven then five, so it reaches 65 and 75 and
		// not 635 - the point being that it compiles and answers at all,
		// where trimming its brackets left it answering for nothing.
		{`cne:(6|7)35`, "number_regexp", true},
		{`cne:(8|9)35`, "number_regexp", false},
		{`cne:(00)?635`, "number_regexp", true},
		{`namee:^(Toxin)`, "name_regexp", true},
		{`namee:"^Toxin"`, "name_regexp", true},
		{`ee:(Secret|Special)`, "edition_regexp", true},
		{`se:^SLD$`, "edition_regexp", true},
		{`se:^sld$`, "edition_regexp", false},
		{`se:^SLX$`, "edition_regexp", false},
	} {
		t.Run(tt.query, func(t *testing.T) {
			config := parseSearchOptionsNG(backend(), currentPrices(), tt.query, nil, nil, nil)
			var elem *FilterElem
			for i := range config.CardFilters {
				if config.CardFilters[i].Name == tt.filter {
					elem = &config.CardFilters[i]
				}
			}
			if elem == nil {
				t.Fatalf("missing %s filter", tt.filter)
			}
			if match := !cardFilterRegexp(elem.Name, elem.Regexp, co); match != tt.wantMatch {
				t.Errorf("%s matched=%v, want %v", tt.query, match, tt.wantMatch)
			}
		})
	}
}

// The scanner needs no datastore: it reads text.
func TestSplitQueryPlain(t *testing.T) {
	pools, protected, rest := splitQuery("Dark Ritual s:LEA f:foil")
	if len(pools) != 0 || len(protected) != 0 || rest != "Dark Ritual s:LEA f:foil" {
		t.Fatalf("plain query changed: %v %v %q", pools, protected, rest)
	}
}

func TestSplitQueryPools(t *testing.T) {
	tests := []struct {
		query string
		pools []poolSpan
		rest  string
	}{
		{
			`r:mythic in:(contents:"Commander Legends Collector Booster")`,
			[]poolSpan{{Raw: `in:(contents:"Commander Legends Collector Booster")`, Value: `contents:"Commander Legends Collector Booster"`, Paren: true}},
			"r:mythic " + poolMark,
		},
		{
			"in:(in:(s:CMR) r:rare) sm:any dragon",
			[]poolSpan{{Raw: "in:(in:(s:CMR) r:rare)", Value: "in:(s:CMR) r:rare", Paren: true}},
			poolMark + " sm:any dragon",
		},
		{
			"in:(s:CMR r:rare",
			[]poolSpan{{Raw: "in:(s:CMR r:rare", Value: "s:CMR r:rare", Paren: true}},
			poolMark,
		},
		{
			`in:("Fourth Edition" r:rare) x`,
			[]poolSpan{{Raw: `in:("Fourth Edition" r:rare)`, Value: `"Fourth Edition" r:rare`, Paren: true}},
			poolMark + " x",
		},
		{
			`in:(s:"A (B)")`,
			[]poolSpan{{Raw: `in:(s:"A (B)")`, Value: `s:"A (B)"`, Paren: true}},
			poolMark,
		},
		// A bare quote whose closing quote comes after the next paren is
		// a character of the subquery; one after a key opens a value.
		{
			`in:(sm:regexp ^"Ach) r:rare`,
			[]poolSpan{{Raw: `in:(sm:regexp ^"Ach)`, Value: `sm:regexp ^"Ach`, Paren: true}},
			poolMark + " r:rare",
		},
		{
			`in:(sm:regexp "Ach) r:rare`,
			[]poolSpan{{Raw: `in:(sm:regexp "Ach)`, Value: `sm:regexp "Ach`, Paren: true}},
			poolMark + " r:rare",
		},

		{
			"r:mythic in:CMR",
			[]poolSpan{{Raw: "in:CMR", Value: "CMR"}},
			"r:mythic " + poolMark,
		},
		{
			`in:"Commander Legends Collector Booster" r:mythic`,
			[]poolSpan{{Raw: `in:"Commander Legends Collector Booster"`, Value: "Commander Legends Collector Booster"}},
			poolMark + " r:mythic",
		},
		{
			"contents:\"X\" -in:(decklist:\"X\")",
			[]poolSpan{{Raw: `-in:(decklist:"X")`, Value: `decklist:"X"`, Paren: true, Negate: true}},
			"contents:\"X\" " + poolMark,
		},
		{
			"IN:(s:CMR) a",
			[]poolSpan{{Raw: "IN:(s:CMR)", Value: "s:CMR", Paren: true}},
			poolMark + " a",
		},
		{
			"in:(s:CMR) in:(r:rare)",
			[]poolSpan{
				{Raw: "in:(s:CMR)", Value: "s:CMR", Paren: true},
				{Raw: "in:(r:rare)", Value: "r:rare", Paren: true},
			},
			poolMark + " " + poolMark,
		},
		// A word that ends in "in:" is not the key.
		{"Merlin: Wise", nil, "Merlin: Wise"},
		// Nothing after the key is an empty value, left to the parser to drop.
		{"in: foo", []poolSpan{{Raw: "in:", Value: ""}}, poolMark + " foo"},
		{"in:()", []poolSpan{{Raw: "in:()", Value: "", Paren: true}}, poolMark},
	}
	for _, tt := range tests {
		pools, protected, rest := splitQuery(tt.query)
		if !slices.Equal(pools, tt.pools) {
			t.Errorf("%q: pools %+v, want %+v", tt.query, pools, tt.pools)
		}
		if len(protected) != 0 {
			t.Errorf("%q: protected %v, want none", tt.query, protected)
		}
		if rest != tt.rest {
			t.Errorf("%q: rest %q, want %q", tt.query, rest, tt.rest)
		}
	}
}

func TestSplitQueryProtectedText(t *testing.T) {
	tests := []struct {
		query     string
		protected []string
		rest      string
	}{
		{`"S:P Little Knight"`, []string{`"S:P Little Knight"`}, " " + protectedMark + " "},
		{`"Dark Ritual" s:LEA`, []string{`"Dark Ritual"`}, " " + protectedMark + "  s:LEA"},
		// A quote after a key is a filter value and stays for the regexp,
		// comma-joined values included.
		{`s:"Fourth Edition"`, nil, `s:"Fourth Edition"`},
		{`s:"A B","C D" x`, nil, `s:"A B","C D" x`},
		{`"S:P Little Knight" s:"Fourth Edition"`, []string{`"S:P Little Knight"`}, " " + protectedMark + "  s:\"Fourth Edition\""},
		// A quote with no partner is a character, and protects nothing.
		{`"Dark Ritual`, nil, `"Dark Ritual`},
		{`"Lightning Bolt s:LEA`, nil, `"Lightning Bolt s:LEA`},
		// Two spans keep their order.
		{`"a b" "c d"`, []string{`"a b"`, `"c d"`}, " " + protectedMark + "   " + protectedMark + " "},
	}
	for _, tt := range tests {
		pools, protected, rest := splitQuery(tt.query)
		if len(pools) != 0 {
			t.Errorf("%q: pools %+v, want none", tt.query, pools)
		}
		if !slices.Equal(protected, tt.protected) {
			t.Errorf("%q: protected %q, want %q", tt.query, protected, tt.protected)
		}
		if rest != tt.rest {
			t.Errorf("%q: rest %q, want %q", tt.query, rest, tt.rest)
		}
	}
}

// A quote after a Pricefall | is the set name the | branch makes a filter
// of, so it stays for the regexp, spaces or not.
func TestSplitQueryPricefall(t *testing.T) {
	for _, query := range []string{`Dark Ritual | "Fourth Edition"`, `Dark Ritual|"Fourth Edition"|32`} {
		pools, protected, rest := splitQuery(query)
		if len(pools) != 0 || len(protected) != 0 || rest != query {
			t.Errorf("%q: pools %v protected %q rest %q, want untouched", query, pools, protected, rest)
		}
	}
	pools, protected, rest := splitQuery(`in:(sm:regexp ^"Ach) r:rare "Dark Ritual"`)
	if len(pools) != 1 || pools[0].Value != `sm:regexp ^"Ach` || !slices.Equal(protected, []string{`"Dark Ritual"`}) || rest != poolMark+" r:rare  "+protectedMark+" " {
		t.Errorf("pool then quoted name: pools %+v protected %q rest %q", pools, protected, rest)
	}
}

func TestRestoreProtected(t *testing.T) {
	marks := " " + protectedMark + "   " + protectedMark + " "
	if got := restoreProtected(marks, []string{`"a b"`, `"c d`}, false); got != "a b c d" {
		t.Errorf("restoreProtected: %q", got)
	}
	if got := restoreProtected(marks, []string{`"a b"`, `"c d`}, true); got != `"a b" "c d` {
		t.Errorf("restoreProtected verbatim: %q", got)
	}
}

// poolFilters returns the pool filters a parse produced.
func poolFilters(config SearchConfig) []FilterElem {
	var out []FilterElem
	for _, f := range config.CardFilters {
		if f.Name == "pool" {
			out = append(out, f)
		}
	}
	return out
}

// A pool carries its sub-parse and nothing in Values, so the edition and
// number seeds do not mistake it for theirs.
func TestParsePoolSubquery(t *testing.T) {
	config := parseSearchOptionsWrapper(`r:mythic in:(s:CMR sm:any dragon)`)
	pools := poolFilters(config)
	if len(pools) != 1 {
		t.Fatalf("pool filters: %d, want 1", len(pools))
	}
	pool := pools[0]
	if pool.Negate || len(pool.Values) != 0 || pool.Pool == nil || pool.Members != nil {
		t.Fatalf("pool filter: %+v", pool)
	}
	if pool.Pool.SearchMode != "any" || pool.Pool.CleanQuery != "dragon" {
		t.Errorf("sub-parse: mode %q query %q", pool.Pool.SearchMode, pool.Pool.CleanQuery)
	}
	if !slices.Contains(filterNames(pool.Pool.CardFilters), "edition") {
		t.Errorf("sub-parse lost its set filter: %v", filterNames(pool.Pool.CardFilters))
	}
	if !slices.Contains(filterNames(config.CardFilters), "rarity") {
		t.Errorf("outer parse lost its rarity filter: %v", filterNames(config.CardFilters))
	}
	if config.CleanQuery != "" {
		t.Errorf("outer clean query %q, want empty", config.CleanQuery)
	}
	if !slices.Contains(config.AppliedFilters, "in:(s:CMR sm:any dragon)") {
		t.Errorf("AppliedFilters %v lacks the pool as typed", config.AppliedFilters)
	}
}

func TestParsePoolNegated(t *testing.T) {
	pools := poolFilters(parseSearchOptionsWrapper(`contents:"X" -in:(decklist:"X")`))
	if len(pools) != 1 || !pools[0].Negate {
		t.Fatalf("pool filters: %+v", pools)
	}
}

// A bare value names a set when one answers to it, in any case, and a
// product otherwise. Needs the datastore for the set lookup.
func TestParsePoolShortcuts(t *testing.T) {
	skipWithoutDatastore(t)

	for _, query := range []string{"r:mythic in:CMR", "r:mythic in:cmr"} {
		pools := poolFilters(parseSearchOptionsWrapper(query))
		if len(pools) != 1 {
			t.Fatalf("%q: pool filters %d, want 1", query, len(pools))
		}
		names := filterNames(pools[0].Pool.CardFilters)
		if !slices.Contains(names, "edition") {
			t.Errorf("%q: sub-parse filters %v, want an edition", query, names)
		}
	}

	pools := poolFilters(parseSearchOptionsWrapper(`r:mythic in:"Commander Legends Collector Booster"`))
	if len(pools) != 1 {
		t.Fatalf("product pool filters %d, want 1", len(pools))
	}
	names := filterNames(pools[0].Pool.CardFilters)
	if !slices.Contains(names, "contents") {
		t.Errorf("product sub-parse filters %v, want contents", names)
	}
	if pools[0].Pool.SearchMode != "mixed" {
		t.Errorf("product sub-parse mode %q, want mixed", pools[0].Pool.SearchMode)
	}
}

// Nothing after in: is nothing to pool; the search runs as if it was not
// typed, and the term is not an applied filter. Alone, it is a pool that
// holds nothing, resolved by the parser itself.
func TestParsePoolEmptyValue(t *testing.T) {
	for _, query := range []string{"in: Dark Ritual", "in:() Dark Ritual", "Dark Ritual in:"} {
		config := parseSearchOptionsWrapper(query)
		if len(poolFilters(config)) != 0 {
			t.Errorf("%q: made a pool filter", query)
		}
		if config.CleanQuery != "Dark Ritual" {
			t.Errorf("%q: clean query %q", query, config.CleanQuery)
		}
		if len(config.AppliedFilters) != 0 {
			t.Errorf("%q: applied filters %v, want none", query, config.AppliedFilters)
		}
	}
	for _, query := range []string{"in:", "in:()", "in: in:"} {
		config := parseSearchOptionsWrapper(query)
		pools := poolFilters(config)
		if len(pools) != 1 || pools[0].Pool != nil || pools[0].Members == nil || len(pools[0].Members) != 0 {
			t.Errorf("%q: pool filters %+v, want one resolved to nothing", query, pools)
		}
		if config.CleanQuery != "" || len(config.AppliedFilters) != 0 {
			t.Errorf("%q: clean query %q, applied %v, want neither", query, config.CleanQuery, config.AppliedFilters)
		}
	}
	// With a filter left, nothing is added.
	if config := parseSearchOptionsWrapper("in: f:foil"); len(poolFilters(config)) != 0 {
		t.Error("in: f:foil made a pool filter")
	}
}

// The outer query is depth 0; pools at depth 1, 2, 3 parse, depth 4 is
// dropped.
func TestParsePoolDepth(t *testing.T) {
	config := parseSearchOptionsWrapper("in:(in:(in:(in:(s:CMR) r:rare) r:mythic) r:common)")
	d1 := poolFilters(config)
	if len(d1) != 1 {
		t.Fatalf("depth 1: %d pools", len(d1))
	}
	d2 := poolFilters(*d1[0].Pool)
	if len(d2) != 1 {
		t.Fatalf("depth 2: %d pools", len(d2))
	}
	d3 := poolFilters(*d2[0].Pool)
	if len(d3) != 1 {
		t.Fatalf("depth 3: %d pools", len(d3))
	}
	if d4 := poolFilters(*d3[0].Pool); len(d4) != 0 {
		t.Errorf("depth 4: %d pools, want none", len(d4))
	}
	// The depth-3 parse still kept its own filter, and the dropped term
	// is words in its name, not an applied filter.
	if !slices.Contains(filterNames(d3[0].Pool.CardFilters), "rarity") {
		t.Errorf("depth 3 lost its rarity filter: %v", filterNames(d3[0].Pool.CardFilters))
	}
	if d3[0].Pool.CleanQuery != "in:(s:CMR)" {
		t.Errorf("depth 3 clean query %q, want the dropped term", d3[0].Pool.CleanQuery)
	}
	if !slices.Equal(d3[0].Pool.AppliedFilters, []string{"r:rare"}) {
		t.Errorf("depth 3 applied filters %v, want r:rare alone", d3[0].Pool.AppliedFilters)
	}
	if !slices.Equal(config.AppliedFilters, []string{"in:(in:(in:(in:(s:CMR) r:rare) r:mythic) r:common)"}) {
		t.Errorf("applied filters %v, want the outer pool", config.AppliedFilters)
	}
}

// countPools counts the pool filters a parse produced at every depth.
func countPools(config SearchConfig) int {
	n := 0
	for _, f := range poolFilters(config) {
		n++
		if f.Pool != nil {
			n += countPools(*f.Pool)
		}
	}
	return n
}

// A query carries at most maxPools pools, nested ones drawing on the same
// budget in the order they are read.
func TestParsePoolBudget(t *testing.T) {
	config := parseSearchOptionsWrapper(strings.Repeat("in:(r:rare) ", 10))
	if n := len(poolFilters(config)); n != maxPools {
		t.Errorf("ten pools: %d kept, want %d", n, maxPools)
	}

	config = parseSearchOptionsWrapper("in:(in:(r:rare) in:(r:mythic)) in:(r:common)")
	top := poolFilters(config)
	if len(top) != 2 || len(poolFilters(*top[0].Pool)) != 2 || countPools(config) != 4 {
		t.Errorf("nested pools: %d top, %d in all, want 2 and 4", len(top), countPools(config))
	}

	// Twelve terms: the eighth nested in the seventh takes the last of
	// the budget, so the four after it are dropped.
	query := strings.Repeat("in:(r:rare) ", 6) + "in:(in:(r:mythic) r:rare) " + strings.Repeat("in:(r:common) ", 4)
	config = parseSearchOptionsWrapper(query)
	top = poolFilters(config)
	if countPools(config) != maxPools || len(top) != 7 {
		t.Fatalf("budget: %d top, %d in all, want 7 and %d", len(top), countPools(config), maxPools)
	}
	if len(poolFilters(*top[6].Pool)) != 1 {
		t.Error("the nested pool was dropped")
	}
	for _, f := range top {
		if f.Pool.CleanQuery != "" || slices.ContainsFunc(f.Pool.CardFilters, func(c FilterElem) bool {
			return c.Name == "rarity" && slices.Contains(c.Values, "common")
		}) {
			t.Error("a trailing pool was kept")
		}
	}
	if config.CleanQuery != strings.TrimSpace(strings.Repeat("in:(r:common) ", 4)) {
		t.Errorf("clean query %q, want the four dropped terms", config.CleanQuery)
	}
	if len(config.AppliedFilters) != 7 {
		t.Errorf("applied filters %v, want the seven kept pools", config.AppliedFilters)
	}
}

// The Pricefall | set name reaches the edition filter as the set it names.
func TestParsePricefallQuotedEdition(t *testing.T) {
	skipWithoutDatastore(t)

	for _, query := range []string{`Dark Ritual | "Fourth Edition"`, `Dark Ritual|"Fourth Edition"|32`} {
		config := parseSearchOptionsWrapper(query)
		names := filterNames(config.CardFilters)
		i := slices.Index(names, "edition")
		if i == -1 || !slices.Equal(config.CardFilters[i].Values, []string{"4ED"}) {
			t.Errorf("%q: filters %+v, want edition 4ED", query, config.CardFilters)
		}
		if j := slices.Index(names, "number"); strings.Contains(query, "32") && (j == -1 || !slices.Equal(config.CardFilters[j].Values, []string{"32"})) {
			t.Errorf("%q: filters %+v, want number 32", query, config.CardFilters)
		}
	}
}

// A typed sentinel is not the scanner's: neither mark survives the parse.
func TestParseStripsMarks(t *testing.T) {
	config := parseSearchOptionsWrapper("Dark" + protectedMark + " Ritual " + poolMark + " s:LEA")
	if config.CleanQuery != "Dark Ritual" {
		t.Errorf("clean query %q, want Dark Ritual", config.CleanQuery)
	}
	if !slices.Equal(filterNames(config.CardFilters), []string{"edition"}) {
		t.Errorf("filters %v, want the edition alone", filterNames(config.CardFilters))
	}
}

// A trailing regexp mark goes back to the regexp, not to a finish, when a
// pool filter follows it in the parse.
func TestParsePoolKeepsRegexpSuffix(t *testing.T) {
	config := parseSearchOptionsWrapper("in:CMR se:^Dom.*")
	names := filterNames(config.CardFilters)
	if slices.Contains(names, "finish") {
		t.Errorf("the * became a finish: %v", names)
	}
	if len(poolFilters(config)) != 1 {
		t.Errorf("pool filter lost: %v", names)
	}
	i := slices.Index(names, "edition_regexp")
	if i == -1 || config.CardFilters[i].Values[0] != "^Dom.*" {
		t.Errorf("edition regexp: %v", config.CardFilters)
	}
}

// A scryfall search keeps no filter, pools included.
func TestParsePoolScryfall(t *testing.T) {
	config := parseSearchOptionsWrapper("sm:scryfall in:(r:rare) dragon")
	if len(poolFilters(config)) != 0 {
		t.Error("a scryfall search kept a pool")
	}
}

// #467: a quoted name is a name, whatever it looks like.
func TestParseProtectedText(t *testing.T) {
	tests := []struct {
		query string
		clean string
		names []string // card filter names expected
	}{
		{`"S:P Little Knight"`, "S:P Little Knight", nil},
		{`"Dark Ritual" s:LEA`, "Dark Ritual", []string{"edition"}},
		{`s:LEA "Dark Ritual"`, "Dark Ritual", []string{"edition"}},
		{`"S:P Little Knight" s:"Fourth Edition"`, "S:P Little Knight", []string{"edition"}},
		// A quote with no partner is a character, and the filters after
		// it stay filters.
		{`"Lightning Bolt s:LEA`, `"Lightning Bolt`, []string{"edition"}},
		// In a regexp a quote is a character of the pattern.
		{`sm:regexp ^"A" Cell`, `^"A" Cell`, nil},
		{`sm:regexp ^"Ach`, `^"Ach`, nil},
		{`sm:regexp ^(.*) "Toolbox"`, `^(.*) "Toolbox"`, nil},
		{`sm:regexp "Toolbox" s:LEA`, `"Toolbox"`, []string{"edition"}},
		{`in:(sm:regexp "Toolbox") "S:P Little Knight"`, "S:P Little Knight", []string{"pool"}},
		// A Pricefall set name is the | branch's filter, not a name.
		{`Dark Ritual | "Fourth Edition"`, "Dark Ritual", []string{"edition"}},
		{`Dark Ritual|"Fourth Edition"|32`, "Dark Ritual", []string{"edition", "number"}},
	}
	for _, tt := range tests {
		config := parseSearchOptionsWrapper(tt.query)
		if config.CleanQuery != tt.clean {
			t.Errorf("%q: clean query %q, want %q", tt.query, config.CleanQuery, tt.clean)
		}
		names := filterNames(config.CardFilters)
		if !slices.Equal(names, tt.names) {
			t.Errorf("%q: filters %v, want %v", tt.query, names, tt.names)
		}
		if strings.Contains(config.CleanQuery, protectedMark) {
			t.Errorf("%q: the mark leaked into the clean query", tt.query)
		}
	}
}

func TestCardFilterPool(t *testing.T) {
	skipWithoutDatastore(t)
	uuid := backend().GetUUIDs()[0]
	co, err := backend().GetUUID(uuid)
	if err != nil {
		t.Fatal(err)
	}
	if cardFilterPool(map[string]bool{uuid: true}, co) {
		t.Error("a member was skipped")
	}
	if !cardFilterPool(map[string]bool{}, co) {
		t.Error("a non-member was kept")
	}
	if !cardFilterPool(nil, co) {
		t.Error("an unresolved pool kept a card")
	}
}

// A name the filter regexp would read a filter out of is quoted when a
// query is built from it; every other name is left as it is.
func TestQuoteIfFilter(t *testing.T) {
	tests := []struct{ name, want string }{
		{"Dark Ritual", "Dark Ritual"},
		{"S:P Little Knight", `"S:P Little Knight"`},
		{"Mr. 1 (Daz.Bonez)", "Mr. 1 (Daz.Bonez)"},
		{"Ratio: 3", "Ratio: 3"}, // a colon with a space after it is no filter
		{"is:promo", `"is:promo"`},
	}
	for _, tt := range tests {
		if got := quoteIfFilter(tt.name); got != tt.want {
			t.Errorf("quoteIfFilter(%q) = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestIndexOutsidePools(t *testing.T) {
	tests := []struct {
		query, substr string
		want          int
	}{
		{`contents:"X" r:rare`, "contents:", 0},
		{`in:(contents:"X") contents:"Y"`, "contents:", 18},
		{`in:(contents:"X")`, "contents:", -1},
		{`-in:(contents:"X") r:rare contents:"Y"`, "contents:", 26},
	}
	for _, tt := range tests {
		if got := indexOutsidePools(tt.query, tt.substr); got != tt.want {
			t.Errorf("indexOutsidePools(%q, %q) = %d, want %d", tt.query, tt.substr, got, tt.want)
		}
	}
}

// TestRegexpFilterCompiledWithQuery pins the pattern to the filter it was
// parsed into. The pattern used to be compiled inside the comparison, so a
// query naming one paid a compile for every card it was compared against -
// once per query now, and 155,651 times before on Magic.
func TestRegexpFilterCompiledWithQuery(t *testing.T) {
	for _, tt := range []struct {
		query, filter string
		wantCompiled  bool
		wantMatch     bool
	}{
		{"cne:^6.5$", "number_regexp", true, true},
		{"cne:^7.5$", "number_regexp", true, false},
		{"namee:^Toxin", "name_regexp", true, true},
		{"ee:^Secret", "edition_regexp", true, true},
		{
			// A pattern that cannot compile matches nothing, which is what
			// the discarded error said when the compile lived in the
			// comparison.
			query: "cne:[", filter: "number_regexp",
			wantCompiled: false, wantMatch: false,
		},
	} {
		t.Run(tt.query, func(t *testing.T) {
			co := &matcher.CardObject{}
			co.Number = "635"
			co.Name = "Toxin Sliver"
			co.Edition = "Secret Lair Drop"

			config := parseSearchOptionsNG(backend(), currentPrices(), tt.query, nil, nil, nil)
			var elem *FilterElem
			for i := range config.CardFilters {
				if config.CardFilters[i].Name == tt.filter {
					elem = &config.CardFilters[i]
				}
			}
			if elem == nil {
				t.Fatalf("missing %s filter", tt.filter)
			}
			if compiled := elem.Regexp != nil; compiled != tt.wantCompiled {
				t.Errorf("compiled = %v, want %v", compiled, tt.wantCompiled)
			}
			if match := !cardFilterRegexp(elem.Name, elem.Regexp, co); match != tt.wantMatch {
				t.Errorf("matched = %v, want %v", match, tt.wantMatch)
			}
		})
	}
}

// A game other than Magic searches by substring, since its card names carry a
// subtitle the searcher rarely types from the front of. Magic keeps the
// exact-then-prefix default. Anything the query names itself wins on both.
func TestDefaultSearchModePerGame(t *testing.T) {
	prev := backend().Game
	t.Cleanup(func() { backend().Game = prev })

	for _, tc := range []struct {
		name  string
		game  matcher.Game
		query string
		want  string
	}{
		{"magic keeps the default mode", DefaultGame, "lightning bolt", ""},
		{"lorcana searches by substring", "lorcana", "mickey mouse", "any"},
		{"riftbound searches by substring", "riftbound", "yasuo", "any"},
		{"onepiece searches by substring", "onepiece", "luffy", "any"},

		{"an explicit mode wins on magic", DefaultGame, "bolt sm:exact", "exact"},
		{"an explicit mode wins elsewhere", "lorcana", "mickey sm:exact", "exact"},
		{"an explicit prefix wins elsewhere", "lorcana", "mickey sm:prefix", "prefix"},
		// Asking for the mode that is now the default is not a mistake.
		{"asking for the default explicitly", "lorcana", "mickey sm:any", "any"},

		// An empty query with only a filter still seeds from the set index;
		// search.go's edition-seed switch has to list the mode for that.
		{"a filter-only query", "lorcana", "s:TFC", "any"},

		// Scryfall knows only Magic, and only a Magic datastore resolves what
		// it returns, so the mode is Magic's alone.
		{"scryfall stands on magic", DefaultGame, "bolt sm:scryfall", "scryfall"},
		{"scryfall is dropped on lorcana", "lorcana", "mickey sm:scryfall", "any"},
		{"scryfall is dropped on riftbound", "riftbound", "yasuo sm:scryfall", "any"},
		{"scryfall is dropped on onepiece", "onepiece", "luffy sm:scryfall", "any"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend().Game = tc.game
			config := parseSearchOptionsNG(backend(), currentPrices(), tc.query, nil, nil, nil)
			if config.SearchMode != tc.want {
				t.Errorf("game %q, query %q: SearchMode = %q, want %q",
					tc.game, tc.query, config.SearchMode, tc.want)
			}
		})
	}
}

// Dropping the mode must not leave its text in the query: the option is
// stripped before the mode is read, so what is left is the name alone.
func TestDroppedScryfallLeavesNoResidue(t *testing.T) {
	prev := backend().Game
	t.Cleanup(func() { backend().Game = prev })
	backend().Game = "lorcana"

	config := parseSearchOptionsNG(backend(), currentPrices(), "mickey sm:scryfall", nil, nil, nil)
	if config.CleanQuery != "mickey" {
		t.Errorf("CleanQuery = %q, want %q", config.CleanQuery, "mickey")
	}
	if config.SearchMode != "any" {
		t.Errorf("SearchMode = %q, want the game default %q", config.SearchMode, "any")
	}
}

// The sealed handlers assign their mode after the parse, so the per-game
// default must not survive into a sealed search.
func TestSealedOverridesTheGameDefault(t *testing.T) {
	prev := backend().Game
	t.Cleanup(func() { backend().Game = prev })
	backend().Game = "lorcana"

	config := parseSearchOptionsNG(backend(), currentPrices(), "illumineer's quest", nil, nil, nil)
	if config.SearchMode != "any" {
		t.Fatalf("precondition: SearchMode = %q, want %q", config.SearchMode, "any")
	}
	config.SearchMode = "sealed"
	if config.SearchMode != "sealed" {
		t.Errorf("SearchMode = %q, want the sealed handler's own mode", config.SearchMode)
	}
}

// The retail and buylist searches evaluate a shared filter concurrently (the
// noSussy guard spans TCGDirect retail and TCGDirectNet buylist), so the cache
// must stay race-free under exactly that pattern. Meaningful under -race.
func TestPriceFilterCacheConcurrent(t *testing.T) {
	scrapers := []string{"SCR0", "SCR1", "SCR2"}
	filter := &FilterPriceElem{
		Name:        "price_greater_than",
		Price4Store: benchPrice4Store(scrapers),
		Stores:      []string{"SCR1"},
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		runPriceFilterRequest(500, filter)
	})
	wg.Go(func() {
		filters := []*FilterPriceElem{filter}
		for c := range 500 {
			cardID := "bench-card-" + strconv.Itoa(c)
			shouldSkipPrice(currentPrices(), cardID, mtgban.BuylistEntry{BuyPrice: 6.0, Conditions: "NM"}, filters, "SCR050")
		}
	})
	wg.Wait()
}

// benchStoreLookups counts Price4Store invocations across a benchmark run, so
// the report shows how much redundant recomputation the cache absorbs.
var benchStoreLookups atomic.Int64

// benchPrice4Store stands in for price4seller: findSellerInventory linear-scans
// every scraper with EqualFold before the map lookup, so model that cost with a
// same-sized scan over fake shorthands.
func benchPrice4Store(scrapers []string) func(*prices, string, string) float64 {
	return func(_ *prices, cardId, shorthand string) float64 {
		benchStoreLookups.Add(1)
		for _, code := range scrapers {
			if strings.EqualFold(code, shorthand) {
				return 10.0
			}
		}
		return 0
	}
}

// runPriceFilterRequest pushes one search-request-shaped workload through
// shouldSkipPrice: nCards cards with four condition entries each, all
// evaluated against a single price filter, mirroring searchSellers's loop.
func runPriceFilterRequest(nCards int, filter *FilterPriceElem) {
	filters := []*FilterPriceElem{filter}
	entries := []mtgban.InventoryEntry{
		{Price: 5.0, Conditions: "NM"},
		{Price: 4.0, Conditions: "SP"},
		{Price: 3.0, Conditions: "MP"},
		{Price: 2.0, Conditions: "HP"},
	}
	for c := range nCards {
		cardID := "bench-card-" + strconv.Itoa(c)
		for _, entry := range entries {
			shouldSkipPrice(currentPrices(), cardID, entry, filters, "SCR050")
		}
	}
}

// A store-backed filter (e.g. "arb_price>CK" or the noSussy guard): every cache
// miss pays a Price4Store lookup per configured store.
func BenchmarkPriceFilterStoreLookup(b *testing.B) {
	scrapers := make([]string, 100)
	for i := range scrapers {
		scrapers[i] = "SCR" + strconv.Itoa(i)
	}
	benchStoreLookups.Store(0)
	b.ReportAllocs()
	for b.Loop() {
		filter := &FilterPriceElem{
			Name:        "price_greater_than",
			Price4Store: benchPrice4Store(scrapers),
			Stores:      []string{"SCR050"},
		}
		runPriceFilterRequest(5000, filter)
	}
	b.ReportMetric(float64(benchStoreLookups.Load())/float64(b.N), "storeLookups/req")
}

// A constant-value filter (e.g. "price>10"): no store lookups, so this isolates
// the cache-write machinery itself.
func BenchmarkPriceFilterConstantValue(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		filter := &FilterPriceElem{
			Name:  "price_greater_than",
			Value: 10.0,
		}
		runPriceFilterRequest(5000, filter)
	}
}
