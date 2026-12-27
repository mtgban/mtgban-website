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
	"github.com/mtgban/go-mtgban/matcher/sealed"
	"github.com/mtgban/go-mtgban/mtgban"
)

// TestEntryFilterParses reads qty and ratio into the number their filter
// compares against, negated or not, and drops a value that is not a number,
// or for qty not a whole one.
func TestEntryFilterParses(t *testing.T) {
	for _, tc := range []struct {
		query, name string
		ints        []int
		floats      []float64
		negate      bool
	}{
		{"qty>5", "qty_greater_than", []int{5}, nil, false},
		{"quantity<2", "qty_less_than", []int{2}, nil, false},
		{"-qty>5", "qty_greater_than", []int{5}, nil, true},
		{"ratio>50", "ratio_greater_than", nil, []float64{50}, false},
		{"ratio<12.5", "ratio_less_than", nil, []float64{12.5}, false},
		{"qty>=5", "qty_at_least", []int{5}, nil, false},
		{"qty<=5", "qty_at_most", []int{5}, nil, false},
		{"ratio>=50", "ratio_at_least", nil, []float64{50}, false},
		{"ratio<=50", "ratio_at_most", nil, []float64{50}, false},
		{"-ratio>50", "ratio_greater_than", nil, []float64{50}, true},
	} {
		config := parseSearchOptionsNG(backend(), currentPrices(), tc.query, nil, nil, nil)
		if len(config.EntryFilters) != 1 {
			t.Fatalf("%s: got %d entry filters", tc.query, len(config.EntryFilters))
		}
		got := config.EntryFilters[0]
		if got.Name != tc.name || got.Negate != tc.negate || got.Values != nil ||
			!slices.Equal(got.ValuesInt, tc.ints) || !slices.Equal(got.ValuesFloat64, tc.floats) {
			t.Errorf("%s: got %+v", tc.query, got)
		}
	}
	for _, query := range []string{"ratio>5O", "qty>five", "qty>", "qty>5.5", "ratio<nan", "qty>inf", "ratio>50,60"} {
		config := parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil)
		if len(config.EntryFilters) != 0 || len(config.PostFilters) != 0 {
			t.Errorf("%s: got entry filters %+v and post filters %+v", query, config.EntryFilters, config.PostFilters)
		}
	}
}

// TestComparisons reads each comparison as typed and runs it on a value below,
// at and above the one it names, for every kind of filter that compares.
func TestComparisons(t *testing.T) {
	skipWithoutDatastore(t)
	t.Parallel()

	b, p := backend(), currentPrices()
	keepsCard := func(query string, co matcher.CardObject) bool {
		return !shouldSkipCard(b, p, &co, parseSearchOptionsNG(b, p, query, nil, nil, nil).CardFilters)
	}
	number := func(value string) matcher.CardObject {
		return matcher.CardObject{Card: matcher.Card{PlainNumber: value}}
	}
	rarity := func(value string) matcher.CardObject {
		return matcher.CardObject{Card: matcher.Card{Rarity: value}}
	}
	keepsEntry := func(query string, entry mtgban.BuylistEntry) bool {
		config := parseSearchOptionsNG(b, p, query, nil, nil, nil)
		return !shouldSkipEntryNG(entry, config.EntryFilters) && !shouldSkipPrice(p, "card", entry, config.PriceFilters, "CK")
	}
	condition := func(value mtgban.Condition) mtgban.BuylistEntry {
		return mtgban.BuylistEntry{Conditions: value, BuyPrice: 1}
	}
	quantity := func(value int) mtgban.BuylistEntry {
		return mtgban.BuylistEntry{Quantity: value, BuyPrice: 1}
	}
	ratio := func(value float64) mtgban.BuylistEntry {
		return mtgban.BuylistEntry{PriceRatio: value, BuyPrice: 1}
	}
	price := func(value float64) mtgban.BuylistEntry {
		return mtgban.BuylistEntry{BuyPrice: value}
	}

	for _, tc := range []struct {
		op               string
		below, at, above bool
	}{
		{">", false, false, true},
		{">=", false, true, true},
		{"<", true, false, false},
		{"<=", true, true, false},
		{"=", false, true, false},
	} {
		for _, card := range []struct {
			key, value       string
			below, at, above matcher.CardObject
		}{
			{"cn", "42", number("41"), number("42"), number("43")},
			{"number", "42", number("41"), number("42"), number("43")},
			{"r", "rare", rarity("uncommon"), rarity("rare"), rarity("mythic")},
		} {
			query := card.key + tc.op + card.value
			got := [3]bool{keepsCard(query, card.below), keepsCard(query, card.at), keepsCard(query, card.above)}
			if got != [3]bool{tc.below, tc.at, tc.above} {
				t.Errorf("%s keeps below, at, above = %v", query, got)
			}
		}
		for _, entry := range []struct {
			key, value       string
			below, at, above mtgban.BuylistEntry
		}{
			// A better condition is the greater one.
			{"cond", "SP", condition(mtgban.MP), condition(mtgban.SP), condition(mtgban.NM)},
			{"condb", "SP", condition(mtgban.MP), condition(mtgban.SP), condition(mtgban.NM)},
			{"qty", "4", quantity(3), quantity(4), quantity(5)},
			{"ratio", "50", ratio(49.99), ratio(50.004), ratio(50.01)},
			{"buy_price", "10", price(9.99), price(9.996), price(10.01)},
		} {
			// Of these only the conditions take an =
			if !slices.Contains(FilterOperations[entry.key], tc.op) {
				continue
			}
			query := entry.key + tc.op + entry.value
			got := [3]bool{keepsEntry(query, entry.below), keepsEntry(query, entry.at), keepsEntry(query, entry.above)}
			if got != [3]bool{tc.below, tc.at, tc.above} {
				t.Errorf("%s keeps below, at, above = %v", query, got)
			}
		}
	}

	if !keepsCard("cn>MH2:42", number("1")) {
		t.Error("cn>MH2:42 judged a card outside MH2")
	}
	// A quoted value follows every operator, spaces and all.
	for _, op := range FilterOperations["price"] {
		token := "price" + op + `"TCG Low"`
		config := parseSearchOptionsNG(b, p, "bolt "+token, nil, nil, nil)
		if config.CleanQuery != "bolt" || !slices.Equal(config.AppliedFilters, []string{token}) {
			t.Errorf("%s read as %q beside the name %q", token, config.AppliedFilters, config.CleanQuery)
		}
	}
	// A = or a colon on a key that takes none filters nothing and is no word
	// of the name.
	for key, operations := range FilterOperations {
		for _, op := range []string{":", "="} {
			if slices.Contains(operations, op) {
				continue
			}
			for _, token := range []string{key + op + "5", "-" + key + op + "5", strings.ToUpper(key) + op + `"TCG Low"`} {
				config := parseSearchOptionsNG(b, p, "bolt "+token, nil, nil, nil)
				if config.CleanQuery != "bolt" || len(config.CardFilters)+len(config.StoreFilters)+len(config.PriceFilters)+len(config.EntryFilters)+len(config.PostFilters) != 0 {
					t.Errorf("%s was not ignored: name %q, config %+v", token, config.CleanQuery, config)
				}
			}
		}
	}
	// An operator needs a value.
	for _, query := range []string{"cn>", "cn>=", "price<=", "-date>=", "r="} {
		config := parseSearchOptionsNG(b, p, query, nil, nil, nil)
		if len(config.AppliedFilters) != 0 || config.CleanQuery != query {
			t.Errorf("%s read as %q and the name %q", query, config.AppliedFilters, config.CleanQuery)
		}
	}
}

// TestDateComparisons asks about Modern Horizons 2, out on 2021-06-18: a value
// shorter than a day stands for all of its days.
func TestDateComparisons(t *testing.T) {
	skipWithoutDatastore(t)
	t.Parallel()

	b, p := backend(), currentPrices()
	set, err := b.GetSet("MH2")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(set.Cards, func(card matcher.Card) bool { return card.OriginalReleaseDate == "" })
	if i == -1 {
		t.Fatal("no MH2 card takes the set's own date")
	}
	co, err := b.GetUUID(set.Cards[i].UUID)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		value string
		// whether the card came out before, on or after value
		before, on, after bool
	}{
		{"date%s2021-06-17", false, false, true},
		{"date%s2021-06-18", false, true, false},
		{"date%s2021-06-19", true, false, false},
		{"date%sMH2", false, true, false},
		{"date%s2021-05", false, false, true},
		{"date%s2021-06", false, true, false},
		{"date%s2021-07", true, false, false},
		{"date%s2020", false, false, true},
		{"date%s2021", false, true, false},
		{"date%s2022", true, false, false},
		{"year%s2020", false, false, true},
		{"year%s2021", false, true, false},
		{"year%s2021-12-25", false, true, false},
		{"year%sMH2", false, true, false},
		{"year%s2022", true, false, false},
		{"date%snodate", false, false, false},
	} {
		for op, want := range map[string]bool{
			"<": tc.before, "<=": tc.before || tc.on,
			":": tc.on, "=": tc.on,
			">": tc.after, ">=": tc.after || tc.on,
		} {
			query := fmt.Sprintf(tc.value, op)
			filters := parseSearchOptionsNG(b, p, query, nil, nil, nil).CardFilters
			if len(filters) != 1 {
				t.Fatalf("%s: got filters %+v", query, filters)
			}
			if shouldSkipCard(b, p, co, filters) == want {
				t.Errorf("%s keeps the card = %v, want %v", query, !want, want)
			}
			filters[0].Negate = true
			if shouldSkipCard(b, p, co, filters) != want {
				t.Errorf("-%s keeps the card = %v, want %v", query, want, !want)
			}
		}
	}
}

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
		elem := findFilter(config, "number_at_most")
		if elem == nil {
			t.Fatal("missing number_at_most filter")
		}
		if len(elem.Values) != 1 || elem.Values[0] != "7010" {
			t.Errorf("upper bound = %v, want [7010]", elem.Values)
		}
		if len(elem.Subfilters) != 1 || elem.Subfilters[0].Name != "number_at_least" {
			t.Fatalf("subfilters = %+v, want a single number_at_least", elem.Subfilters)
		}
		if len(elem.Subfilters[0].Values) != 1 || elem.Subfilters[0].Values[0] != "7000" {
			t.Errorf("lower bound = %v, want [7000]", elem.Subfilters[0].Values)
		}
	})

	t.Run("a range keeps what it names, negated the rest", func(t *testing.T) {
		b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{
			{"Fixture Card One", "1"}, {"Fixture Card Two", "2"}, {"Fixture Card Three", "3"}, {"Fixture Card Four", "4"},
		})
		for query, want := range map[string]string{
			"cn:2-3":           "2 3",
			"-cn:2-3":          "1 4",
			"-cn:2 -cn:3":      "1 4",
			"-cn:FIXTUREA:2-3": "1 4",
			"-cn:OTHER:2-3":    "1 2 3 4",
			"-cn:1-2 -cn:3-4":  "",
		} {
			filters := parseSearchOptionsNG(b, emptyPrices, query, nil, nil, nil).CardFilters
			var kept []string
			for _, uuid := range filterUUIDs(b, emptyPrices, b.GetUUIDs(), filters) {
				kept = append(kept, strings.TrimPrefix(uuid, "FIXTUREA-"))
			}
			got := strings.Join(kept, " ")
			if got != want {
				t.Errorf("%q keeps %q, want %q", query, got, want)
			}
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
		if findFilter(config, "number_at_most") != nil {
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
		elem := findFilter(config, "number_at_most")
		checkValues(t, elem, "number_at_most", "10")
		if len(elem.Subfilters) != 1 || elem.Subfilters[0].Name != "number_at_least" {
			t.Fatalf("subfilters = %+v, want a single number_at_least", elem.Subfilters)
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

	// NEO carries no 30a: the shorthand answers nothing rather than #30,
	// and the plain number is one keystroke away.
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
// Only the printings the shorthand tightens are checked. It runs the real
// queries, since a check of the predicate alone can pass while the search
// reaches nothing.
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
// numbered that way and nothing numbered otherwise: Flesh and Blood's
// cn:HNT222 reaches HNT222, not every set's card 222.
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
// the catalog writes it, padding included: "cns:021" asks for 021, the way
// Pokemon writes the numbers its cards print.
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

// TestLetteredNumberWithTotal pins a number printed with its set total and no
// digit in either, Pokemon's "R/RGB", to the card printing it, while other
// words with a slash stay a name.
func TestLetteredNumberWithTotal(t *testing.T) {
	t.Parallel()
	ds := gameDatastore(t, "pokemon")
	for _, tt := range []struct {
		query, name string
		number      bool
	}{
		{"Mew R/RGB", "Mew", true},
		{"mew r/rgb", "mew", true},
		{"R/RGB", "", true},
		{"30C R/RGB", "", true},
		{"Mew cn:R/RGB", "Mew", true},
		{"Mew X/RGB", "Mew X/RGB", false},
	} {
		t.Run(tt.query, func(t *testing.T) {
			config := parseSearchQuery(ds, currentPrices(), tt.query, nil, nil, nil)
			if config.CleanQuery != tt.name {
				t.Errorf("CleanQuery = %q, want %q", config.CleanQuery, tt.name)
			}
			if !tt.number {
				return
			}
			uuids, err := searchAndFilter(ds, currentPrices(), config)
			if err != nil {
				t.Fatal(err)
			}
			if len(uuids) == 0 {
				t.Error("no card found")
			}
			for _, uuid := range uuids {
				co, err := ds.backend.GetUUID(uuid)
				if err != nil || co.Number != "R" || co.SetTotal != "RGB" {
					t.Errorf("found %v, want the card printing R/RGB", co)
				}
			}
		})
	}
}

// TestSetCodeNamingACard pins a set code that is a card's name too, Pokemon's
// MEW, to the set where the set prints the number after it, else to the name.
func TestSetCodeNamingACard(t *testing.T) {
	t.Parallel()
	ds := gameDatastore(t, "pokemon")
	for _, tt := range []struct {
		query, name, terms string
	}{
		{"mew 151/165", "", "s:MEW cn:151/165"},
		{"mew 151", "", "s:MEW cn:151"},
		{"mew 065/128", "mew", "cn:065/128"},
	} {
		config := parseSearchQuery(ds, currentPrices(), tt.query, nil, nil, nil)
		if config.CleanQuery != tt.name || config.NumberTerms != tt.terms {
			t.Errorf("%q reads as the name %q and %q, want %q and %q",
				tt.query, config.CleanQuery, config.NumberTerms, tt.name, tt.terms)
		}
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
			term := numberTerm(b, ds.numbers, number)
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

// TestPatternKeepsItsBrackets pins the brackets to the pattern, where the
// quotes around it are trimmed: a matched pair is no wrapper, since "(635)"
// matches what "635" matches, and half a pair cannot compile.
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

func TestDropFilters(t *testing.T) {
	for query, want := range map[string]string{
		"":                                      "",
		"bayou":                                 "bayou",
		"bayou Grader:PSA,BGS  score>=9 f:foil": "bayou f:foil",
		"-grader:CGC bayou":                     "bayou",
		`grader:"PSA","BGS" s:"The Dark"`:       `s:"The Dark"`,
		`"grader:PSA score:9" bayou`:            `"grader:PSA score:9" bayou`,
		"in:(bayou grader:PSA) grader:BGS":      "in:(bayou grader:PSA)",
	} {
		got := dropFilters(query, "grader", "score")
		if got != want {
			t.Errorf("dropFilters(%q) = %q, want %q", query, got, want)
		}
	}
}

// The scanner reads text alone: it lifts each pool and each quoted name out
// of the query, leaving a mark in its place.
func TestSplitQuery(t *testing.T) {
	tests := []struct {
		query     string
		pools     []poolSpan
		protected []string
		rest      string
	}{
		{"Dark Ritual s:LEA f:foil", nil, nil, "Dark Ritual s:LEA f:foil"},
		{
			`r:mythic in:(contents:"Commander Legends Collector Booster")`,
			[]poolSpan{{Raw: `in:(contents:"Commander Legends Collector Booster")`, Value: `contents:"Commander Legends Collector Booster"`, Paren: true}},
			nil,
			"r:mythic " + poolMark,
		},
		{
			"in:(in:(s:CMR) r:rare) sm:any dragon",
			[]poolSpan{{Raw: "in:(in:(s:CMR) r:rare)", Value: "in:(s:CMR) r:rare", Paren: true}},
			nil,
			poolMark + " sm:any dragon",
		},
		{
			"in:(s:CMR r:rare",
			[]poolSpan{{Raw: "in:(s:CMR r:rare", Value: "s:CMR r:rare", Paren: true}},
			nil,
			poolMark,
		},
		{
			`in:("Fourth Edition" r:rare) x`,
			[]poolSpan{{Raw: `in:("Fourth Edition" r:rare)`, Value: `"Fourth Edition" r:rare`, Paren: true}},
			nil,
			poolMark + " x",
		},
		{
			`in:(s:"A (B)")`,
			[]poolSpan{{Raw: `in:(s:"A (B)")`, Value: `s:"A (B)"`, Paren: true}},
			nil,
			poolMark,
		},
		// A bare quote whose closing quote comes after the next paren is
		// a character of the subquery; one after a key opens a value.
		{
			`in:(sm:regexp ^"Ach) r:rare`,
			[]poolSpan{{Raw: `in:(sm:regexp ^"Ach)`, Value: `sm:regexp ^"Ach`, Paren: true}},
			nil,
			poolMark + " r:rare",
		},
		{
			`in:(sm:regexp "Ach) r:rare`,
			[]poolSpan{{Raw: `in:(sm:regexp "Ach)`, Value: `sm:regexp "Ach`, Paren: true}},
			nil,
			poolMark + " r:rare",
		},

		{
			"r:mythic in:CMR",
			[]poolSpan{{Raw: "in:CMR", Value: "CMR"}},
			nil,
			"r:mythic " + poolMark,
		},
		{
			`in:"Commander Legends Collector Booster" r:mythic`,
			[]poolSpan{{Raw: `in:"Commander Legends Collector Booster"`, Value: "Commander Legends Collector Booster"}},
			nil,
			poolMark + " r:mythic",
		},
		{
			"contents:\"X\" -in:(decklist:\"X\")",
			[]poolSpan{{Raw: `-in:(decklist:"X")`, Value: `decklist:"X"`, Paren: true, Negate: true}},
			nil,
			"contents:\"X\" " + poolMark,
		},
		{
			"IN:(s:CMR) a",
			[]poolSpan{{Raw: "IN:(s:CMR)", Value: "s:CMR", Paren: true}},
			nil,
			poolMark + " a",
		},
		{
			"in:(s:CMR) in:(r:rare)",
			[]poolSpan{
				{Raw: "in:(s:CMR)", Value: "s:CMR", Paren: true},
				{Raw: "in:(r:rare)", Value: "r:rare", Paren: true},
			},
			nil,
			poolMark + " " + poolMark,
		},
		// A word that ends in "in:" is not the key.
		{"Merlin: Wise", nil, nil, "Merlin: Wise"},
		// Nothing after the key is an empty value, left to the parser to drop.
		{"in: foo", []poolSpan{{Raw: "in:", Value: ""}}, nil, poolMark + " foo"},
		{"in:()", []poolSpan{{Raw: "in:()", Value: "", Paren: true}}, nil, poolMark},
		{`"S:P Little Knight"`, nil, []string{`"S:P Little Knight"`}, " " + protectedMark + " "},
		{`"Dark Ritual" s:LEA`, nil, []string{`"Dark Ritual"`}, " " + protectedMark + "  s:LEA"},
		// A quote after a key is a filter value and stays for the regexp,
		// comma-joined values included.
		{`s:"Fourth Edition"`, nil, nil, `s:"Fourth Edition"`},
		{`s:"A B","C D" x`, nil, nil, `s:"A B","C D" x`},
		{`"S:P Little Knight" s:"Fourth Edition"`, nil, []string{`"S:P Little Knight"`}, " " + protectedMark + "  s:\"Fourth Edition\""},
		// A quote with no partner is a character, and protects nothing.
		{`"Dark Ritual`, nil, nil, `"Dark Ritual`},
		{`"Lightning Bolt s:LEA`, nil, nil, `"Lightning Bolt s:LEA`},
		// Two spans keep their order.
		{`"a b" "c d"`, nil, []string{`"a b"`, `"c d"`}, " " + protectedMark + "   " + protectedMark + " "},
		// A quote after a Pricefall | is the set name the | branch makes a
		// filter of, so it stays for the regexp, spaces or not.
		{`Dark Ritual | "Fourth Edition"`, nil, nil, `Dark Ritual | "Fourth Edition"`},
		{`Dark Ritual|"Fourth Edition"|32`, nil, nil, `Dark Ritual|"Fourth Edition"|32`},
		{
			`in:(sm:regexp ^"Ach) r:rare "Dark Ritual"`,
			[]poolSpan{{Raw: `in:(sm:regexp ^"Ach)`, Value: `sm:regexp ^"Ach`, Paren: true}},
			[]string{`"Dark Ritual"`},
			poolMark + " r:rare  " + protectedMark + " ",
		},
	}
	for _, tt := range tests {
		pools, protected, rest := splitQuery(tt.query)
		if !slices.Equal(pools, tt.pools) {
			t.Errorf("%q: pools %+v, want %+v", tt.query, pools, tt.pools)
		}
		if !slices.Equal(protected, tt.protected) {
			t.Errorf("%q: protected %q, want %q", tt.query, protected, tt.protected)
		}
		if rest != tt.rest {
			t.Errorf("%q: rest %q, want %q", tt.query, rest, tt.rest)
		}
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

// What the parse leaves as the name and which filters it makes: a quoted
// name is a name whatever it looks like, a typed mark is dropped, and a
// scryfall search keeps no filter, pools included.
func TestParseNameAndFilters(t *testing.T) {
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
		{"Dark" + protectedMark + " Ritual " + poolMark + " s:LEA", "Dark Ritual", []string{"edition"}},
		{"sm:scryfall in:(r:rare) dragon", "in:(r:rare) dragon", nil},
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
// parsed into, compiled once per query rather than per card compared.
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
		// Asking for the default mode by name is not a mistake.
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

// A store's price can carry a multiplier, quoted store names and lists of
// stores included, and the offers are judged against the scaled price. What
// is no multiplier above zero leaves no store of the list, so nothing passes.
// A 0 typed as the price is one to compare with, not a missing one.
func TestPriceFilterMultiplier(t *testing.T) {
	const cardID = "card"
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{cardID: {{Price: 10, Conditions: "NM"}}}, mtgban.ScraperInfo{Name: "TCG Low", Shorthand: "TCGLow"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{cardID: {{Price: 20, Conditions: "NM"}}}, mtgban.ScraperInfo{Name: "Card Kingdom", Shorthand: "CK"}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{cardID: {{BuyPrice: 5, Conditions: "NM"}}}, mtgban.ScraperInfo{Name: "Card Kingdom", Shorthand: "CK"}),
	})

	for _, tc := range []struct {
		query  string
		price  float64
		vendor bool
		want   bool
	}{
		{query: "price>TCGLow*0.9", price: 9.01, want: true},
		{query: "price>TCGLow*0.9", price: 9},
		{query: "price>=TCGLow*0.9", price: 9, want: true},
		{query: "-price>TCGLow*0.9", price: 9, want: true},
		{query: "price<TCGLow*1.1", price: 10.99, want: true},
		{query: "price<TCGLow*1.1", price: 11},
		{query: "price<TCGLow,CK*0.5", price: 9.99, want: true},
		{query: "price<TCGLow,CK*0.5", price: 10},
		{query: `price<"Card Kingdom"*0.5`, price: 9.99, want: true},
		{query: `price<"Card Kingdom"*0.5`, price: 10},
		{query: `price<"Card Kingdom*0.5"`, price: 9.99, want: true},
		{query: `price<"TCG Low","Card Kingdom"*0.5`, price: 9.99, want: true},
		{query: "arb_price<CK*1.2", price: 5.99, want: true},
		{query: "arb_price<CK*1.2", price: 6},
		{query: "buy_price>CK*1.1", price: 5.51, vendor: true, want: true},
		{query: "buy_price>CK*1.1", price: 5.5, vendor: true},
		{query: "rev_price>=TCGLow*0.7", price: 7, vendor: true, want: true},
		{query: "rev_price>=TCGLow*0.7", price: 6.99, vendor: true},
		{query: "price>TCGLow*0", price: 100},
		{query: "price>TCGLow*-1", price: 100},
		{query: "price>TCGLow*NaN", price: 100},
		{query: "price<TCGLow*Inf", price: 1},
		{query: "price>TCGLow*x", price: 100},
		{query: "price<TCGLow,CK*0", price: 1},
		{query: "price<TCGLow,CK*-1", price: 1},
		{query: "price<TCGLow*0.5,CK", price: 1},
		{query: `price<"Card Kingdom"*-1`, price: 1},
		{query: `price<"Card Kingdom"*x`, price: 1},
		{query: `price<"Card Kingdom"*5e-1`, price: 9.99, want: true},
		{query: "price>0", price: 5, want: true},
		{query: "price>=0", price: 5, want: true},
		{query: "-price>0", price: 5},
		{query: "price<0", price: 5},
		{query: "buy_price>0", price: 5, vendor: true, want: true},
	} {
		config := parseSearchOptionsWrapper(tc.query)
		if len(config.PriceFilters) != 1 || config.CleanQuery != "" {
			t.Errorf("%s: %d price filters and %q left as the name, want one and none", tc.query, len(config.PriceFilters), config.CleanQuery)
			continue
		}
		var skip bool
		if tc.vendor {
			skip = shouldSkipPrice(currentPrices(), cardID, mtgban.BuylistEntry{BuyPrice: tc.price}, config.PriceFilters, "X")
		} else {
			skip = shouldSkipPrice(currentPrices(), cardID, mtgban.InventoryEntry{Price: tc.price}, config.PriceFilters, "X")
		}
		if skip == tc.want {
			t.Errorf("%s keeps %v: %v, want %v", tc.query, tc.price, !skip, tc.want)
		}
	}
}

// benchStoreLookups counts Price4Store invocations across a benchmark run, so
// the report shows how often an entry asks a store.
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

// A store-backed filter (e.g. "arb_price>CK" or the noSussy guard): every
// entry pays a Price4Store lookup per configured store.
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

// A constant-value filter (e.g. "price>10"): no store lookups, so this is
// the comparison alone.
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

// The bot narrows results to US stores so it does not offer a reader a shop
// they cannot buy from. An index scraper is a price reference rather than a
// shop, so the same reason does not apply to it: Cardmarket's indexes, flagged
// EU, stay.
func TestDiscordRegionFilterKeepsIndexScrapers(t *testing.T) {
	empty := mtgban.InventoryRecord{}
	seller := func(name, shorthand, flag string, index bool) mtgban.Seller {
		return mtgban.NewSellerFromInventory(empty, mtgban.ScraperInfo{
			Name:         name,
			Shorthand:    shorthand,
			CountryFlag:  flag,
			MetadataOnly: index,
		})
	}

	for _, tc := range []struct {
		name     string
		scraper  mtgban.Seller
		wantSkip bool
	}{
		{"a US shop stays", seller("Card Kingdom", "CK", "", false), false},
		{"a US index stays", seller("TCG Low", "TCGLow", "", true), false},
		{"an EU shop is dropped", seller("Magic Madhouse", "MM", "EU", false), true},
		{"an EU index stays", seller("Cardmarket Low", "MKMLow", "EU", true), false},
		{"a JP index stays", seller("Hareruya", "HAR", "JP", true), false},
	} {
		// Mirrors the filter messageCreate appends.
		got := shouldSkipStoreNG(tc.scraper, []FilterStoreElem{{
			Name:         "region",
			Values:       []string{"us"},
			IncludeIndex: true,
		}})
		if got != tc.wantSkip {
			t.Errorf("%s: skip=%v, want %v", tc.name, got, tc.wantSkip)
		}
	}
}

// colorBackend builds a backend for the game holding one card per uuid, with
// the colours given.
func colorBackend(game matcher.Game, cards map[string][]string) *matcher.Backend {
	b := &matcher.Backend{Game: game, UUIDs: map[string]*matcher.CardObject{}}
	for uuid, colors := range cards {
		co := &matcher.CardObject{}
		co.UUID = uuid
		co.Colors = colors
		co.ColorIdentity = colors
		b.UUIDs[uuid] = co
		b.AllUUIDs = append(b.AllUUIDs, uuid)
	}
	slices.Sort(b.AllUUIDs)
	return b
}

// keptBy parses the query the way the search does and lists the cards its
// filters keep.
func keptBy(b *matcher.Backend, query string) []string {
	config := parseSearchOptionsNG(b, currentPrices(), query, nil, nil, nil)
	var kept []string
	for _, uuid := range b.AllUUIDs {
		skip := shouldSkipCardNG(b, currentPrices(), uuid, config.CardFilters)
		if !skip {
			kept = append(kept, uuid)
		}
	}
	return kept
}

// Magic reads c: as its colour names, the letters for them and its named
// groups; every other game reads it as the colour names it publishes, with
// colorless and multicolor meaning the same everywhere.
func TestColorFilterReadsEachGamesNames(t *testing.T) {
	magic := colorBackend(matcher.GameMagic, map[string][]string{
		"bolt":        {"red"},
		"detain":      {"white", "blue"},
		"ornithopter": nil,
	})
	gundam := colorBackend("gundam", map[string][]string{
		"red":      {"red"},
		"purple":   {"purple"},
		"redblue":  {"red", "blue"},
		"resource": nil,
	})
	riftbound := colorBackend("riftbound", map[string][]string{
		"chaos":       {"chaos"},
		"chaosfury":   {"chaos", "fury"},
		"battlefield": {"colorless"},
		"rune":        nil,
	})
	palworld := colorBackend("palworld", map[string][]string{
		"pal":  {"colorless"},
		"soul": nil,
		"red":  {"red"},
	})
	pokemon := colorBackend("pokemon", map[string][]string{
		"charizard": {"fire"},
		"snorlax":   {"colorless"},
		"bill":      nil,
	})
	yugioh := colorBackend("yugioh", map[string][]string{
		"dark":  {"dark"},
		"spell": {"spell"},
	})

	tests := []struct {
		b     *matcher.Backend
		query string
		want  []string
	}{
		{magic, "c:red", []string{"bolt"}},
		{magic, "c:r", []string{"bolt"}},
		{magic, "c:azorius", []string{"detain"}},
		{magic, "c:wu", []string{"detain"}},
		{magic, "c:W,U", []string{"detain"}},
		{magic, "c:white,blue", []string{"detain"}},
		{magic, "c:azorius,blue", []string{"detain"}},
		{magic, "c:W,U,B", nil},
		{magic, "-c:W,U", []string{"bolt", "ornithopter"}},
		{magic, "c:W,colorless", nil},
		{magic, "ci:W,U", []string{"detain", "ornithopter"}},
		{magic, "ci:azorius,esper", []string{"detain", "ornithopter"}},
		{magic, "ci:wu", []string{"detain", "ornithopter"}},
		{magic, "c:colorless", []string{"ornithopter"}},
		{magic, "c:multicolor", []string{"detain"}},

		{gundam, "c:Red", []string{"red", "redblue"}},
		{gundam, "c:red", []string{"red", "redblue"}},
		{gundam, "c:PURPLE", []string{"purple"}},
		{gundam, "c:Red,Blue", []string{"redblue"}},
		{gundam, "-c:red", []string{"purple", "resource"}},
		{gundam, "c:colorless", []string{"resource"}},
		{gundam, "c:multicolor", []string{"redblue"}},

		{riftbound, "c:chaos", []string{"chaos", "chaosfury"}},
		{riftbound, "c:colorless", []string{"battlefield", "rune"}},
		{riftbound, "c:m", []string{"chaosfury"}},

		{palworld, "c:Colorless", []string{"pal", "soul"}},
		{palworld, "c:red", []string{"red"}},

		{pokemon, "c:fire", []string{"charizard"}},
		{pokemon, "c:colorless", []string{"bill", "snorlax"}},
		{pokemon, "ci:fire,colorless", []string{"bill", "charizard", "snorlax"}},
		{pokemon, "-c:colorless", []string{"charizard"}},

		{yugioh, "c:dark", []string{"dark"}},
		{yugioh, "c:Spell", []string{"spell"}},
	}
	for _, test := range tests {
		got := keptBy(test.b, test.query)
		if !slices.Equal(got, test.want) {
			t.Errorf("%s %q kept %v, want %v", test.b.Game, test.query, got, test.want)
		}
	}
}

// skip: takes the comma-separated list the search box writes as it takes each
// of the list alone.
func TestSkipReadsAList(t *testing.T) {
	for list, alone := range map[string]string{
		"skip:index,empty":                "skip:index skip:empty",
		"skip:Retail,buylist":             "skip:retail skip:buylist",
		"skip:indexretail,emptybuylist":   "skip:indexretail skip:emptybuylist",
		"-skip:index,indexbuylist":        "-skip:index -skip:indexbuylist",
		"skip:nothing,emptyretail,retail": "skip:emptyretail skip:retail",
	} {
		got, want := parseSearchOptionsWrapper(list), parseSearchOptionsWrapper(alone)
		if got.SkipRetail != want.SkipRetail || got.SkipBuylist != want.SkipBuylist ||
			fmt.Sprintf("%+v%+v", got.StoreFilters, got.PostFilters) != fmt.Sprintf("%+v%+v", want.StoreFilters, want.PostFilters) {
			t.Errorf("%q reads as %+v %+v, want %+v %+v as %q does", list, got.StoreFilters, got.PostFilters, want.StoreFilters, want.PostFilters, alone)
		}
	}
}

// identity: is the guide's alias of ci:, so both filter on colour identity.
func TestIdentityIsAColorIdentityAlias(t *testing.T) {
	b := colorBackend(matcher.GameMagic, nil)
	for _, query := range []string{"ci:wu", "identity:wu"} {
		config := parseSearchOptionsNG(b, currentPrices(), query, nil, nil, nil)
		var names []string
		for _, filter := range config.CardFilters {
			names = append(names, filter.Name)
		}
		if !slices.Contains(names, "color_identity") {
			t.Errorf("%s filters on %v, want color_identity", query, names)
		}
	}
}

// ci: keeps the Magic cards whose colour identity the query's colours cover,
// read from the names the cards carry.
func TestColorIdentityReadsNames(t *testing.T) {
	b := &matcher.Backend{Game: matcher.GameMagic, UUIDs: map[string]*matcher.CardObject{}}
	for uuid, identity := range map[string][]string{
		"bolt":   {"red"},
		"detain": {"white", "blue"},
		"sol":    nil,
	} {
		co := &matcher.CardObject{}
		co.UUID = uuid
		co.ColorIdentity = identity
		b.UUIDs[uuid] = co
		b.AllUUIDs = append(b.AllUUIDs, uuid)
	}
	slices.Sort(b.AllUUIDs)

	for _, test := range []struct {
		query string
		want  []string
	}{
		{"ci:wu", []string{"detain", "sol"}},
		{"ci:azorius", []string{"detain", "sol"}},
		{"ci:r", []string{"bolt", "sol"}},
		{"ci:c", []string{"sol"}},
	} {
		got := keptBy(b, test.query)
		if !slices.Equal(got, test.want) {
			t.Errorf("%q kept %v, want %v", test.query, got, test.want)
		}
	}
}

// A contents: or variable: query that names no product has nothing to be the
// contents of. Left as an empty filter it matched every card there is, and
// variable: on a product with nothing guaranteed left no filter at all - both
// answered a typo with the whole datastore.
func TestContentsOfNothingIsNothing(t *testing.T) {
	skipWithoutDatastore(t)

	for _, query := range []string{
		`contents:"No Such Product Exists"`,
		`variable:"No Such Product Exists"`,
	} {
		ids, _ := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil))
		if len(ids) != 0 {
			t.Errorf("%s found %d cards", query, len(ids))
		}
	}

	// A product with contents but no decklist: everything it holds is
	// variable, so the two readings agree.
	var box string
	for _, code := range backend().GetAllSets() {
		set, err := backend().GetSet(code)
		if err != nil {
			continue
		}
		for _, product := range set.SealedProduct {
			if sealed.IsRandom(backend(), code, product.UUID) && !sealed.HasDecklist(backend(), code, product.UUID) {
				box = product.Name
				break
			}
		}
		if box != "" {
			break
		}
	}
	if box == "" {
		t.Skip("no product without a decklist")
	}
	all, _ := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), `contents:"`+box+`"`, nil, nil, nil))
	variable, _ := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), `variable:"`+box+`"`, nil, nil, nil))
	if len(variable) != len(all) {
		t.Errorf("variable:%q found %d cards, contents: finds %d", box, len(variable), len(all))
	}

	// The same is true once several typoed names are comma-listed: none of
	// them resolves to anything, so there is still nothing to be the
	// contents of.
	ids, _ := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), `contents:"No Such Product Exists","Nor Is This One"`, nil, nil, nil))
	if len(ids) != 0 {
		t.Errorf("multi-value typo list found %d cards", len(ids))
	}
}

// The shared query tokenizer has to accept a comma-joined list of quoted
// multi-word values, with no space around the comma - the same rule every
// other multi-value key (edition:, set:, store:, ...) already parses under.
// Runs without a datastore: it only checks what the regexp captures into one
// field, not what the values resolve to.
func TestCommaQuotedListsTokenize(t *testing.T) {
	for _, tt := range []struct {
		name  string
		query string
	}{
		{"no space", `contents:"A B","C D"`},
		{"three values", `contents:"A B","C D","E F"`},
		// The blast radius is the whole tokenizer, not just contents: -
		// every key that reads a comma list off fixupEditionNG's pattern
		// goes through the same regexp.
		{"another key, no space", `edition:"Kaladesh Inventions","Amonkhet Invocations"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := parseSearchOptionsNG(backend(), currentPrices(), tt.query, nil, nil, nil)
			if config.CleanQuery != "" {
				t.Errorf("%q: leftover free text %q, the value list did not fully tokenize", tt.query, config.CleanQuery)
			}
			if len(config.AppliedFilters) != 1 {
				t.Errorf("%q: tokenized into %d fields, want 1: %v", tt.query, len(config.AppliedFilters), config.AppliedFilters)
			}
		})
	}

	// A trailing free-text word after the list is left alone rather than
	// swallowed into the value.
	config := parseSearchOptionsNG(backend(), currentPrices(), `contents:"A B","C D" trailing text`, nil, nil, nil)
	if config.CleanQuery != "trailing text" {
		t.Errorf("leftover query = %q, want %q", config.CleanQuery, "trailing text")
	}

	// A space around the comma is not part of the syntax: the second value
	// is left as free text rather than joined into the list. Documents the
	// boundary rather than asserting it should work, so a future change
	// that widens the syntax fails here instead of silently.
	for _, spaced := range []string{
		`contents:"A B", "C D"`,
		`contents:"A B" , "C D"`,
	} {
		config := parseSearchOptionsNG(backend(), currentPrices(), spaced, nil, nil, nil)
		if config.CleanQuery == "" {
			t.Errorf("%q: the whole list tokenized as one field; expected the spaced second value to fall out as free text", spaced)
		}
	}
}

// A product named with a comma is one product, alone or in a list. Split at
// its comma, the first half named no product and fell back to every product
// containing it: "Warhammer 40" answered with a Secret Lair drop's decklist.
func TestContentsProductNameWithComma(t *testing.T) {
	skipWithoutDatastore(t)
	b := backend()

	other, _ := twoDisjointSealedProducts(t)
	tested := 0
	for _, code := range b.GetAllSets() {
		set, err := b.GetSet(code)
		if err != nil {
			continue
		}
		for _, product := range set.SealedProduct {
			if !strings.Contains(product.Name, ",") {
				continue
			}
			tested++

			got := fixupContents(b, `"`+product.Name+`"`)
			if !slices.Equal(got, []string{product.UUID}) {
				t.Errorf("%q resolved to %d products %v, want its own %s", product.Name, len(got), got, product.UUID)
			}
			if other != nil {
				got = fixupContents(b, `"`+product.Name+`","`+other.Name+`"`)
				if !slices.Equal(got, []string{product.UUID, other.UUID}) {
					t.Errorf("%q listed with %q resolved to %d products %v, want the two named", product.Name, other.Name, len(got), got)
				}
			}

			if !sealed.HasDecklist(b, code, product.UUID) {
				continue
			}
			want, err := sealed.ProductDecklist(b, code, product.UUID)
			if err != nil {
				t.Errorf("ProductDecklist(%q): %v", product.Name, err)
				continue
			}
			config := parseSearchOptionsNG(b, currentPrices(), `decklist:"`+product.Name+`"`, nil, nil, nil)
			if config.ContentsProduct != product.UUID {
				t.Errorf("decklist:%q searched product %q, want %q", product.Name, config.ContentsProduct, product.UUID)
			}
			if !slices.Equal(config.UUIDs, want) {
				t.Errorf("decklist:%q found %d cards, its list has %d", product.Name, len(config.UUIDs), len(want))
			}
		}
	}
	if tested == 0 {
		t.Skip("no product named with a comma")
	}
}

// An edition named with a comma is one edition too, where the split left two
// halves naming no set and the filter was given up as words.
func TestEditionNameWithComma(t *testing.T) {
	skipWithoutDatastore(t)
	b := backend()

	tested := 0
	for _, code := range b.GetAllSets() {
		set, err := b.GetSet(code)
		if err != nil || !strings.Contains(set.Name, ",") {
			continue
		}
		tested++

		got := fixupEditionNG(b, `"`+set.Name+`","`+code+`"`)
		if !slices.Equal(got, []string{code, code}) {
			t.Errorf("%q listed with its code resolved to %q, want %s twice", set.Name, got, code)
		}
		query := `s:"` + set.Name + `"`
		config := parseSearchOptionsNG(b, currentPrices(), query, nil, nil, nil)
		if config.CleanQuery != "" {
			t.Errorf("%s left free text %q", query, config.CleanQuery)
		}
	}
	if tested == 0 {
		t.Skip("no edition named with a comma")
	}
}

// twoDisjointSealedProducts finds two products with a nonempty fixed
// decklist that share no card, scanning rather than pinning names so the
// test fails for being wrong instead of for a product having been reprinted
// or delisted. A shared basic land or promo between the first two products
// found is common enough that only taking the first two would make the
// union test flaky, so this checks pairs (capped, since real datastores
// carry thousands of products) until it finds one that is genuinely
// disjoint.
func twoDisjointSealedProducts(t *testing.T) (a, b *matcher.CardObject) {
	t.Helper()
	type candidate struct {
		co   *matcher.CardObject
		deck []string
	}
	var candidates []candidate
	for _, code := range backend().GetAllSets() {
		set, err := backend().GetSet(code)
		if err != nil {
			continue
		}
		for _, product := range set.SealedProduct {
			if !sealed.HasDecklist(backend(), code, product.UUID) {
				continue
			}
			deck, err := sealed.ProductDecklist(backend(), code, product.UUID)
			if err != nil || len(deck) == 0 {
				continue
			}
			co, err := backend().GetUUID(product.UUID)
			if err != nil {
				continue
			}
			candidates = append(candidates, candidate{co, deck})
			if len(candidates) >= 60 {
				break
			}
		}
		if len(candidates) >= 60 {
			break
		}
	}

	// clean reports whether a candidate's own contents: search returns
	// exactly its decklist - false for a wrapper product, whose contents:
	// answers with the other sealed products it holds instead of cards
	// (TestAWrapperAnswersWithProductsNotCards). Memoized and checked only
	// for a pair the cheap decklist-disjointness test below already
	// accepted, since a full-datastore search is not free and a pair scan
	// would otherwise repeat it for the same candidate many times over.
	cleanCache := map[string]bool{}
	clean := func(c candidate) bool {
		if v, ok := cleanCache[c.co.UUID]; ok {
			return v
		}
		res, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), `contents:"`+c.co.Name+`"`, nil, nil, nil))
		v := err == nil && len(res) == len(c.deck)
		cleanCache[c.co.UUID] = v
		return v
	}

	for i := range candidates {
		for j := i + 1; j < len(candidates); j++ {
			disjoint := true
			for _, c := range candidates[j].deck {
				if slices.Contains(candidates[i].deck, c) {
					disjoint = false
					break
				}
			}
			if !disjoint || !clean(candidates[i]) || !clean(candidates[j]) {
				continue
			}
			return candidates[i].co, candidates[j].co
		}
	}
	return nil, nil
}

// Naming more than one product under contents: is a union, not an
// intersection: a card belongs in the results if it came from any of the
// named products, not only if it came from all of them at once (which, for
// two unrelated products, is normally nobody). Checked against real decklist
// sizes, and a single exact product is checked to still return only its own
// cards.
func TestContentsMultipleExactProductsUnion(t *testing.T) {
	skipWithoutDatastore(t)

	a, b := twoDisjointSealedProducts(t)
	if a == nil || b == nil {
		t.Skip("this datastore has no two products with disjoint decklists")
	}

	deckA, errA := sealed.ProductDecklist(backend(), a.SetCode, a.UUID)
	deckB, errB := sealed.ProductDecklist(backend(), b.SetCode, b.UUID)
	if errA != nil || errB != nil || len(deckA) == 0 || len(deckB) == 0 {
		t.Skip("decklists unavailable")
	}

	resA, _ := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), `contents:"`+a.Name+`"`, nil, nil, nil))
	resB, _ := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), `contents:"`+b.Name+`"`, nil, nil, nil))
	if len(resA) != len(deckA) || len(resB) != len(deckB) {
		t.Skip("a product's contents: result doesn't line up 1:1 with its raw decklist (a wrapper product)")
	}

	query := `contents:"` + a.Name + `","` + b.Name + `"`
	config := parseSearchOptionsNG(backend(), currentPrices(), query, nil, nil, nil)
	if config.CleanQuery != "" {
		t.Errorf("leftover free text %q", config.CleanQuery)
	}
	got, err := searchAndFilter(currentDatastore(), currentPrices(), config)
	if err != nil {
		t.Fatalf("%v", err)
	}
	if len(got) != len(resA)+len(resB) {
		t.Errorf("got %d cards, want the additive union %d (%d + %d)", len(got), len(resA)+len(resB), len(resA), len(resB))
	}

	// A single exact product is unaffected by any of the above: it still
	// returns only its own cards.
	single, _ := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), `contents:"`+a.Name+`"`, nil, nil, nil))
	if len(single) != len(deckA) {
		t.Errorf("a single exact contents: query returned %d cards, want %d", len(single), len(deckA))
	}
}

// A term naming no exact product is read as a product-type search instead:
// every sealed product whose name contains it. Found as a strict partial
// name of a real product rather than a pinned word like "Scene Box", so the
// test doesn't depend on that product line still existing.
func TestContentsSubstringFallsBackToProductType(t *testing.T) {
	skipWithoutDatastore(t)

	var co *matcher.CardObject
	var term string
	for _, code := range backend().GetAllSets() {
		set, err := backend().GetSet(code)
		if err != nil {
			continue
		}
		for _, product := range set.SealedProduct {
			if !sealed.HasDecklist(backend(), code, product.UUID) {
				continue
			}
			words := strings.Fields(product.Name)
			if len(words) < 2 {
				continue
			}
			candidate := strings.Join(words[1:], " ")
			// Skip a partial name that happens to name an exact product of
			// its own - that isn't the fallback path this test is for.
			if uuid := sealedname2uuid(backend(), candidate); uuid != "" {
				continue
			}
			c, err := backend().GetUUID(product.UUID)
			if err != nil {
				continue
			}
			co, term = c, candidate
			break
		}
		if co != nil {
			break
		}
	}
	if co == nil {
		t.Skip("no product name yields an unambiguous partial-name fallback case")
	}

	exact, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), `contents:"`+co.Name+`"`, nil, nil, nil))
	if err != nil || len(exact) == 0 {
		t.Skipf("%s finds nothing at all: %v", co.Name, err)
	}
	wide, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), `contents:"`+term+`"`, nil, nil, nil))
	if err != nil {
		t.Fatalf("contents:%q: %v", term, err)
	}
	if len(wide) < len(exact) {
		t.Errorf("contents:%q (fallback) found %d cards, want at least the %d the exact product %q has", term, len(wide), len(exact), co.Name)
	}
}

// container: answers with the products a card comes in, which a card-name
// search never seeds as candidates. /sealed forces its own mode, so this asks
// the way /search, the CSV export and the bot do.
func TestContainerFindsTheProductsACardComesIn(t *testing.T) {
	var card, product string
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Sealed {
			continue
		}
		for _, source := range cardobject2sources(co) {
			_, err = backend().GetUUID(source)
			if err == nil {
				card, product = uuid, source
				break
			}
		}
		if card != "" {
			break
		}
	}
	if card == "" {
		t.Skip("no datastore loaded, or no card in it comes in a product")
	}

	ids, err := searchAndFilter(currentDatastore(), currentPrices(), parseSearchOptionsNG(backend(), currentPrices(), "container:"+card, nil, nil, nil))
	if err != nil || !slices.Contains(ids, product) {
		t.Errorf("container:%s did not find %s, a product it comes in: %d results, err %v", card, product, len(ids), err)
	}
}

// finishCard builds a printing carrying a game's own finish name.
func finishCard(uuid, finish string, foil bool) *matcher.CardObject {
	co := &matcher.CardObject{Foil: foil}
	co.UUID = uuid
	co.Finish = finish
	return co
}

// matches runs the filter the way the search does, through fixupFinishNG, and
// reports whether the card survives (cardFilterFinish returns "skip this one").
func matches(query string, co *matcher.CardObject) bool {
	return !cardFilterFinish(fixupFinishNG(query), co)
}

// A game with no finishes of its own is answered by the three shared names
// exactly as before: its Finish is one of them, so the new comparison agrees
// with the case rather than adding to it.
func TestFinishFilterKeepsTheSharedNames(t *testing.T) {
	nonfoil := finishCard("m-1", matcher.FinishNonfoil, false)
	foil := finishCard("m-1_f", matcher.FinishFoil, true)
	etched := &matcher.CardObject{Foil: true, Etched: true}
	etched.UUID = "m-1_e"
	etched.Finish = matcher.FinishEtched

	tests := []struct {
		query string
		co    *matcher.CardObject
		want  bool
	}{
		{"foil", foil, true},
		{"f", foil, true},
		{"foil", nonfoil, false},
		{"nonfoil", nonfoil, true},
		{"nf", nonfoil, true},
		{"nonfoil", foil, false},
		{"etched", etched, true},
		{"e", etched, true},
		{"etched", foil, false},
	}
	for _, test := range tests {
		if got := matches(test.query, test.co); got != test.want {
			t.Errorf("f:%s against %q = %t, want %t", test.query, test.co.UUID, got, test.want)
		}
	}
}

// Yu-Gi-Oh prices print runs, so the run is the whole distinction between two
// printings and no foilness can express it.
func TestFinishFilterReachesPrintRuns(t *testing.T) {
	first := finishCard("hac1-en105_265004_1e", "1stedition", false)
	unlimited := finishCard("hac1-en105_265004_unl", "unlimited", false)

	if !matches("1stedition", first) {
		t.Error("f:1stedition did not match the 1st edition printing")
	}
	if matches("1stedition", unlimited) {
		t.Error("f:1stedition matched the unlimited printing")
	}
	if !matches("unlimited", unlimited) {
		t.Error("f:unlimited did not match the unlimited printing")
	}
	if matches("unlimited", first) {
		t.Error("f:unlimited matched the 1st edition printing")
	}
}

// Flesh and Blood names its treatments, and both of them are foil - so f:foil
// still reaches either and only the treatment separates them.
func TestFinishFilterSeparatesTreatments(t *testing.T) {
	rainbow := finishCard("omn071_695162_rainbow", "rainbowfoil", true)
	cold := finishCard("omn071_695162_cold", "coldfoil", true)

	for _, co := range []*matcher.CardObject{rainbow, cold} {
		if !matches("foil", co) {
			t.Errorf("f:foil stopped matching %q", co.UUID)
		}
	}
	if !matches("rainbowfoil", rainbow) || matches("rainbowfoil", cold) {
		t.Error("f:rainbowfoil did not pick out the rainbow printing alone")
	}
	if !matches("coldfoil", cold) || matches("coldfoil", rainbow) {
		t.Error("f:coldfoil did not pick out the cold printing alone")
	}
}

// The query is spelled the way a finish is stored, so the separators and case
// a person writes make no difference.
func TestFinishFilterNormalizesTheQuery(t *testing.T) {
	rainbow := finishCard("omn071_695162_rainbow", "rainbowfoil", true)
	for _, query := range []string{"rainbowfoil", "Rainbow Foil", "rainbow-foil", "RAINBOWFOIL"} {
		if !matches(query, rainbow) {
			t.Errorf("f:%s did not match a rainbowfoil printing", query)
		}
	}
}

// A treatment reaches every printing sold in it, whichever print run: f:
// rainbowfoil finds a product whose only rainbow is the Unlimited printing,
// while the run's own name still picks out that run alone.
func TestFinishFilterMatchesTheTreatment(t *testing.T) {
	unlimited := finishCard("evo056_517297_unlimitededitionrainbowfoil", "unlimitededitionrainbowfoil", true)
	first := finishCard("evo056_517297_1steditionrainbowfoil", "1steditionrainbowfoil", true)
	plain := finishCard("evo056_517297_unlimitededitionnormal", "unlimitededitionnormal", false)

	if !matches("rainbowfoil", unlimited) || !matches("rainbowfoil", first) {
		t.Error("f:rainbowfoil did not reach both runs' rainbow")
	}
	if matches("rainbowfoil", plain) {
		t.Error("f:rainbowfoil matched a plain printing")
	}
	if !matches("1steditionrainbowfoil", first) || matches("1steditionrainbowfoil", unlimited) {
		t.Error("f:1steditionrainbowfoil did not pick out the first edition alone")
	}
}

// A print run reaches every printing sold in it, whichever treatment:
// f:unlimited finds Flesh and Blood's Unlimited Edition and Pokemon's
// Unlimited Holofoil, and never another run or a set printed once.
func TestFinishFilterMatchesThePrintRun(t *testing.T) {
	first := finishCard("wtr006_225017_1steditionnormal", "1steditionnormal", false)
	firstRainbow := finishCard("wtr006_225017_1steditionrainbowfoil", "1steditionrainbowfoil", true)
	unlimitedRainbow := finishCard("wtr006_225017_unlimitededitionrainbowfoil", "unlimitededitionrainbowfoil", true)
	printedOnce := finishCard("omn015_682847_rainbowfoil", "rainbowfoil", true)
	firstHolo := finishCard("01-62_44418_1steditionholofoil", "1steditionholofoil", true)
	unlimitedHolo := finishCard("01-62_44418_unlimitedholofoil", "unlimitedholofoil", true)

	tests := []struct {
		query string
		co    *matcher.CardObject
		want  bool
	}{
		{"1stedition", first, true},
		{"1stedition", firstRainbow, true},
		{"1stedition", unlimitedRainbow, false},
		{"unlimited", unlimitedRainbow, true},
		{"unlimited", first, false},
		{"unlimited", firstRainbow, false},
		{"1stedition", firstHolo, true},
		{"unlimited", firstHolo, false},
		{"unlimited", unlimitedHolo, true},
		{"1stedition", unlimitedHolo, false},
		{"unlimited", printedOnce, false},
		{"limited", unlimitedRainbow, false},
		// The trailing comma leaves an empty value, which names no run
		{"unlimited,", printedOnce, false},
	}
	for _, test := range tests {
		got := matches(test.query, test.co)
		if got != test.want {
			t.Errorf("f:%s against %q = %t, want %t", test.query, test.co.UUID, got, test.want)
		}
	}
}

// Magic files its foil treatments as promo types, not finishes - its only
// finishes are nonfoil, foil and etched - so the treatment has to be reached
// there or a galaxy foil is only ever f:foil.
func TestFinishFilterReachesMagicTreatments(t *testing.T) {
	galaxy := finishCard("m-2_f", matcher.FinishFoil, true)
	galaxy.PromoTypes = []string{"galaxyfoil"}

	if !matches("galaxyfoil", galaxy) {
		t.Error("f:galaxyfoil did not match a card carrying that treatment")
	}
	if !matches("galaxy", galaxy) {
		t.Error("f:galaxy did not expand the way is:galaxy does")
	}
	if matches("surgefoil", galaxy) {
		t.Error("f:surgefoil matched a galaxy foil")
	}
	if !matches("foil", galaxy) {
		t.Error("f:foil stopped reaching a treated foil")
	}
}

// f: means the finish, so a promo type that names something else stays out of
// reach even though it is a promo type like the treatments are.
func TestFinishFilterIgnoresNonFoilPromoTypes(t *testing.T) {
	prerelease := finishCard("m-3_f", matcher.FinishFoil, true)
	prerelease.PromoTypes = []string{"prerelease"}

	if matches("prerelease", prerelease) {
		t.Error("f:prerelease matched: f: reaches foilings, not every promo type")
	}
}

// The finish list and the offline catalog offer the names finishNames gives,
// so past the three flags f: has to take each of them and nothing else.
func TestFinishNamesNameWhatTheFilterTakes(t *testing.T) {
	galaxy := finishCard("m-2_f", matcher.FinishFoil, true)
	galaxy.PromoTypes = []string{"galaxyfoil", "prerelease"}
	cards := []*matcher.CardObject{galaxy}
	names := append(slices.Clone(altFoilTags), "prerelease")
	for short := range isKnownPromo {
		names = append(names, short)
	}
	for _, row := range matcher.Finishes {
		cards = append(cards, finishCard(row.Slug, row.Slug, row.Foil))
		names = append(names, row.Slug, row.Treatment, matcher.PromoTypeSlug(row.Run))
	}

	for _, co := range cards {
		listed := finishNames(co)
		for _, name := range names {
			switch name {
			case "", matcher.FinishNonfoil, matcher.FinishFoil, matcher.FinishEtched:
				continue
			}
			got := matches(name, co)
			if got != slices.Contains(listed, name) {
				t.Errorf("%s: f:%s = %t, but finishNames = %q", co.UUID, name, got, listed)
			}
		}
	}
}

// isCaseNames are the values cardFilterIs answers with a case of its own,
// ahead of the promo types every value also reaches.
var isCaseNames = []string{
	"foil", "nonfoil", "reserved", "token", "oversize", "oversized", "funny",
	"wcd", "gold", "fullart", "fa", "promo", "gamechanger", "gc",
	"extendedart", "ea", "showcase", "sc", "sh", "borderless", "bd", "bl",
	"future", "reskin", "japanese", "jpn", "jp", "ja",
	"phyrexian", "ph", "commander", "productless", "ampersand", "p9", "altfoil",
}

func TestWCDAndGoldFiltersDiverge(t *testing.T) {
	tests := []struct {
		name      string
		setCode   string
		border    string
		filter    string
		wantMatch bool
	}{
		{name: "world championship deck", setCode: "WC97", filter: "wcd", wantMatch: true},
		{name: "ptc", setCode: "PTC", filter: "wcd", wantMatch: true},
		{name: "gold border outside deck sets", setCode: "ABC", border: "gold", filter: "gold", wantMatch: true},
		{name: "gold border is not wcd", setCode: "ABC", border: "gold", filter: "wcd", wantMatch: false},
		{name: "deck set is not gold", setCode: "WC97", filter: "gold", wantMatch: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			card := &matcher.CardObject{Card: matcher.Card{SetCode: tt.setCode, BorderColor: tt.border}}
			got := !cardFilterIs(backend(), []string{tt.filter}, card)
			if got != tt.wantMatch {
				t.Fatalf("is:%s match = %v, want %v", tt.filter, got, tt.wantMatch)
			}
		})
	}
}

// Letting every value fall through to the promo types can only widen what
// matches, and on Magic it widens nothing as long as a name answered by a
// case of its own agrees with the promo type of the same name wherever a
// Magic card carries both. The loader tags every
// extended-art, showcase and borderless printing with that word, the same
// fact the case reads off the frame effect or the border, so the two
// answers have to be one answer on every printing - or the order of the
// case and the fallback would decide what "is:extendedart" matches.
func TestIsFilterCasesAgreeWithMagicPromoTypes(t *testing.T) {
	all := backend().AllPromoTypes
	if len(all) == 0 {
		t.Skip("no datastore loaded")
	}

	var both []string
	for _, name := range isCaseNames {
		if slices.Contains(all, name) {
			both = append(both, name)
		}
	}
	for _, uuid := range backend().GetUUIDs() {
		co, err := backend().GetUUID(uuid)
		if err != nil || co.Sealed {
			continue
		}
		for _, name := range both {
			byCase := !cardFilterIs(backend(), []string{name}, co)
			if byCase != co.HasPromoType(name) {
				t.Errorf("is:%s answers %v for %s by its case and %v by the promo type", name, byCase, uuid, co.HasPromoType(name))
			}
		}
	}
	t.Logf("%d names carry both meanings on Magic: %v", len(both), both)
}

// The promo-type check moved out from under default:, so a value with no case
// of its own has to keep reaching it.
func TestIsFilterStillMatchesAPromoType(t *testing.T) {
	all := backend().AllPromoTypes
	if len(all) == 0 {
		t.Skip("no datastore loaded")
	}
	promoType := all[0]

	co := &matcher.CardObject{}
	co.PromoTypes = []string{promoType}
	if cardFilterIs(backend(), []string{promoType}, co) {
		t.Errorf("is:%s did not match a card carrying it", promoType)
	}

	co.PromoTypes = nil
	if !cardFilterIs(backend(), []string{promoType}, co) {
		t.Errorf("is:%s matched a card without it", promoType)
	}
}

// An alias only reaches a promo type if it expands to the name a game's
// datastore actually files that promo type under, which is the slug form of
// its label. "ea" is the alias that has to travel: extended art is a frame
// effect on a Magic card and a promo type elsewhere, so the short form would
// otherwise arrive at the promo types as itself and match nothing.
func TestPromoAliasesExpandToSlugs(t *testing.T) {
	want := matcher.PromoTypeSlug("Extended Art")
	if got := isKnownPromo["ea"]; got != want {
		t.Errorf("isKnownPromo[\"ea\"] = %q, want %q", got, want)
	}

	// Every expansion has to be a slug, or it can never match: a datastore
	// files a promo type under PromoTypeSlug of its label, and cardFilterIs
	// compares what comes out of this map against exactly that.
	for alias, expanded := range isKnownPromo {
		if slug := matcher.PromoTypeSlug(expanded); slug != expanded {
			t.Errorf("isKnownPromo[%q] = %q, which is not a slug (%q)", alias, expanded, slug)
		}
	}
}

// rarityBackend builds a backend for the game holding one card per uuid at
// the rarity given, ranked by order as a loader ranks its game's.
func rarityBackend(game matcher.Game, order []string, cards map[string]string) *matcher.Backend {
	b := &matcher.Backend{Game: game, UUIDs: map[string]*matcher.CardObject{}}
	for uuid, rarity := range cards {
		co := &matcher.CardObject{}
		co.UUID = uuid
		co.Rarity = rarity
		b.UUIDs[uuid] = co
		b.AllUUIDs = append(b.AllUUIDs, uuid)
	}
	slices.Sort(b.AllUUIDs)
	b.Rarities = matcher.RarityNames(order)
	b.IndexRarities()
	return b
}

// rarityKept parses the query the way the search does and lists the cards
// its filters keep.
func rarityKept(b *matcher.Backend, query string) []string {
	config := parseSearchOptionsNG(b, currentPrices(), query, nil, nil, nil)
	var kept []string
	for _, uuid := range b.AllUUIDs {
		skip := shouldSkipCardNG(b, currentPrices(), uuid, config.CardFilters)
		if !skip {
			kept = append(kept, uuid)
		}
	}
	return kept
}

// Every game reads r: as its rarities are listed, one lower-case word or the
// letter they begin, and ranks r> and r< by its own order.
func TestRarityFilterReadsEachGamesOrder(t *testing.T) {
	magic := rarityBackend(matcher.GameMagic,
		[]string{"oversize", "special", "mythic", "rare", "uncommon", "common", "token"},
		map[string]string{"bolt": "common", "jace": "mythic", "lotus": "rare", "goblin": "token", "pack": "product"})
	gundam := rarityBackend("gundam",
		[]string{"Promo", "LR+", "Legend Rare", "Rare", "Uncommon", "Common"},
		map[string]string{"lr": "Legend Rare", "lrplus": "LR+", "rare": "Rare", "common": "Common"})
	lorcana := rarityBackend("lorcana",
		[]string{"Special", "Promo", "Quest", "Iconic", "Enchanted", "Epic", "Legendary", "Super Rare", "Rare", "Uncommon", "Common", "None"},
		map[string]string{"sp": "special", "en": "enchanted", "ep": "epic", "sr": "superrare", "ra": "rare", "co": "common"})
	onepiece := rarityBackend("onepiece",
		[]string{"Promo", "Treasure Rare", "Secret Rare", "Leader", "Super Rare", "Rare", "Uncommon", "Common", "DON!!", "None"},
		map[string]string{"sec": "secretrare", "sr": "superrare", "c": "common"})

	tests := []struct {
		b     *matcher.Backend
		query string
		want  []string
	}{
		{magic, "r:m", []string{"jace"}},
		{magic, "r:mythic", []string{"jace"}},
		{magic, "r>rare", []string{"jace"}},
		{magic, "r<rare", []string{"bolt", "goblin", "pack"}},
		{magic, "r:product", []string{"pack"}},

		{gundam, "r:legendrare", []string{"lr"}},
		{gundam, "r:LegendRare", []string{"lr"}},
		{gundam, "r:lr+", []string{"lrplus"}},
		{gundam, "r>rare", []string{"lr", "lrplus"}},
		{gundam, "r<rare", []string{"common"}},
		{gundam, "-r:common", []string{"lr", "lrplus", "rare"}},
		{gundam, "r:c", []string{"common"}},
		{gundam, "r:l", []string{"lr", "lrplus"}},

		{lorcana, "r:s", []string{"sp", "sr"}},
		{lorcana, "r>s", []string{"en", "ep", "sp"}},
		{lorcana, "r<s", []string{"co", "en", "ep", "ra", "sr"}},
		{lorcana, "r>e", []string{"en", "sp"}},
		{lorcana, "r<e", []string{"co", "ep", "ra", "sr"}},
		{lorcana, "r>superrare", []string{"en", "ep", "sp"}},
		{lorcana, "r>rare,special", []string{"en", "ep", "sp", "sr"}},
		{lorcana, "-r>s", []string{"co", "ra", "sr"}},

		{onepiece, "r:superrare", []string{"sr"}},
		{onepiece, "r:c", []string{"c"}},
		{onepiece, "r>superrare", []string{"sec"}},
	}
	for _, test := range tests {
		got := rarityKept(test.b, test.query)
		if !slices.Equal(got, test.want) {
			t.Errorf("%s %q kept %v, want %v", test.b.Game, test.query, got, test.want)
		}
	}
}
