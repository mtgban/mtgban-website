package main

import (
	"maps"
	"slices"
	"strings"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/internal/suggest"
)

// rekeyFilters reads a filter whose key does not take its value under the
// key that does: "is:plst" names no tag, "s:plst" names The List. A filter
// is rekeyed when it keeps none of the cards the rest of the query finds,
// or answers them as it does a value naming nothing. Every other key the
// parser takes with the same operation is tried, shorter keys first and
// reverse alphabetically at one length, so that s: wins over its alias e:.
// A key stands in only where it parses into a card filter and reads each
// comma-separated value whole, as one value that keeps cards and answers
// differently than a value naming nothing: ci:modern reads six colour
// letters and never stands in, nor does a key matching by pattern, which
// a short value matches by chance. A filter whose own key reads its value
// somewhere is left as typed: c:r keeps no Counterspell, but it is no typo.
// Neither is a comparison, nor a filter that parses into no card filter,
// region:jp or sort:chrono, unless it is a store filter naming no store or
// a set filter naming no set.
// name is what the query searches by name and pinned the scope bar's
// filters; the cards are looked up once for every key. An on: naming one
// of the reader's backpacks, packs, stays as typed and the rest of the
// query is measured inside it. A query that pools a store's cards is not
// rekeyed.
//
// The page is public, so the work is bounded: a query with more than
// maxRekeyFilters filters is not rekeyed, nor a filter of more than
// maxRekeyValues values. The query is searched once, without the filters
// tried, and the cards it finds are walked once: what the rest of the
// query finds for a filter is the cards every other filter tried keeps.
// A walk of the datastore follows for each filter a key stands in for; its
// answer depends on the filter alone, so reads keeps it by the filter as
// typed for the next name a did-you-mean tries.
func rekeyFilters(ds *datastore, p *prices, name, filters []string, pinned []FilterElem, packs map[string]map[string]bool, sealed bool, reads map[string]bool) ([]string, bool) {
	if len(filters) > maxRekeyFilters {
		return filters, false
	}

	plainMode := parseSearchPage(ds, p, "", sealed, false, nil, nil, nil).SearchMode
	keys := slices.Collect(maps.Keys(FilterOperations))
	slices.SortFunc(keys, func(a, b string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return strings.Compare(b, a)
	})

	others := slices.Clone(name)
	var tries []rekeyTry
	for i, filter := range filters {
		index := strings.IndexAny(filter, ":<>")
		if index == -1 {
			others = append(others, filter)
			continue
		}
		key, op, value := strings.ToLower(filter[:index]), filter[index:index+1], filter[index+1:]
		negate := strings.HasPrefix(key, "-")
		key = strings.TrimPrefix(key, "-")
		if FilterOperations[key] == nil || op != ":" || len(suggest.SplitList(value)) > maxRekeyValues {
			others = append(others, filter)
			continue
		}
		if key == "on" && slices.ContainsFunc(fixupOnNG(value), func(v string) bool { return packs[v] != nil }) {
			others = append(others, filter)
			continue
		}
		// A filter that is no card filter reads its value its own way,
		// region:jp or sort:chrono, and stays as typed; a store filter
		// naming no store and a set filter naming no set are the ones
		// read under another key.
		elem, ok := cardFilterOf(ds, p, filter, sealed, plainMode)
		store := key == "store" || key == "seller" || key == "vendor"
		if !ok && (!store || namesStores(p, value)) && !setFilterNamesNothing(ds.backend, filter) {
			others = append(others, filter)
			continue
		}

		// not: is a negated is:, so the sign is read off what the
		// filter parses into rather than off its spelling.
		t := rekeyTry{index: i, key: filter[:index+1]}
		var tried []FilterElem
		if ok {
			tried = append(tried, elem)
			negate = elem.Negate
			t.typed = newRekeyPart(ds, p, elem, t.key, sealed, plainMode)
		}
		prefix := ""
		if negate {
			prefix = "-"
		}
		for _, key := range keys {
			if !slices.Contains(FilterOperations[key], op) {
				continue
			}
			token := prefix + key + op + value
			elem, ok := cardFilterOf(ds, p, token, sealed, plainMode)
			if !ok || elem.Regexp != nil || elem.Negate != negate || slices.ContainsFunc(tried, elem.sameAs) {
				continue
			}
			tried = append(tried, elem)
			candidate, ok := newRekeyCandidate(ds, p, prefix+key+op, value, sealed, plainMode)
			if ok {
				candidate.token = token
				t.candidates = append(t.candidates, candidate)
			}
		}
		tries = append(tries, t)
	}
	if len(tries) == 0 {
		return filters, false
	}

	config := parseSearchPage(ds, p, strings.Join(others, " "), sealed, false, nil, nil, nil)
	applySearchScope(&config, SearchConfig{CardFilters: pinned})
	if sealed {
		config.SearchMode = "sealed"
	}
	// What a pool judged by offers holds depends on the stores the reader
	// may see, which only the search itself knows.
	if poolsByOffers(config.CardFilters) {
		return filters, false
	}
	applyBackpacks(ds.backend, &config, packs)
	// The default mode answers a name's exact cards where the filters keep
	// one and every name it begins otherwise, so the search runs by prefix
	// and a filter's rest holds the exact cards alone where one survives.
	exact := map[string]bool{}
	if config.SearchMode == "" && config.CleanQuery != "" {
		uuids, err := ds.backend.SearchEquals(config.CleanQuery)
		if err == nil {
			config.SearchMode = "prefix"
			for _, uuid := range uuids {
				exact[uuid] = true
			}
		}
	}
	found, err := searchAndFilter(ds, p, config)
	if err != nil {
		return filters, false
	}
	exactRest := make([]bool, len(tries))
	for _, cardID := range found {
		if !exact[cardID] {
			continue
		}
		co, err := ds.backend.GetUUID(cardID)
		if err != nil {
			continue
		}
		dropped, by := droppedBy(ds.backend, p, tries, co)
		for j := range tries {
			if dropped == 0 || (dropped == 1 && by == j) {
				exactRest[j] = true
			}
		}
	}
	for _, cardID := range found {
		co, err := ds.backend.GetUUID(cardID)
		if err != nil {
			continue
		}
		// A card is in a filter's rest when no other filter tried drops it.
		dropped, by := droppedBy(ds.backend, p, tries, co)
		for j := range tries {
			if (dropped == 0 || (dropped == 1 && by == j)) && (exact[cardID] || !exactRest[j]) {
				tries[j].try(ds.backend, p, co)
			}
		}
	}

	out := slices.Clone(filters)
	var rekeyed bool
	for _, t := range tries {
		if t.typed != nil && !t.typed.failed() {
			continue
		}
		for _, c := range t.candidates {
			if slices.ContainsFunc(c.parts, rekeyPart.failed) {
				continue
			}
			// Asked only of a filter some key would stand in for: the
			// walk covers the whole datastore when the value names nothing.
			anywhere, asked := reads[filters[t.index]]
			if t.typed != nil && !asked {
				anywhere = readsAnywhere(ds, p, t.typed.filter[0], t.key, sealed, plainMode)
				reads[filters[t.index]] = anywhere
			}
			if t.typed == nil || !anywhere {
				out[t.index] = c.token
				rekeyed = true
			}
			break
		}
	}
	return out, rekeyed
}

// poolsByOffers reports whether an in: among the filters, or nested in one,
// holds what stores offer.
func poolsByOffers(filters []FilterElem) bool {
	return slices.ContainsFunc(filters, func(filter FilterElem) bool {
		return filter.Pool != nil && (len(filter.Pool.PostFilters) > 0 || filter.Pool.GradedOnly || poolsByOffers(filter.Pool.CardFilters))
	})
}

// rekeyText is a search bar's text with tokens, filters in it, read under
// the keys that find cards for the rest of the search (see rekeyFilters),
// or empty where none is. config is the parse of the typed query without
// them, and pinned the filters of the scope bar it is narrowed by. For the
// scope bar's own text, tokens are its filters that apply to the query,
// without a finish the query overrode.
func rekeyText(ds *datastore, p *prices, text string, tokens []string, config SearchConfig, pinned []FilterElem, packs map[string]map[string]bool, sealed bool) string {
	if config.SearchMode == "hashing" || config.SearchMode == "scryfall" {
		return ""
	}
	var query []string
	if config.CleanQuery != "" {
		query = append(query, quoteIfFilter(config.CleanQuery))
	}
	if config.NumberTerms != "" {
		query = append(query, config.NumberTerms)
	}
	query = append(query, config.AppliedFilters...)
	filters, rekeyed := rekeyFilters(ds, p, query, tokens, pinned, packs, sealed, map[string]bool{})
	if !rekeyed {
		return ""
	}
	for i, token := range tokens {
		if filters[i] != token {
			text = suggest.ReplaceField(text, token, filters[i])
		}
	}
	return text
}

// droppedBy counts the filters tried that drop a card, and names the last
// of them; a store filter drops no card.
func droppedBy(b *matcher.Backend, p *prices, tries []rekeyTry, co *matcher.CardObject) (dropped, by int) {
	for j, t := range tries {
		if t.typed != nil && shouldSkipCard(b, p, co, t.typed.filter) {
			dropped, by = dropped+1, j
		}
	}
	return dropped, by
}

// rekeyTry is one filter rekeyFilters reads anew: where it sits in the
// query, its key as typed, what it parses into if it is a card filter,
// and the keys its value is tried under.
type rekeyTry struct {
	index      int
	key        string
	typed      *rekeyPart
	candidates []rekeyCandidate
}

// try reads a card the rest of the query finds, past the filter as typed
// once that reads its value.
func (t *rekeyTry) try(b *matcher.Backend, p *prices, co *matcher.CardObject) {
	if t.typed != nil {
		t.typed.try(b, p, co)
		if !t.typed.failed() {
			return
		}
	}
	for j := range t.candidates {
		for k := range t.candidates[j].parts {
			t.candidates[j].parts[k].try(b, p, co)
		}
	}
}

// readsAnywhere reports whether a filter keeps a card somewhere in the
// datastore and reads its value there, as a filter naming nothing does not.
func readsAnywhere(ds *datastore, p *prices, elem FilterElem, key string, sealed bool, plainMode string) bool {
	part := newRekeyPart(ds, p, elem, key, sealed, plainMode)
	for _, co := range ds.backend.UUIDs {
		part.try(ds.backend, p, co)
		if !part.failed() {
			return true
		}
	}
	return false
}

// namesStores reports whether every comma-separated value names a loaded
// store, by shorthand or by name, read past an option the way the parser
// reads store:empty:ck.
func namesStores(p *prices, value string) bool {
	subCodes := strings.Split(value, ":")
	if len(subCodes) > 1 {
		value = subCodes[1]
	}
	idx := &p.index
	for _, store := range fixupStoreCodeNG(p, value) {
		_, seller := p.storeSellerFold(store)
		_, vendor := idx.vendorFold[store]
		if !seller && !vendor {
			return false
		}
	}
	return true
}

// maxRekeyFilters is how many filters a query may carry, and
// maxRekeyValues how many comma-separated values a filter may, and still
// be rekeyed.
const (
	maxRekeyFilters = 3
	maxRekeyValues  = 3
)

// rekeyCandidate is one key a filter's value is tried under, one part per
// comma-separated value.
type rekeyCandidate struct {
	token string
	parts []rekeyPart
}

// newRekeyCandidate parses each value under key, which carries its sign
// and operation, and fails where one does not parse into a card filter of
// one value.
func newRekeyCandidate(ds *datastore, p *prices, key, value string, sealed bool, plainMode string) (rekeyCandidate, bool) {
	var c rekeyCandidate
	for _, part := range suggest.SplitList(value) {
		elem, ok := cardFilterOf(ds, p, key+part, sealed, plainMode)
		if !ok || len(elem.Values) != 1 {
			return c, false
		}
		c.parts = append(c.parts, *newRekeyPart(ds, p, elem, key, sealed, plainMode))
	}
	return c, true
}

// newRekeyPart pairs the filter a value parsed into with the one
// nonsenseValue parses into under the same key. A key that takes no
// nonsense, as s: drops a set that is not one, reads its value.
func newRekeyPart(ds *datastore, p *prices, elem FilterElem, key string, sealed bool, plainMode string) *rekeyPart {
	part := &rekeyPart{filter: []FilterElem{elem}}
	nonsense, ok := cardFilterOf(ds, p, key+nonsenseValue, sealed, plainMode)
	if ok {
		part.nonsense = []FilterElem{nonsense}
	} else {
		part.readsValue = true
	}
	return part
}

// rekeyPart is one value a key is tried with, and what it did to the
// cards the rest of the query finds: whether it kept one, and whether it
// answered one differently than nonsenseValue does.
type rekeyPart struct {
	filter   []FilterElem
	nonsense []FilterElem

	keeps, readsValue bool
}

func (part *rekeyPart) try(b *matcher.Backend, p *prices, co *matcher.CardObject) {
	if !part.failed() {
		return
	}
	skip := shouldSkipCard(b, p, co, part.filter)
	part.keeps = part.keeps || !skip
	if !part.readsValue && skip != shouldSkipCard(b, p, co, part.nonsense) {
		part.readsValue = true
	}
}

func (part rekeyPart) failed() bool {
	return !part.keeps || !part.readsValue
}

// nonsenseValue is a filter value that names nothing, to tell a key that
// reads its value from one that answers the same whatever it is given.
const nonsenseValue = "zzqxzzqx"

// cardFilterOf is the one card filter a filter token parses into, if that
// is all it parses into and it leaves the search in plainMode, the mode
// the empty query parses into.
func cardFilterOf(ds *datastore, p *prices, token string, sealed bool, plainMode string) (FilterElem, bool) {
	config := parseSearchPage(ds, p, token, sealed, false, nil, nil, nil)
	if len(config.CardFilters) != 1 || config.CleanQuery != "" || config.SearchMode != plainMode {
		return FilterElem{}, false
	}
	return config.CardFilters[0], true
}

// sameAs reports whether two filters ask the same of a card.
func (f FilterElem) sameAs(other FilterElem) bool {
	return f.Name == other.Name && f.Negate == other.Negate && slices.Equal(f.Values, other.Values)
}
