package main

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/mtgban"

	"github.com/mtgban/mtgban-website/banprice"
	"github.com/mtgban/mtgban-website/internal/currency"
)

// The v2 price maps are built straight from the stores' records, not from
// v1's, so every condition a store prices is kept. They follow v1 in what they read:
// the same stores, filters and id modes.

// v2Finish is the finish a card's prices are filed under in v2.
func v2Finish(co *matcher.CardObject) string {
	if co.Sealed {
		return banprice.FinishSealed
	}
	return co.Finish
}

// v2IDModes are the id systems v2 keys cards by, MTGBAN ids spelt ban. v1
// reads any other value as the default, MTGBAN ids; v2 refuses it, so a
// misspelt one is not mistaken for a request for them.
var v2IDModes = []string{"ban", "tcg", "scryfall", "mtgjson", "mkm", "ck", "name"}

// checkV2ID refuses an id mode v2 does not know, naming the ones it does; no
// mode asks for the endpoint's default.
func checkV2ID(id string) error {
	if id == "" || slices.Contains(v2IDModes, id) {
		return nil
	}
	return fmt.Errorf("unknown id %q, use one of %s", id, strings.Join(v2IDModes, ", "))
}

// v2IDSystems are the id systems a v2 path can name a card by, as in
// retail/cm/865548.json. A path naming none looks its id up in every one but
// cm, whose numbers TCGplayer gives to other cards.
var v2IDSystems = []string{"ban", "mtgjson", "scryfall", "tcgp", "cm"}

// checkV2System refuses an id system a path cannot name a card by, naming
// the ones it can.
func checkV2System(system string) error {
	if slices.Contains(v2IDSystems, system) {
		return nil
	}
	return fmt.Errorf("unknown id system %q, use one of %s", system, strings.Join(v2IDSystems, ", "))
}

// v2SystemUUID is the uuid of the card id names in system, and in no other,
// or "" where it names none, or more than one.
func v2SystemUUID(b *matcher.Backend, p *prices, system, id string) string {
	switch system {
	case "mtgjson":
		co, err := b.GetUUID(id)
		if err == nil && co.Sealed {
			return id
		}
		return b.ConvertID(matcher.IDSpaceMTGJSON, id)
	case "scryfall":
		return b.ConvertID(matcher.IDSpaceScryfall, id)
	case "tcgp":
		uuid := b.ConvertID(matcher.IDSpaceTCGplayer, id)
		if uuid != "" {
			return uuid
		}
		// Only Magic files its sealed products' ids beside its cards'
		for _, sealed := range b.AllSealedUUIDs {
			co, err := b.GetUUID(sealed)
			if err != nil || id == "" || co.Identifiers["tcgplayerProductId"] != id {
				continue
			}
			if uuid != "" {
				return ""
			}
			uuid = sealed
		}
		return uuid
	case "cm":
		// The shelves first, as v2Keyer reads them: the datastore names a
		// Cardmarket id for few cards outside Magic
		uuid := p.mkmIDs.Resolve(b, id)
		if uuid != "" {
			return uuid
		}
		return b.ConvertID(matcher.IDSpaceCardmarket, id)
	}
	id = magic.CurrentID(b, id)
	_, err := b.GetUUID(id)
	if err != nil {
		return ""
	}
	return id
}

// v2BareSystem is the system an id of no named one is in, in the order the
// matcher reads them, and BAN where no other has it. A BAN id can be another
// system's too, Magic's nonfoil being its MTGJSON id, and is then read as that.
func v2BareSystem(b *matcher.Backend, id string) string {
	if b.ConvertID(matcher.IDSpaceMTGJSON, id) != "" {
		return "mtgjson"
	}
	if b.ConvertID(matcher.IDSpaceScryfall, id) != "" {
		return "scryfall"
	}
	if b.ConvertID(matcher.IDSpaceTCGplayer, id) != "" {
		return "tcgp"
	}
	return "ban"
}

// v2SystemFinishes is the uuids id names in system, "" for an id of no named
// one. A BAN id names its own finish alone, any other every finish of the card
// that goes by it. A finish with no id in the system stays, and an id no
// finish goes by now, an old one of the card's, names them all.
func v2SystemFinishes(b *matcher.Backend, p *prices, system, id string) []string {
	if system == "" {
		system = v2BareSystem(b, id)
	}
	uuids := finishUUIDs(b, v2SystemUUID(b, p, system, id))
	if len(uuids) == 0 {
		return nil
	}
	if system == "ban" {
		return uuids[:1]
	}
	mode := map[string]string{"mtgjson": "mtgjson", "scryfall": "scryfall", "tcgp": "tcg", "cm": "mkm"}[system]
	keyOf := v2Keyer(b, p, mode, "", b.UUIDs[uuids[0]].Sealed, p.storeSellers())
	var out []string
	named := false
	for _, uuid := range uuids {
		key := keyOf(b.UUIDs[uuid])
		if key == id || key == "" {
			out = append(out, uuid)
		}
		named = named || key == id
	}
	if !named {
		return uuids
	}
	return out
}

// v2PathCards is apiPathCards for a v2 path, whose ids are in system, "" for
// none named, and can be several with commas between them. An id naming no card
// is left out. The edition is "" where the cards are in more than one.
func v2PathCards(b *matcher.Backend, p *prices, system, ids string) (string, []string) {
	if system == "" {
		set, err := b.GetSet(ids)
		if err == nil {
			return set.Code, nil
		}
	}
	var uuids []string
	for _, id := range strings.Split(ids, ",") {
		uuids = append(uuids, v2SystemFinishes(b, p, system, strings.TrimSpace(id))...)
	}
	if len(uuids) == 0 {
		return "", nil
	}
	uuids = dedupeKeys(uuids)
	edition := b.UUIDs[uuids[0]].SetCode
	for _, uuid := range uuids {
		if b.UUIDs[uuid].SetCode != edition {
			return "", uuids
		}
	}
	return edition, uuids
}

// v2CardmarketShelves are the Cardmarket shelves v2 reads a card's product
// off, in the order they answer. Low and Trend name the same product for a
// card they both price, and Low prices a few more.
func v2CardmarketShelves(sealed bool) []string {
	if sealed {
		return []string{"MKMSealed"}
	}
	return []string{"MKMLow", "MKMTrend"}
}

// v2Keyer is how a request keys its cards: by mode, as v1 does, but for
// Cardmarket by the product the shelves price a card under, where they price
// it, since the datastore's Cardmarket ids are incomplete. The shelves come
// from the one sellers snapshot handed in, so one response keys every card
// from the same shelves.
func v2Keyer(b *matcher.Backend, p *prices, mode, lang string, sealed bool, sellers []mtgban.Seller) func(*matcher.CardObject) string {
	if mode != "mkm" {
		return func(co *matcher.CardObject) string { return getIDFromMode(b, p, mode, lang, co) }
	}
	var shelves []mtgban.InventoryRecord
	for _, name := range v2CardmarketShelves(sealed) {
		for _, seller := range sellers {
			if strings.EqualFold(seller.Info().Shorthand, name) {
				shelves = append(shelves, seller.Inventory())
			}
		}
	}
	return func(co *matcher.CardObject) string {
		for _, shelf := range shelves {
			entries := shelf[co.UUID]
			if len(entries) > 0 && entries[0].OriginalID != "" {
				return entries[0].OriginalID
			}
		}
		return getIDFromMode(b, p, mode, lang, co)
	}
}

// v2Cards is the cards a filtered request asks for, kept to its finish and
// to singles or sealed, and whether the request is filtered at all.
func v2Cards(b *matcher.Backend, p *prices, filterByEdition string, filterByHash []string, filterByFinish string, sealed bool) ([]string, bool) {
	if filterByEdition == "" && filterByHash == nil {
		return nil, false
	}
	uuids := resolveEditionFilter(b, filterByEdition, filterByHash, sealed)
	config := apiSearchConfig(b, uuids, nil, filterByFinish, sealed)
	return filterUUIDs(b, p, config.UUIDs, config.CardFilters), true
}

// v2Section is one price section of a v2 response, retail or buylist: the
// stores it reads and the cards it covers, walked card by card as the
// response is written rather than gathered first.
type v2Section struct {
	stores []v2Store
	keyOf  func(*matcher.CardObject) string
	// The cards a filtered request asks for; a full dump walks every card
	// a store prices.
	cardIDs  []string
	filtered bool
	// A full dump's finish filter, which a filtered request has applied to
	// cardIDs already.
	finishFilter []string
}

// v2Store is one store of a section: the cards it prices, and how it files
// one card's entries into a list.
type v2Store struct {
	name  string
	cards func(yield func(string) bool)
	file  func(list []banprice.Entry, cardID string, co *matcher.CardObject, d currency.Display) []banprice.Entry

	info    mtgban.ScraperInfo
	display currency.Display
}

// showIn prices the sections a request reads in d, each store at its own
// rate where it quotes that currency.
func showIn(d currency.Display, sections ...*v2Section) {
	for _, section := range sections {
		if section == nil {
			continue
		}
		for i := range section.stores {
			store := &section.stores[i]
			store.display = d.For(store.info.Currency, store.info.CurrencyRate)
		}
	}
}

// newV2Store reads a store's record: every priced entry it has for a card,
// with Available from stock where that is not nil, once per condition since
// the stock covers every entry of it, and otherwise from the entry.
func newV2Store[T mtgban.GenericEntry](info mtgban.ScraperInfo, record map[string][]T, withQty, withCondition, buying bool, stock func(string, mtgban.Condition) (int, bool)) v2Store {
	return v2Store{
		name: info.Shorthand,
		info: info,
		cards: func(yield func(string) bool) {
			for cardID := range record {
				if !yield(cardID) {
					return
				}
			}
		},
		file: func(list []banprice.Entry, cardID string, co *matcher.CardObject, d currency.Display) []banprice.Entry {
			entries := record[cardID]
			var stocked mtgban.Condition
			for i := range entries {
				// To the cent, dropping the offers too small to make one
				price := d.Round(entries[i].Pricing())
				if unpriced(price) {
					continue
				}
				entry := banprice.Entry{Price: price}
				if withCondition && !co.Sealed {
					entry.Condition = string(entries[i].Condition())
				}
				if withQty {
					entry.Qty = entries[i].Qty()
				}
				inv, isInventory := any(entries[i]).(mtgban.InventoryEntry)
				if stock != nil && entries[i].Condition() != stocked {
					stocked = entries[i].Condition()
					entry.Available, _ = stock(cardID, stocked)
				} else if stock == nil && isInventory {
					entry.Available = inv.Available
				}
				if list == nil {
					// Merge folds the rows into one entry per condition
					size := min(len(entries)-i, len(banprice.ConditionOrder))
					if entry.Condition == "" {
						size = 1
					}
					list = make([]banprice.Entry, 0, size)
				}
				list = banprice.Merge(list, entry, buying)
			}
			return list
		},
	}
}

// pricesByCondition reports whether the API files a store's prices by
// condition: every store but an index, and an index only the API serves.
func pricesByCondition(info mtgban.ScraperInfo) bool {
	return !info.MetadataOnly || Config().apiOnly(info.Shorthand)
}

// sellerSectionV2 is the retail section of a request.
func sellerSectionV2(b *matcher.Backend, p *prices, mode, lang string, enabledStores []string, filterByEdition string, filterByHash []string, filterByFinish string, sealed bool) *v2Section {
	sellers := p.storeSellers()
	section := newV2Section(b, p, mode, lang, filterByEdition, filterByHash, filterByFinish, sealed, sellers)
	for _, seller := range sellers {
		info := seller.Info()
		if info.SealedMode != sealed || !slices.Contains(enabledStores, info.Shorthand) {
			continue
		}
		withQty := !info.MetadataOnly && !info.NoQuantityInventory
		section.stores = append(section.stores, newV2Store(info, seller.Inventory(), withQty, pricesByCondition(info), false, v2Stock(info.Shorthand)))
	}
	return section
}

// vendorSectionV2 is the buylist section of a request.
func vendorSectionV2(b *matcher.Backend, p *prices, mode, lang string, enabledStores []string, filterByEdition string, filterByHash []string, filterByFinish string, sealed bool) *v2Section {
	section := newV2Section(b, p, mode, lang, filterByEdition, filterByHash, filterByFinish, sealed, p.storeSellers())
	for _, vendor := range p.vendors {
		info := vendor.Info()
		if info.SealedMode != sealed || !slices.Contains(enabledStores, info.Shorthand) {
			continue
		}
		// An index vendor's quantity is a want-count where it says so
		withQty := !info.MetadataOnly || info.QuantityPriority
		section.stores = append(section.stores, newV2Store(info, vendor.Buylist(), withQty, pricesByCondition(info), true, nil))
	}
	return section
}

// searchSectionV2 is a section over the cards a search found, deduplicated,
// keyed off the sellers snapshot handed in.
func searchSectionV2(b *matcher.Backend, p *prices, mode, lang string, cardIDs []string, sealed bool, sellers []mtgban.Seller) *v2Section {
	return &v2Section{keyOf: v2Keyer(b, p, mode, lang, sealed, sellers), cardIDs: dedupeKeys(cardIDs), filtered: true}
}

// sellerSearchV2 is the retail section of a v2 search: the cards it found,
// with every entry the search's store, condition and price filters keep.
func sellerSearchV2(b *matcher.Backend, p *prices, mode, lang string, cardIDs []string, config SearchConfig, sealed bool) *v2Section {
	sellers := p.storeSellers()
	section := searchSectionV2(b, p, mode, lang, cardIDs, sealed, sellers)
	for _, seller := range sellers {
		if shouldSkipStoreNG(seller, config.StoreFilters) {
			continue
		}
		info := seller.Info()
		inventory := seller.Inventory()
		found := map[string][]mtgban.InventoryEntry{}
		for _, cardID := range section.cardIDs {
			for _, entry := range inventory[cardID] {
				if sellerEntryFound(p, info, cardID, entry, &config) {
					found[cardID] = append(found[cardID], entry)
				}
			}
		}
		if len(found) == 0 {
			continue
		}
		withQty := !info.MetadataOnly && !info.NoQuantityInventory
		section.stores = append(section.stores, newV2Store(info, found, withQty, pricesByCondition(info), false, v2Stock(info.Shorthand)))
	}
	return section
}

// vendorSearchV2 is the buylist section of a v2 search.
func vendorSearchV2(b *matcher.Backend, p *prices, mode, lang string, cardIDs []string, config SearchConfig, sealed bool) *v2Section {
	section := searchSectionV2(b, p, mode, lang, cardIDs, sealed, p.storeSellers())
	for _, vendor := range p.vendors {
		if shouldSkipStoreNG(vendor, config.StoreFilters) {
			continue
		}
		info := vendor.Info()
		buylist := vendor.Buylist()
		found := map[string][]mtgban.BuylistEntry{}
		for _, cardID := range section.cardIDs {
			for _, entry := range buylist[cardID] {
				if vendorEntryFound(p, info, cardID, entry, &config) {
					found[cardID] = append(found[cardID], entry)
				}
			}
		}
		if len(found) == 0 {
			continue
		}
		withQty := !info.MetadataOnly || info.QuantityPriority
		section.stores = append(section.stores, newV2Store(info, found, withQty, pricesByCondition(info), true, nil))
	}
	return section
}

func newV2Section(b *matcher.Backend, p *prices, mode, lang, filterByEdition string, filterByHash []string, filterByFinish string, sealed bool, sellers []mtgban.Seller) *v2Section {
	section := &v2Section{keyOf: v2Keyer(b, p, mode, lang, sealed, sellers)}
	section.cardIDs, section.filtered = v2Cards(b, p, filterByEdition, filterByHash, filterByFinish, sealed)
	if filterByFinish != "" && !section.filtered {
		section.finishFilter = fixupFinishNG(filterByFinish)
	}
	return section
}

// v2Printing is one card a section prices, under the id it is keyed by.
type v2Printing struct {
	id, cardID, finish string
	co                 *matcher.CardObject
}

// walk hands emit each card of the section in id order, with every store's
// prices for it: the entries of every printing the id covers, merged. The
// map emit is handed is reused for the next card, so emit must not keep it.
func (section *v2Section) walk(b *matcher.Backend, p *prices, emit func(id string, finishes map[string]map[string][]banprice.Entry) error) error {
	cardIDs := section.cardIDs
	if !section.filtered {
		priced := map[string]struct{}{}
		for _, store := range section.stores {
			for cardID := range store.cards {
				priced[cardID] = struct{}{}
			}
		}
		cardIDs = make([]string, 0, len(priced))
		for cardID := range priced {
			cardIDs = append(cardIDs, cardID)
		}
	}

	printings := make([]v2Printing, 0, len(cardIDs))
	for _, cardID := range cardIDs {
		co, err := b.GetUUID(cardID)
		if err != nil {
			continue
		}
		id := section.keyOf(co)
		if id == "" {
			continue
		}
		if len(section.finishFilter) > 0 && applyCardFilter(b, p, "finish", section.finishFilter, co) {
			continue
		}
		printings = append(printings, v2Printing{id: id, cardID: cardID, finish: v2Finish(co), co: co})
	}
	slices.SortFunc(printings, func(a, b v2Printing) int {
		return strings.Compare(a.id, b.id)
	})

	card := map[string]map[string][]banprice.Entry{}
	var spare []map[string][]banprice.Entry
	for start := 0; start < len(printings); {
		end := start + 1
		for end < len(printings) && printings[end].id == printings[start].id {
			end++
		}
		for _, stores := range card {
			clear(stores)
			spare = append(spare, stores)
		}
		clear(card)

		for _, p := range printings[start:end] {
			stores := card[p.finish]
			for _, store := range section.stores {
				var list []banprice.Entry
				if stores != nil {
					list = stores[store.name]
				}
				list = store.file(list, p.cardID, p.co, store.display)
				if list == nil {
					continue
				}
				if stores == nil {
					if len(spare) > 0 {
						stores = spare[len(spare)-1]
						spare = spare[:len(spare)-1]
					} else {
						stores = map[string][]banprice.Entry{}
					}
					card[p.finish] = stores
				}
				stores[store.name] = list
			}
		}
		if len(card) > 0 {
			err := emit(printings[start].id, card)
			if err != nil {
				return err
			}
		}
		start = end
	}
	return nil
}

// v2Stock is where a store with no quantities of its own reads its
// Available from: TCGplayer Direct its own stock, and TCGplayer its
// listings' copies.
func v2Stock(store string) func(cardID string, condition mtgban.Condition) (int, bool) {
	switch store {
	case tcgDirectStore:
		return tcgDirectStock
	case tcgListingsStore:
		return tcgListingsCopies
	}
	return nil
}

// v2FinishList is every finish v2 keys the game's prices by, commonest
// first: the singles' finishes, and sealed. It walks the whole catalog, so
// newDatastore builds it once per load.
func v2FinishList(b *matcher.Backend) []banprice.Finish {
	counts := map[string]int{}
	for _, uuid := range b.GetUUIDs() {
		co, err := b.GetUUID(uuid)
		if err != nil || co.Sealed || co.Finish == "" {
			continue
		}
		counts[co.Finish]++
	}
	if len(b.GetSealedUUIDs()) > 0 {
		counts[banprice.FinishSealed] = len(b.GetSealedUUIDs())
	}

	out := make([]banprice.Finish, 0, len(counts))
	for value, count := range counts {
		label := "Sealed"
		if value != banprice.FinishSealed {
			label = finishListLabel(b, value)
		}
		out = append(out, banprice.Finish{Value: value, Label: label, Count: count})
	}
	slices.SortFunc(out, func(a, b banprice.Finish) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return strings.Compare(a.Value, b.Value)
	})
	return out
}

// v2StoreName is the name v2's stores.json shows a store by: the site's
// display name. v2's prices are keyed by shorthand alone.
func v2StoreName(info mtgban.ScraperInfo) string {
	override, found := Config().ScraperConfig.NameOverride[info.Name]
	if found {
		return override
	}
	return info.Name
}

// filterV2Finishes keeps the singles' finishes for filter=singles, sealed
// for filter=sealed, and every finish otherwise, in a list never nil, so
// that before the first load too it encodes as an empty array.
func filterV2Finishes(finishes []banprice.Finish, filter string) []banprice.Finish {
	out := []banprice.Finish{}
	for _, finish := range finishes {
		sealed := finish.Value == banprice.FinishSealed
		if filter == "singles" && sealed || filter == "sealed" && !sealed {
			continue
		}
		out = append(out, finish)
	}
	return out
}

// v2StoreList is the enabled sellers and vendors, as stores.json lists them.
// filter=singles, filter=sealed or filter=graded keeps one kind of store. qty is listed as
// v2's prices carry it.
func v2StoreList(p *prices, enabledSellers, enabledVendors []string, filter string) banprice.Stores {
	keep := func(info mtgban.ScraperInfo, enabled []string) bool {
		switch filter {
		case "singles":
			if !rawSingles(info) {
				return false
			}
		case "sealed":
			if !info.SealedMode {
				return false
			}
		case "graded":
			if !info.GradedMode {
				return false
			}
		}
		return slices.Contains(enabled, info.Shorthand)
	}
	store := func(info mtgban.ScraperInfo) banprice.Store {
		return banprice.Store{
			Shorthand: info.Shorthand,
			Name:      v2StoreName(info),
			Country:   info.CountryFlag,
			Currency:  info.Currency,
			Sealed:    info.SealedMode,
			Graded:    info.GradedMode,
			Index:     info.MetadataOnly,
		}
	}

	out := banprice.Stores{Sellers: []banprice.Store{}, Vendors: []banprice.Store{}}
	seen := map[string]bool{}
	for _, seller := range p.storeSellers() {
		info := seller.Info()
		if !keep(info, enabledSellers) || seen[info.Shorthand] {
			continue
		}
		seen[info.Shorthand] = true
		entry := store(info)
		entry.Quantities = !info.MetadataOnly && !info.NoQuantityInventory
		entry.Updated = info.InventoryTimestamp
		out.Sellers = append(out.Sellers, entry)
	}
	seen = map[string]bool{}
	for _, vendor := range p.vendors {
		info := vendor.Info()
		if !keep(info, enabledVendors) || seen[info.Shorthand] {
			continue
		}
		seen[info.Shorthand] = true
		entry := store(info)
		entry.Quantities = !info.MetadataOnly || info.QuantityPriority
		entry.CreditMultiplier = info.CreditMultiplier
		entry.Updated = info.BuylistTimestamp
		out.Vendors = append(out.Vendors, entry)
	}
	byShorthand := func(a, b banprice.Store) int { return strings.Compare(a.Shorthand, b.Shorthand) }
	slices.SortFunc(out.Sellers, byShorthand)
	slices.SortFunc(out.Vendors, byShorthand)
	return out
}

// writeV2FinishesCSV writes the finish list one finish a row.
func writeV2FinishesCSV(w http.ResponseWriter, finishes []banprice.Finish) {
	w.Header().Set("Content-Type", "text/csv")
	csvWriter := csv.NewWriter(w)
	csvWriter.Write([]string{"Value", "Label", "Count"})
	for _, finish := range finishes {
		csvWriter.Write([]string{finish.Value, finish.Label, strconv.Itoa(finish.Count)})
	}
	csvWriter.Flush()
}

// writeV2StoresCSV writes the store list one store a row, sellers first.
func writeV2StoresCSV(w http.ResponseWriter, stores banprice.Stores) {
	w.Header().Set("Content-Type", "text/csv")
	csvWriter := csv.NewWriter(w)
	csvWriter.Write([]string{"Kind", "Shorthand", "Name", "Country", "Sealed", "Index", "Quantities", "Credit Multiplier", "Updated", "Graded", "Currency"})
	for _, side := range []struct {
		kind   string
		stores []banprice.Store
	}{{"seller", stores.Sellers}, {"vendor", stores.Vendors}} {
		for _, store := range side.stores {
			credit, updated := "", ""
			if store.CreditMultiplier != 0 {
				credit = strconv.FormatFloat(store.CreditMultiplier, 'f', -1, 64)
			}
			if store.Updated != nil {
				updated = store.Updated.UTC().Format(time.RFC3339)
			}
			csvWriter.Write([]string{side.kind, store.Shorthand, store.Name, store.Country,
				strconv.FormatBool(store.Sealed), strconv.FormatBool(store.Index), strconv.FormatBool(store.Quantities),
				credit, updated, strconv.FormatBool(store.Graded), store.Currency})
		}
	}
	csvWriter.Flush()
}
