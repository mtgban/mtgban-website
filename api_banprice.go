package main

import (
	"bufio"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/mtgban"

	"github.com/mtgban/mtgban-website/banprice"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/dailycap"
	"github.com/mtgban/mtgban-website/observability"
)

const (
	APIVersion   = "1"
	APIVersionV2 = "2"
)

// The price API wire types live in the banprice package, importable by
// external consumers of the API; these aliases keep the website-wide
// BanPrice naming.
type (
	BanPrice      = banprice.Price
	BanConditions = banprice.Conditions
	BanQuantities = banprice.Quantities
)

var conditionTags = banprice.ConditionTags

// PriceAPIMeta describes a price API response, in every version.
type PriceAPIMeta struct {
	Date    time.Time `json:"date"`
	Version string    `json:"version"`
	BaseURL string    `json:"base_url"`

	// Currency is the one every price of a v2 response is in.
	Currency string `json:"currency,omitempty"`
}

type PriceAPIOutput struct {
	Error string       `json:"error,omitempty"`
	Meta  PriceAPIMeta `json:"meta"`

	// uuid > store > price {regular/foil/etched}
	Retail  map[string]map[string]*BanPrice `json:"retail,omitempty"`
	Buylist map[string]map[string]*BanPrice `json:"buylist,omitempty"`
}

// apiEnabledStores expands the sig's API store option into the concrete
// store lists, one per side: the sellers a key prices retail at and the
// vendors it prices buylist at. ALL_ACCESS generates them at runtime (so
// scrapers added after the sig was issued are picked up), the sellers from
// the search retail block list and the vendors from the buylist one, so a
// store one side's block list names is still served on the other.
// BASE_ACCESS does the same, then drops anything sealed or outside the main
// region unless it is metadata-only. DEV_ACCESS sees everything, and an explicit
// list is taken as-is for both sides: a sig's own store list bypasses the
// blocklists by design.
func apiEnabledStores(p *prices, storesOpt string) (sellers, vendors []string) {
	switch storesOpt {
	case "ALL_ACCESS", "DEV_ACCESS", "BASE_ACCESS":
		var blocklistRetail, blocklistBuylist []string
		if storesOpt != "DEV_ACCESS" {
			blocklistRetail = Config().Stores.SearchRetailBlockList
			blocklistBuylist = Config().Stores.SearchBuylistBlockList
		}
		for _, seller := range p.storeSellers() {
			info := seller.Info()
			if presetServes(storesOpt, info, blocklistRetail) && !slices.Contains(sellers, info.Shorthand) {
				sellers = append(sellers, info.Shorthand)
			}
		}
		for _, vendor := range p.vendors {
			info := vendor.Info()
			if presetServes(storesOpt, info, blocklistBuylist) && !slices.Contains(vendors, info.Shorthand) {
				vendors = append(vendors, info.Shorthand)
			}
		}
		return sellers, vendors
	}
	// A key's own list bypasses the blocklists, but a bid is not an ask: an
	// auction house named in it is left out
	stores := slices.DeleteFunc(strings.Split(storesOpt, ","), p.auctionShorthand)
	return stores, stores
}

// presetServes reports whether a store preset serves a store on the side
// whose block list is given: the list must not name it, and BASE_ACCESS
// also needs it to be one of its stores.
func presetServes(storesOpt string, info mtgban.ScraperInfo, blocklist []string) bool {
	if slices.Contains(blocklist, info.Shorthand) {
		return false
	}
	return storesOpt != "BASE_ACCESS" || baseAccessStoreEligible(info)
}

// apiStoreUnion lists every store either side serves, once, sellers first.
func apiStoreUnion(sellers, vendors []string) []string {
	out := slices.Clone(sellers)
	for _, vendor := range vendors {
		if !slices.Contains(out, vendor) {
			out = append(out, vendor)
		}
	}
	return out
}

// apiPickStores keeps the enabled stores the vendor= parameter names, in
// its order, answered under the store's own tag, once.
func apiPickStores(enabled []string, picked string) []string {
	var out []string
	for _, filtered := range strings.Split(picked, ",") {
		for _, tag := range enabled {
			if strings.EqualFold(tag, filtered) && !slices.Contains(out, tag) {
				out = append(out, tag)
				break
			}
		}
	}
	return out
}

// baseAccessStoreEligible keeps BASE_ACCESS focused on singles in the main
// region, while allowing metadata-only indexes such as Cardmarket Trends to
// contribute even when their source is outside that region.
func baseAccessStoreEligible(info mtgban.ScraperInfo) bool {
	return !info.SealedMode && (info.CountryFlag == "" || info.MetadataOnly)
}

// writeV2Response writes a v2 response, as json.Encoder would encode its
// meta and its retail and buylist maps: the sections are walked card by card
// as they are written, and one with no card is left out.
func writeV2Response(w io.Writer, b *matcher.Backend, p *prices, meta PriceAPIMeta, retail, buylist *v2Section) error {
	head, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(w, 64<<10)
	_, err = bw.WriteString(`{"meta":`)
	if err != nil {
		return err
	}
	_, err = bw.Write(head)
	if err != nil {
		return err
	}
	for _, section := range []struct {
		name string
		v2   *v2Section
	}{{"retail", retail}, {"buylist", buylist}} {
		if section.v2 == nil {
			continue
		}
		cw := banprice.NewWriter(bw, `,"`+section.name+`":`)
		err = section.v2.walk(b, p, cw.Card)
		if err != nil {
			return err
		}
		err = cw.Close()
		if err != nil {
			return err
		}
	}
	_, err = bw.WriteString("}\n")
	if err != nil {
		return err
	}
	return bw.Flush()
}

// PriceAPI serves /api/mtgban/, the v1 price API.
func (s *site) PriceAPI(w http.ResponseWriter, r *http.Request) {
	s.priceAPI(w, r, "/api/mtgban/", APIVersion)
}

// PriceAPIv2 serves /api/v2/: the endpoints and options of v1, with every
// price a store has for a card as a list of grades under its finish. qty and
// conds do not apply, since the list always carries both, nor does tag:
// prices are keyed by store shorthand, which stores.json describes. The
// prices' CSV output is v1's, and finishes.json lists the finishes prices
// are keyed by.
func (s *site) PriceAPIv2(w http.ResponseWriter, r *http.Request) {
	s.priceAPI(w, r, "/api/v2/", APIVersionV2)
}

// keylessCardsPerDay and keylessSetsPerDay are the card and set requests one
// client address gets in a UTC day without a key.
const (
	keylessCardsPerDay = 5
	keylessSetsPerDay  = 3
)

var (
	keylessCards = dailycap.New(keylessCardsPerDay, 0)
	keylessSets  = dailycap.New(keylessSetsPerDay, 0)
)

// keylessDocs is where the wiki says what a request without a key gets.
const keylessDocs = "https://github.com/mtgban/mtgban-website/wiki/API-Documentation#authentication"

// refuseKeyless answers a request that needs a key and carries none.
func refuseKeyless(w http.ResponseWriter, r *http.Request, status int, msg string) {
	observeScoped(r, observability.APIFamily(r.URL.Path), "api.refuse", "no_key")
	errorResponse(w, status, msg+", see "+keylessDocs)
}

func (s *site) priceAPI(w http.ResponseWriter, r *http.Request, prefix, version string) {
	b := s.backend()
	p := s.prices()
	sig := r.FormValue("sig")
	out := PriceAPIOutput{}
	out.Meta.Date = time.Now()
	out.Meta.Version = version
	out.Meta.BaseURL = absoluteURL(r, "/go/")

	urlPath := strings.TrimPrefix(r.URL.Path, prefix)

	if !strings.HasSuffix(urlPath, ".json") && !strings.HasSuffix(urlPath, ".csv") {
		out.Error = "Not found"
		json.NewEncoder(w).Encode(&out)
		return
	}
	// kind is the endpoint the path names, ahead of any set or id under it.
	kind, _, _ := strings.Cut(strings.TrimSuffix(strings.TrimSuffix(urlPath, ".json"), ".csv"), "/")
	// all is an alias of singles, and the one name v1 has for it
	switch {
	case kind == "all":
		kind = "singles"
	case kind == "singles" && version != APIVersionV2:
		kind = ""
	}
	isFullDump := !strings.Contains(urlPath, "/")

	// Endpoint for retrieving the set codes
	if strings.HasPrefix(urlPath, "sets") {
		writeAPICodes(w, urlPath, apiSetCodes(b, r.FormValue("filter")))
		return
	}

	// Endpoint for retrieving the finishes v2 keys prices by
	if version == APIVersionV2 && strings.HasPrefix(urlPath, "finishes") {
		finishes := filterV2Finishes(s.datastore().finishes, r.FormValue("filter"))
		if strings.HasSuffix(urlPath, ".json") {
			json.NewEncoder(w).Encode(&finishes)
		} else {
			writeV2FinishesCSV(w, finishes)
		}
		return
	}

	storesOpt := GetParamFromSig(sig, "API")
	if DevMode && !SigCheck && storesOpt == "" {
		storesOpt = "DEV_ACCESS"
	}
	isGraded := version == APIVersionV2 && kind == "graded"
	keyless := sig == "" && storesOpt == ""
	if keyless {
		storesOpt = strings.Join(Config().Stores.APIDemoStores, ",")
		// Disable a few endpoints for this specific mode
		if kind == "singles" || isFullDump && (kind == "retail" || kind == "buylist" || kind == "sealed" || isGraded) {
			refuseKeyless(w, r, http.StatusForbidden, "an API key is required")
			return
		}
	}

	// Until the stores load the stores list and every price answer would
	// be empty; a 503 makes clients retry rather than cache a blank one
	if len(p.storeSellers()) == 0 || len(p.vendors) == 0 {
		errorResponse(w, http.StatusServiceUnavailable, http.StatusText(http.StatusServiceUnavailable))
		return
	}

	enabledSellers, enabledVendors := apiEnabledStores(p, storesOpt)

	// Endpoint for retrieving the stores shorthands, and in v2 what each is
	if version == APIVersionV2 && strings.HasPrefix(urlPath, "stores") {
		stores := v2StoreList(p, enabledSellers, enabledVendors, r.FormValue("filter"))
		if strings.HasSuffix(urlPath, ".json") {
			json.NewEncoder(w).Encode(&stores)
		} else {
			writeV2StoresCSV(w, stores)
		}
		return
	}
	// Every price endpoint but graded leaves the sellers of slabs out, and
	// graded is v2's alone
	enabledSellers = onlyGraded(p, enabledSellers, isGraded)
	enabledVendors = onlyGraded(p, enabledVendors, isGraded)

	if strings.HasPrefix(urlPath, "stores") {
		output := apiStoreCodes(p, enabledSellers, enabledVendors, r.FormValue("filter"), r.FormValue("tag"))
		writeAPICodes(w, urlPath, output)
		return
	}

	if kind != "retail" && kind != "buylist" && kind != "singles" && kind != "sealed" && !isGraded {
		out.Error = "Not found"
		json.NewEncoder(w).Encode(&out)
		return
	}

	enabledModes := strings.Split(GetParamFromSig(sig, "APImode"), ",")
	idOpt := r.FormValue("id")
	err := checkV2ID(idOpt)
	if version == APIVersionV2 && err != nil {
		out.Error = err.Error()
		json.NewEncoder(w).Encode(&out)
		return
	}
	lang, err := apiLanguage(r.FormValue("language"))
	if err != nil {
		out.Error = err.Error()
		json.NewEncoder(w).Encode(&out)
		return
	}
	// v2 serves v1's CSV, which already has one row per uuid with its finish
	isV2 := version == APIVersionV2 && strings.HasSuffix(urlPath, ".json")
	var shown currency.Display
	if version == APIVersionV2 {
		shown, err = s.apiCurrency(r, isV2)
		if err != nil {
			out.Error = err.Error()
			json.NewEncoder(w).Encode(&out)
			return
		}
	}
	// Both options apply where v1's output is served: v1, and v2's CSV. v2's
	// JSON always carries both, so it reads neither and refuses no value.
	var qty, conds bool
	if !isV2 {
		qty, err = apiFlag(r, "qty")
		if err != nil {
			out.Error = err.Error()
			json.NewEncoder(w).Encode(&out)
			return
		}
		conds, err = apiFlag(r, "conds")
		if err != nil {
			out.Error = err.Error()
			json.NewEncoder(w).Encode(&out)
			return
		}
		if qty {
			observe(r, "api.option", "quantities")
		}
		if conds {
			observe(r, "api.option", "conditions")
		}
	}
	filterByFinish := r.FormValue("finish")
	// A finish is a single's; a sealed request lists every product
	if kind == "sealed" {
		filterByFinish = ""
	}
	tagName := r.FormValue("tag")
	if sig == "" {
		enabledModes = []string{"all"}
		if tagName == "" {
			tagName = "tags"
		}
	}

	// Filter by user preference, as long as it's listed in the enabled stores
	filterByVendors := r.FormValue("vendor")
	if filterByVendors != "" {
		enabledSellers = apiPickStores(enabledSellers, filterByVendors)
		enabledVendors = apiPickStores(enabledVendors, filterByVendors)
	}

	filterByEdition := ""
	var filterByHash []string
	if strings.Contains(urlPath, "/") {
		// v2 can name the id system between the endpoint and the id
		_, card, _ := strings.Cut(strings.TrimSuffix(strings.TrimSuffix(urlPath, ".json"), ".csv"), "/")
		system, ids, named := strings.Cut(card, "/")
		if version == APIVersionV2 && named {
			err := checkV2System(system)
			if err != nil {
				out.Error = err.Error()
				json.NewEncoder(w).Encode(&out)
				return
			}
			filterByEdition, filterByHash = v2PathCards(b, p, system, ids)
		} else if version == APIVersionV2 {
			filterByEdition, filterByHash = v2PathCards(b, p, "", card)
		} else {
			filterByEdition, filterByHash = apiPathCards(b, urlPath)
		}

		if filterByEdition == "" && filterByHash == nil {
			out.Error = "Not found"
			json.NewEncoder(w).Encode(&out)
			return
		}
		if lang == "" && filterByHash != nil {
			lang = sharedLanguage(b, filterByHash)
		} else if lang == "" {
			lang = sharedLanguage(b, b.GetUUIDsInSet(filterByEdition))
		}
	}

	// Only filtered output can have csv encoding, and only for retail or buylist requests
	checkCSVoutput := (filterByEdition == "" && filterByHash == nil && filterByFinish == "") || kind == "singles" || isGraded
	if strings.HasSuffix(urlPath, ".csv") && checkCSVoutput {
		out.Error = "Invalid request"
		json.NewEncoder(w).Encode(&out)
		return
	}

	if keyless {
		daily, asked := keylessSets, int64(1)
		if filterByHash != nil {
			// Each card of a list is one of the day's
			daily, asked = keylessCards, int64(1+strings.Count(urlPath, ","))
		}
		if !daily.For(time.Now()).TakeAll(limitedAddress(r), "", asked) {
			refuseKeyless(w, r, http.StatusTooManyRequests, fmt.Sprintf("the daily limit without an API key is %d cards and %d sets", keylessCardsPerDay, keylessSetsPerDay))
			return
		}
	}

	// Only export conditions when a single store or edition is enabled
	// or always export them if a list of card is requested
	// or let user decide in case of DEV_ACCESS
	if len(apiStoreUnion(enabledSellers, enabledVendors)) == 1 {
		conds = true
	} else if conds && storesOpt != "DEV_ACCESS" {
		conds = filterByHash != nil || filterByEdition != ""
	}

	start := time.Now()

	dumpType := ""
	canRetail := canAccessMode(enabledModes, "retail")
	canBuylist := canAccessMode(enabledModes, "buylist")
	canSealed := canAccessMode(enabledModes, "sealed")
	isSealed := kind == "sealed" && canSealed
	if isSealed {
		dumpType += "sealed"
	}

	if isGraded && canAccessMode(enabledModes, "graded") {
		dumpType += "graded"
	}

	var retailV2, buylistV2 *v2Section

	if isGraded && canAccessMode(enabledModes, "graded") {
		retailV2 = gradedSectionV2(b, p, idOpt, lang, enabledSellers, filterByEdition, filterByHash, filterByFinish)
	}
	if ((kind == "retail" || kind == "singles") && canRetail) || isSealed {
		dumpType += "retail"
		if isV2 {
			retailV2 = sellerSectionV2(b, p, idOpt, lang, enabledSellers, filterByEdition, filterByHash, filterByFinish, isSealed)
		} else {
			out.Retail = getSellerPrices(b, p, idOpt, lang, enabledSellers, filterByEdition, filterByHash, filterByFinish, qty, conds, isSealed, tagName)
		}
	}
	if ((kind == "buylist" || kind == "singles") && canBuylist) || isSealed {
		dumpType += "buylist"
		if isV2 {
			buylistV2 = vendorSectionV2(b, p, idOpt, lang, enabledVendors, filterByEdition, filterByHash, filterByFinish, isSealed)
		} else {
			out.Buylist = getVendorPrices(b, p, idOpt, lang, enabledVendors, filterByEdition, filterByHash, filterByFinish, qty, conds, isSealed, tagName)
		}
	}

	user := GetParamFromSig(sig, "UserEmail")
	if sig == "" && user == "" {
		user = "anonymous"
	}
	msg := fmt.Sprintf("%s (%s / %s) requested a '%s' API dump ('%s','%q','%s')", user, r.Header.Get("X-Forwarded-For"), r.RemoteAddr, dumpType, filterByEdition, filterByHash, filterByFinish)
	if qty && !isV2 {
		msg += " with quantities"
	}
	if conds && !isV2 {
		msg += " with conditions"
	}
	if strings.HasSuffix(urlPath, ".json") {
		msg += " in json"
	} else if strings.HasSuffix(urlPath, ".csv") {
		msg += " in csv"
	}
	if version != APIVersion {
		msg += " (v" + version + ")"
	}

	if out.Retail == nil && out.Buylist == nil && retailV2 == nil && buylistV2 == nil {
		APINotify(fmt.Sprintf("[%v] %s", time.Since(start), msg))
		out.Error = "Not found"
		json.NewEncoder(w).Encode(&out)
		return
	}

	// v2 builds its prices as it writes them, so it is timed once written
	if isV2 {
		out.Meta.Currency = string(shown.Code())
		showIn(shown, retailV2, buylistV2)
		err := writeV2Response(w, b, p, out.Meta, retailV2, buylistV2)
		if err != nil {
			log.Println("API v2 write:", err)
		}
		APINotify(fmt.Sprintf("[%v] %s", time.Since(start), msg))
		return
	}
	APINotify(fmt.Sprintf("[%v] %s", time.Since(start), msg))
	if strings.HasSuffix(urlPath, ".json") {
		json.NewEncoder(w).Encode(&out)
		return
	} else if strings.HasSuffix(urlPath, ".csv") {
		var err error
		if out.Retail != nil {
			err = BanPrice2CSV(b, p, w, out.Retail, nil)
		} else if out.Buylist != nil {
			err = BanPrice2CSV(b, p, w, out.Buylist, nil)
		}
		if err != nil {
			log.Println(err)
		}
		return
	}

	out.Error = "Internal Server Error"
	json.NewEncoder(w).Encode(&out)
}

// apiSetCodes is every set code, or with filter those with singles or with
// sealed products.
func apiSetCodes(b *matcher.Backend, filter string) []string {
	sets := b.GetAllSets()
	if filter == "singles" {
		var filtered []string
		for _, code := range sets {
			set, err := b.GetSet(code)
			if err != nil {
				continue
			}
			if len(set.Cards) > 0 {
				filtered = append(filtered, code)
			}
		}
		sets = filtered
	} else if filter == "sealed" {
		var filtered []string
		for _, code := range sets {
			set, err := b.GetSet(code)
			if err != nil {
				continue
			}
			if len(set.SealedProduct) > 0 {
				filtered = append(filtered, code)
			}
		}
		sets = filtered
	}
	return sets
}

// apiStoreCodes is the stores the key reaches, by shorthand or with
// tagName "names" by name, narrowed by filter to singles' or sealed ones.
func apiStoreCodes(p *prices, enabledSellers, enabledVendors []string, filter, tagName string) []string {
	output := apiStoreUnion(enabledSellers, enabledVendors)
	if filter == "singles" || filter == "sealed" {
		filtered := []string{}
		for _, seller := range p.storeSellers() {
			if (seller.Info().SealedMode && filter == "singles") || (!seller.Info().SealedMode && filter == "sealed") {
				continue
			}
			shorthand := seller.Info().Shorthand
			if slices.Contains(enabledSellers, shorthand) && !slices.Contains(filtered, shorthand) {
				filtered = append(filtered, shorthand)
			}
		}
		for _, vendor := range p.vendors {
			if (vendor.Info().SealedMode && filter == "singles") || (!vendor.Info().SealedMode && filter == "sealed") {
				continue
			}
			shorthand := vendor.Info().Shorthand
			if slices.Contains(enabledVendors, shorthand) && !slices.Contains(filtered, shorthand) {
				filtered = append(filtered, shorthand)
			}
		}
		output = filtered
	}

	// Keep sorted
	sort.Strings(output)

	// See if the user requested names instead (preserving order above)
	if tagName == "names" {
		var filtered []string
		for _, tag := range output {
			filtered = append(filtered, p.scraperName(tag))
		}
		output = filtered
	}
	return output
}

// writeAPICodes writes a list of codes as the path asks: a JSON array, or a
// CSV with a Code column.
func writeAPICodes(w http.ResponseWriter, urlPath string, codes []string) {
	if strings.HasSuffix(urlPath, ".json") {
		json.NewEncoder(w).Encode(&codes)
	} else if strings.HasSuffix(urlPath, ".csv") {
		w.Header().Set("Content-Type", "text/csv")
		csvWriter := csv.NewWriter(w)
		csvWriter.Write([]string{"Code"})
		for _, code := range codes {
			csvWriter.Write([]string{code})
		}
		csvWriter.Flush()
	}
}

// apiPathCards is the edition, or the card's finishes, a path's last element
// names: a set code, or a card id with the edition it is in.
func apiPathCards(b *matcher.Backend, urlPath string) (string, []string) {
	filterByEdition := ""
	var filterByHash []string
	base := path.Base(urlPath)
	if strings.HasSuffix(urlPath, ".json") {
		base = strings.TrimSuffix(base, ".json")
	} else if strings.HasSuffix(urlPath, ".csv") {
		base = strings.TrimSuffix(base, ".csv")
	}

	// Check if the path element is a set name or a hash
	set, err := b.GetSet(base)
	if err == nil {
		filterByEdition = set.Code
	} else {
		filterByHash = finishUUIDs(b, base)
		// Speed up search by keeping only the needed edition
		if len(filterByHash) > 0 {
			co, err := b.GetUUID(filterByHash[0])
			if err == nil {
				filterByEdition = co.SetCode
			}
		}
	}
	return filterByEdition, filterByHash
}

// finishUUIDs is FinishSiblings with the id first when it is one of the matcher's uuids.
func finishUUIDs(b *matcher.Backend, id string) []string {
	id = magic.CurrentID(b, id)
	siblings := b.FinishSiblings(id)
	if i := slices.Index(siblings, id); i > 0 {
		return slices.Concat([]string{id}, siblings[:i], siblings[i+1:])
	}
	return siblings
}

// getIDFromMode returns the id the given output mode uses for a card, or ""
// when the card lacks one. This is a plain switch rather than a returned
// closure on purpose: processEntry calls it once per (store, card), and the
// former func-value call both allocated a closure per call and forced the
// freshly copied CardObject to escape to the heap, dominating full-dump
// allocations.
func getIDFromMode(b *matcher.Backend, p *prices, mode, lang string, co *matcher.CardObject) string {
	switch mode {
	case "tcg":
		return findTCGproductID(b, p, co.UUID)
	case "scryfall":
		if !languageCopySet(co.SetCode) {
			return co.Identifiers["scryfallId"]
		}
		return languageID(b, matcher.IDSpaceScryfall, "scryfallId", lang, co)
	case "mtgjson":
		if co.Sealed {
			return co.UUID
		}
		if !languageCopySet(co.SetCode) {
			return co.Identifiers["mtgjsonId"]
		}
		return languageID(b, matcher.IDSpaceMTGJSON, "mtgjsonId", lang, co)
	case "name":
		if co.Sealed {
			return co.Name
		}
		return fmt.Sprintf("%s|%s|%s", co.Name, co.SetCode, co.Number)
	case "mkm":
		return co.Identifiers["mcmId"]
	case "ck":
		if co.Etched {
			id, found := co.Identifiers["cardKingdomEtchedId"]
			if found {
				return id
			}
		} else if co.Foil {
			return co.Identifiers["cardKingdomFoilId"]
		}
		return co.Identifiers["cardKingdomId"]
	}
	return co.UUID
}

// languageCopySet reports whether go-mtgban builds copies of another set's
// cards in set, in another language, or builds them of set's cards: a copy
// keeps its card's mtgjson and scryfall ids. Telling a copy costs lookups no
// other card should pay, so the check stops at these sets; go-mtgban should
// mark a copy itself in a later release, and this list can go then.
func languageCopySet(set string) bool {
	switch set {
	case "4BBES", "4BBKO", "4BBPT", "4BBZHT", "4EDALT", "DRKITA", "FBBDE",
		"FBBFR", "FWB", "FWBDE", "FWBFR", "LEGITA", "RENDE",
		"3ED", "4BB", "4ED", "DRK", "FBB", "LEG", "REN":
		return true
	}
	return false
}

// languageID is co's id in space, read from its field, or "" where another
// card answers it for a request in lang: a copy of another set's card in
// another language shares its original's id, which the original answers
// unless lang names the copy's language. co is a card of a languageCopySet
// set; any other answers its own id.
func languageID(b *matcher.Backend, space matcher.IDSpace, field, lang string, co *matcher.CardObject) string {
	id := co.Identifiers[field]
	if originalOf(b, space, id, co) != nil {
		if lang == "" || !strings.Contains(co.Language, lang) {
			return ""
		}
		return id
	}
	if lang != "" && hasCopyIn(b, field, id, lang, co) {
		return ""
	}
	return id
}

// hasCopyIn reports whether a card of another set in lang shares co's id.
func hasCopyIn(b *matcher.Backend, field, id, lang string, co *matcher.CardObject) bool {
	for _, uuid := range b.Hashes[matcher.Normalize(co.Name)] {
		other, err := b.GetUUID(uuid)
		if err == nil && other.SetCode != co.SetCode && other.Identifiers[field] == id && strings.Contains(other.Language, lang) {
			return true
		}
	}
	return false
}

// apiLanguage is the language a request names, by code or by name, as the
// matcher tags printings; English is none, and an unknown one an error.
func apiLanguage(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	if tag, found := matcher.LanguageCode2LanguageTag[strings.ToLower(v)]; found {
		return tag, nil
	}
	for tag, code := range matcher.LanguageTag2LanguageCode {
		if strings.EqualFold(tag, v) {
			return matcher.LanguageCode2LanguageTag[code], nil
		}
	}
	return "", fmt.Errorf("unknown language %q", v)
}

// apiCurrency reads the currency a v2 request wants its prices in, dollars
// where it names none. One the site has no rate for is refused rather than
// answered in dollars, and so is any but dollars on a CSV, which has no
// place to name it.
func (s *site) apiCurrency(r *http.Request, isJSON bool) (currency.Display, error) {
	code := strings.ToUpper(r.FormValue("currency"))
	if code == "" || code == string(currency.USD) {
		return currency.Display{}, nil
	}
	if !slices.Contains(currency.Codes, currency.Code(code)) {
		return currency.Display{}, fmt.Errorf("unknown currency %q", r.FormValue("currency"))
	}
	if !isJSON {
		return currency.Display{}, errors.New("currency applies to JSON alone")
	}
	d := currency.Resolve(code, s.rates.Load())
	if string(d.Code()) != code {
		return currency.Display{}, fmt.Errorf("no exchange rate for %s, try again later", code)
	}
	observe(r, "api.option", "currency")
	return d, nil
}

// apiFlag reads an on/off option of a request: none is off; on/off, as a
// form's checkbox sends it, yes/no and strconv.ParseBool's spellings are read;
// anything else is refused rather than taken as off.
func apiFlag(r *http.Request, name string) (bool, error) {
	v := r.FormValue(name)
	switch strings.ToLower(v) {
	case "":
		return false, nil
	case "on", "yes":
		return true, nil
	case "off", "no":
		return false, nil
	}
	on, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false, not %q", name, v)
	}
	return on, nil
}

// sharedLanguage is the language every card of uuids is printed in, or ""
// where one is English or two differ. A request naming no language reads
// cards all in one other language in theirs, so that a copy answers under
// the ids it shares with its original.
func sharedLanguage(b *matcher.Backend, uuids []string) string {
	var lang string
	for _, uuid := range uuids {
		co, err := b.GetUUID(uuid)
		if err != nil {
			continue
		}
		if co.Language == "" || co.Language == "English" || (lang != "" && co.Language != lang) {
			return ""
		}
		lang = co.Language
	}
	return lang
}

// originalOf returns the card of another set that id names in space, which co
// carries as a copy of that card in another language, or nil when the id is
// co's own. Sets are compared because a finish filed as a card of its own
// shares its id with a card of the same set.
func originalOf(b *matcher.Backend, space matcher.IDSpace, id string, co *matcher.CardObject) *matcher.CardObject {
	uuid := b.ConvertID(space, id)
	if uuid == "" || uuid == co.UUID {
		return nil
	}
	original, err := b.GetUUID(uuid)
	if err != nil || original.SetCode == co.SetCode {
		return nil
	}
	return original
}

// resolveEditionFilter turns an edition filter into the uuid list to walk:
// scanning whole inventories and checking the set code per entry was the
// dominant cost of edition dumps. Returns nil for an unknown set, which
// callers treat as no results.
func resolveEditionFilter(b *matcher.Backend, filterByEdition string, filterByHash []string, sealed bool) []string {
	if filterByHash != nil || filterByEdition == "" {
		return filterByHash
	}
	if sealed {
		return b.GetSealedUUIDsInSet(filterByEdition)
	}
	return b.GetUUIDsInSet(filterByEdition)
}

// apiSearchConfig builds the narrow search config a filtered API request
// resolves its cards with: the resolved uuids (kept to the sealed/singles
// partition the endpoint serves), the finish predicate, and a positive
// store filter from the caller's enabled stores, for a caller that walks
// the stores as a search does.
// enabledStores is the whole store policy - explicit sig store lists
// override blocklists by design, and ALL_ACCESS folds them in upstream -
// so no blocklist is applied here.
func apiSearchConfig(b *matcher.Backend, uuids, enabledStores []string, filterByFinish string, sealed bool) SearchConfig {
	// The set index buckets are read-only, so partition into a fresh slice
	kept := make([]string, 0, len(uuids))
	for _, uuid := range uuids {
		co, err := b.GetUUID(uuid)
		if err == nil && co.Sealed == sealed {
			kept = append(kept, uuid)
		}
	}

	stores := make([]string, len(enabledStores))
	for i := range enabledStores {
		stores[i] = strings.ToLower(enabledStores[i])
	}

	config := SearchConfig{
		SearchMode: "hashing",
		UUIDs:      kept,
		StoreFilters: []FilterStoreElem{
			{Name: "seller", Values: stores, OnlyForSeller: true},
			{Name: "vendor", Values: stores, OnlyForVendor: true},
		},
	}
	if filterByFinish != "" {
		config.CardFilters = []FilterElem{{
			Name:   "finish",
			Values: fixupFinishNG(filterByFinish),
		}}
	}
	return config
}

// banPricesFromRows aggregates the search walk's per-condition rows into the
// BanPrice map the price API serves, mirroring the direct processEntry scan:
// rows preserve record order (best grade first, then price), so the first
// row seen per store is the record's best entry and keys the base price; a
// zero base price drops the store; each grade keeps its best price and its
// total copies, through setGrade like the entry loop. INDEX rows are
// filed by the condition their entry carries.
func banPricesFromRows(b *matcher.Backend, p *prices, cardIDs []string, found map[string]map[mtgban.Condition][]SearchEntry, idMode, lang, tagName string, qty, conds, vendorSide bool) map[string]map[string]*BanPrice {
	// Rows carry neither MetadataOnly (the vendor qty rule needs it: sealed
	// metadata vendors keep their grade bucket, so INDEX membership is not
	// a reliable proxy) nor the raw scraper name (SearchEntry.ScraperName
	// has NameOverride applied), so look up the side's info once.
	var names map[string]string
	var indexStores map[string]bool
	if vendorSide {
		indexStores = map[string]bool{}
		names = map[string]string{}
		for _, vendor := range p.vendors {
			indexStores[vendor.Info().Shorthand] = vendor.Info().MetadataOnly
			names[vendor.Info().Shorthand] = vendor.Info().Name
		}
	} else {
		names = map[string]string{}
		for _, seller := range p.storeSellers() {
			info := seller.Info()
			names[info.Shorthand] = gradedName(info, info.Name)
		}
	}

	out := map[string]map[string]*BanPrice{}
	for _, cardID := range cardIDs {
		buckets := found[cardID]
		if len(buckets) == 0 {
			continue
		}
		co, err := b.GetUUID(cardID)
		if err != nil {
			continue
		}
		id := getIDFromMode(b, p, idMode, lang, co)
		if id == "" {
			continue
		}

		suffix := finishSuffix(co)

		// Per-store output for this card; nil marks a store dropped for a
		// zero base price. Different uuids can share an output id (a name
		// or tcg id spans finishes), so entries merge into out across cards.
		prices := map[string]*BanPrice{}
		for _, cond := range AllConditions {
			for i := range buckets[cond] {
				row := &buckets[cond][i]

				price, seen := prices[row.Shorthand]
				if !seen {
					// First row per store is the record's best entry. The
					// zero check is defensive only: the walk already drops
					// zero-priced entries (shouldSkipPrice), the same
					// contract processEntry applies to the full dumps.
					if row.Price == 0 {
						prices[row.Shorthand] = nil
						continue
					}
					tag := row.Shorthand
					if tagName == "names" {
						// The scraper list is looked up separately from the
						// walk's, so a concurrent reload swap can leave a
						// shorthand unmapped; fall back rather than keying
						// the output on an empty string
						if name := names[row.Shorthand]; name != "" {
							tag = name
						}
					}
					if out[id] == nil {
						out[id] = map[string]*BanPrice{}
					}
					price = out[id][tag]
					if price == nil {
						price = &BanPrice{}
						out[id][tag] = price
					}
					prices[row.Shorthand] = price

					field := finishPrice(price, co)
					if betterPrice(*field, row.Price, vendorSide) {
						*field = row.Price
						if !co.Sealed && (cond != "INDEX" || Config().apiOnly(row.Shorthand)) {
							price.Cond = string(row.Grade)
						}
					}
				}
				if price == nil {
					continue
				}

				quantity, noQuantity := row.Quantity, row.NoQuantity

				shouldQty := qty && !noQuantity
				if vendorSide {
					// A row is read as a want-count only when its unit says
					// so - !IsOffer() would also let a synthetic row like
					// an average count through, which carries no want at
					// all to sum.
					shouldQty = qty && (!indexStores[row.Shorthand] || row.PriceUnit == PriceUnitCount)
				}
				if shouldQty {
					if co.Sealed {
						price.QtySealed += quantity
					} else if co.Etched {
						price.QtyEtched += quantity
					} else if co.Foil {
						price.QtyFoil += quantity
					} else {
						price.Qty += quantity
					}
				}

				if conds && !co.Sealed {
					condTag := string(cond)
					if condTag == "INDEX" {
						condTag = string(row.Grade)
					}
					condTag += suffix
					setGrade(price, condTag, row.Price, quantity, vendorSide, shouldQty)
				}
			}
		}
	}
	return out
}

func getSellerPrices(b *matcher.Backend, p *prices, mode, lang string, enabledStores []string, filterByEdition string, filterByHash []string, filterByFinish string, qty, conds, sealed bool, tagName string) map[string]map[string]*BanPrice {
	return getStorePrices(b, p, false, mode, lang, enabledStores, filterByEdition, filterByHash, filterByFinish, qty, conds, sealed, tagName)
}

func getVendorPrices(b *matcher.Backend, p *prices, mode, lang string, enabledStores []string, filterByEdition string, filterByHash []string, filterByFinish string, qty, conds, sealed bool, tagName string) map[string]map[string]*BanPrice {
	return getStorePrices(b, p, true, mode, lang, enabledStores, filterByEdition, filterByHash, filterByFinish, qty, conds, sealed, tagName)
}

// getStorePrices prices the enabled stores of one side: their buylists with
// vendorSide set, their inventories otherwise.
func getStorePrices(b *matcher.Backend, p *prices, vendorSide bool, mode, lang string, enabledStores []string, filterByEdition string, filterByHash []string, filterByFinish string, qty, conds, sealed bool, tagName string) map[string]map[string]*BanPrice {
	out := map[string]map[string]*BanPrice{}

	// A filtered request looks its cards up in each store; a full dump walks
	// every record.
	filtered := filterByEdition != "" || filterByHash != nil
	var cardIDs []string
	if filtered {
		uuids := resolveEditionFilter(b, filterByEdition, filterByHash, sealed)
		config := apiSearchConfig(b, uuids, nil, filterByFinish, sealed)
		cardIDs = filterUUIDs(b, p, config.UUIDs, config.CardFilters)
	}

	var finishFilter []string
	if filterByFinish != "" {
		finishFilter = fixupFinishNG(filterByFinish)
	}
	rule := EntryRule{
		Finish: finishFilter,
	}

	if vendorSide {
		for _, vendor := range p.vendors {
			info := vendor.Info()
			if !priceStore(info, enabledStores, sealed) {
				continue
			}
			tag := info.Shorthand
			if tagName == "names" {
				tag = info.Name
			}
			// A quantity only where it was asked for, and an index only if
			// it ranks by quantity
			shouldQty := qty && (!info.MetadataOnly || info.QuantityPriority)
			shouldBaseCond := pricesByCondition(info) && !info.SealedMode

			buylist := vendor.Buylist()
			if filtered {
				for _, cardID := range cardIDs {
					processEntry(b, p, out, buylist[cardID], mode, lang, cardID, tag, shouldQty, conds, shouldBaseCond)
				}
				continue
			}
			for cardID := range buylist {
				processEntry(b, p, out, buylist[cardID], mode, lang, cardID, tag, shouldQty, conds, shouldBaseCond, rule)
			}
		}
		return out
	}

	for _, seller := range p.storeSellers() {
		info := seller.Info()
		if !priceStore(info, enabledStores, sealed) {
			continue
		}
		tag := info.Shorthand
		if tagName == "names" {
			tag = gradedName(info, info.Name)
		}
		// A quantity only where it was asked for, never from an index, and
		// never from a seller publishing none
		shouldQty := qty && !info.MetadataOnly && !info.NoQuantityInventory
		shouldBaseCond := pricesByCondition(info) && !info.SealedMode

		inventory := seller.Inventory()
		if filtered {
			for _, cardID := range cardIDs {
				processEntry(b, p, out, inventory[cardID], mode, lang, cardID, tag, shouldQty, conds, shouldBaseCond)
			}
			continue
		}
		for cardID := range inventory {
			processEntry(b, p, out, inventory[cardID], mode, lang, cardID, tag, shouldQty, conds, shouldBaseCond, rule)
		}
	}
	return out
}

// priceStore reports whether a full dump prices a store: one of the enabled
// stores, of the product type asked for.
func priceStore(info mtgban.ScraperInfo, enabledStores []string, sealed bool) bool {
	return info.SealedMode == sealed && slices.Contains(enabledStores, info.Shorthand)
}

type EntryRule struct {
	// Finish holds fixupFinishNG values and is applied through the same
	// finish predicate the search filters use
	Finish []string
	// SkipSets holds the set codes whose cards the rule never prices; their
	// sealed products are still priced
	SkipSets []string
	// SkipOversized leaves every oversized card unpriced
	SkipOversized bool
	// ReleasedBy, when set, is the latest release date the rule prices,
	// sealed products included; one with no known date is not priced
	ReleasedBy time.Time

	MinPrice float64
	Rate     float64
}

func processEntry[T mtgban.GenericEntry](b *matcher.Backend, p *prices, out map[string]map[string]*BanPrice, entries []T, idMode, lang, cardID, scraperTag string, qty, conds, shouldBaseCond bool, rules ...EntryRule) {
	// Unpriced listings (zero, or a NaN) are ignored throughout, matching the
	// search walk (shouldSkipPrice drops them before they become rows): the
	// base price is the first priced entry, and unpriced entries contribute
	// neither conditions nor quantities. Records sort by grade then price, so
	// the base stays the best grade's cheapest listing.
	base := -1
	for i := range entries {
		if !unpriced(entries[i].Pricing()) {
			base = i
			break
		}
	}
	if base == -1 {
		return
	}
	_, buy := any(entries).([]mtgban.BuylistEntry)
	co, err := b.GetUUID(cardID)
	if err != nil {
		return
	}
	id := getIDFromMode(b, p, idMode, lang, co)
	if id == "" {
		return
	}

	rate := 1.0
	for _, rule := range rules {
		if len(rule.Finish) > 0 && applyCardFilter(b, p, "finish", rule.Finish, co) {
			return
		}
		if rule.skips(b, co) {
			return
		}
		if entries[base].Pricing() < rule.MinPrice {
			return
		}
		if rule.Rate != 0 {
			rate = rule.Rate
		}
	}

	basePrice := entries[base].Pricing() * rate

	_, found := out[id]
	if !found {
		out[id] = map[string]*BanPrice{}
	}
	if out[id][scraperTag] == nil {
		out[id][scraperTag] = &BanPrice{}
	}

	// Printings sharing an output id keep the best of their prices
	field := finishPrice(out[id][scraperTag], co)
	if betterPrice(*field, basePrice, buy) {
		*field = basePrice
		if shouldBaseCond {
			out[id][scraperTag].Cond = string(entries[base].Condition())
		}
	}

	if co.Sealed {
		if qty {
			for i := range entries {
				if unpriced(entries[i].Pricing()) {
					continue
				}
				out[id][scraperTag].QtySealed += entries[i].Qty()
			}
		}
	} else if co.Etched {
		if qty {
			for i := range entries {
				if unpriced(entries[i].Pricing()) {
					continue
				}
				out[id][scraperTag].QtyEtched += entries[i].Qty()
			}
		}
		if conds {
			for i := range entries {
				if unpriced(entries[i].Pricing()) {
					continue
				}
				condTag := string(entries[i].Condition()) + "_etched"
				setGrade(out[id][scraperTag], condTag, entries[i].Pricing()*rate, entries[i].Qty(), buy, qty)
			}
		}
	} else if co.Foil {
		if qty {
			for i := range entries {
				if unpriced(entries[i].Pricing()) {
					continue
				}
				out[id][scraperTag].QtyFoil += entries[i].Qty()
			}
		}
		if conds {
			for i := range entries {
				if unpriced(entries[i].Pricing()) {
					continue
				}
				condTag := string(entries[i].Condition()) + "_foil"
				setGrade(out[id][scraperTag], condTag, entries[i].Pricing()*rate, entries[i].Qty(), buy, qty)
			}
		}
	} else {
		if qty {
			for i := range entries {
				if unpriced(entries[i].Pricing()) {
					continue
				}
				out[id][scraperTag].Qty += entries[i].Qty()
			}
		}
		if conds {
			for i := range entries {
				if unpriced(entries[i].Pricing()) {
					continue
				}
				condTag := string(entries[i].Condition())
				setGrade(out[id][scraperTag], condTag, entries[i].Pricing()*rate, entries[i].Qty(), buy, qty)
			}
		}
	}
}

// skips reports whether the rule leaves co unpriced: a card of SkipSets,
// an oversized card with SkipOversized set, or, with ReleasedBy set,
// anything not known to be out by then.
func (rule EntryRule) skips(b *matcher.Backend, co *matcher.CardObject) bool {
	if !co.Sealed && slices.Contains(rule.SkipSets, co.SetCode) {
		return true
	}
	if rule.SkipOversized && co.IsOversized {
		return true
	}
	if rule.ReleasedBy.IsZero() {
		return false
	}
	released, err := b.CardReleaseDate(co.UUID)
	return err != nil || released.IsZero() || released.After(rule.ReleasedBy)
}

// betterPrice reports whether value beats current, which is unset at zero:
// a lower offer, or a higher buy.
func betterPrice(current, value float64, buy bool) bool {
	return current == 0 || (buy && value > current) || (!buy && value < current)
}

// finishPrice is the field of price that co's finish fills.
func finishPrice(price *BanPrice, co *matcher.CardObject) *float64 {
	switch {
	case co.Sealed:
		return &price.Sealed
	case co.Etched:
		return &price.Etched
	case co.Foil:
		return &price.Foil
	}
	return &price.Regular
}

// finishSuffix is what a card's condition tags end in: its finish, or nothing
// for a nonfoil.
func finishSuffix(co *matcher.CardObject) string {
	if co.Etched {
		return "_etched"
	}
	if co.Foil {
		return "_foil"
	}
	return ""
}

// setGrade files one listing under its grade, which keeps the best price
// (the lowest offer, the highest buy) and the sum of the copies, as v2 does.
func setGrade(price *BanPrice, condTag string, value float64, quantity int, buy, withQty bool) {
	if price.Conditions == nil {
		price.Conditions = &BanConditions{}
	}
	if betterPrice(price.Conditions.Get(condTag), value, buy) {
		price.Conditions.Set(condTag, value)
	}
	if withQty && quantity > 0 {
		if price.Quantities == nil {
			price.Quantities = &BanQuantities{}
		}
		price.Quantities.Set(condTag, price.Quantities.Get(condTag)+quantity)
	}
}

// BanPrice2CSV is a convenience wrapper around SimplePrice2CSV that
// writes directly to an http.ResponseWriter.
func BanPrice2CSV(b *matcher.Backend, p *prices, httpWriter http.ResponseWriter, pm map[string]map[string]*BanPrice, sorted []string) error {
	httpWriter.Header().Set("Content-Type", "text/csv")
	w := csv.NewWriter(httpWriter)
	return SimplePrice2CSV(b, p, w, pm, nil, sorted, false)
}

// SimplePrice2CSV converts price data to CSV. When uploadedData is provided,
// each row corresponds to an uploaded entry and includes Loaded columns.
// When uploadedData is nil, rows are derived from the price map keys (using
// sorted for ordering if non-nil).
func SimplePrice2CSV(b *matcher.Backend, p *prices, w *csv.Writer, pm map[string]map[string]*BanPrice, uploadedData []UploadEntry, sorted []string, preferFlavor bool) error {
	var allScrapers []string
	var allIndexes []string
	for id := range pm {
		for scraperKey := range pm[id] {
			if slices.Contains(allScrapers, scraperKey) {
				continue
			}

			for _, scraper := range p.sellers {
				if scraper.Info().Shorthand == scraperKey && scraper.Info().MetadataOnly {
					if !slices.Contains(allIndexes, scraperKey) {
						allIndexes = append(allIndexes, scraperKey)
					}
				}
			}
			for _, scraper := range p.vendors {
				if scraper.Info().Shorthand == scraperKey && scraper.Info().MetadataOnly {
					if !slices.Contains(allIndexes, scraperKey) {
						allIndexes = append(allIndexes, scraperKey)
					}
				}
			}

			allScrapers = append(allScrapers, scraperKey)
		}
	}

	sort.Strings(allScrapers)

	allScraperNames := make([]string, len(allScrapers))
	for i, key := range allScrapers {
		name := p.listedName(key)
		if name == "" {
			name = key
		}
		allScraperNames[i] = name
	}

	hasUploadData := len(uploadedData) > 0

	header := []string{"UUID"}
	// The SKU is per condition, so it is only meaningful for uploads,
	// where every row carries the condition it was loaded with
	if hasUploadData {
		header = append(header, "TCGplayer SKU")
	}
	header = append(header, "Card Name", "Set Code", "Edition", "Number", "Finish")
	header = append(header, allScraperNames...)
	if hasUploadData {
		header = append(header, "Loaded Price", "Loaded Condition", "Loaded Quantity", "Notes")
	}
	err := w.Write(header)
	if err != nil {
		return err
	}

	if hasUploadData {
		for j := range uploadedData {
			if uploadedData[j].MismatchError != nil {
				continue
			}

			id := uploadedData[j].CardID
			if _, found := pm[id]; !found {
				continue
			}

			condition := uploadedData[j].OriginalCondition

			record, err := priceRowToCSV(b, p, pm, id, allScrapers, allIndexes, condition, preferFlavor, true)
			if err != nil {
				continue
			}

			ogPrice := ""
			if uploadedData[j].OriginalPrice != 0 {
				ogPrice = fmt.Sprintf("%0.2f", uploadedData[j].OriginalPrice)
			}
			// A grade the upload ignored is not priced, but stays the row's
			record = append(record, ogPrice, string(cmp.Or(condition, uploadedData[j].IgnoredCondition)))

			qty := ""
			if uploadedData[j].HasQuantity {
				qty = fmt.Sprint(uploadedData[j].Quantity)
			}
			record = append(record, qty, uploadedData[j].Notes)

			if err := w.Write(record); err != nil {
				return err
			}
		}
	} else {
		if sorted == nil {
			for id := range pm {
				sorted = append(sorted, id)
			}
		}
		for _, id := range sorted {
			record, err := priceRowToCSV(b, p, pm, id, allScrapers, allIndexes, "", preferFlavor, false)
			if err != nil {
				continue
			}
			if err := w.Write(record); err != nil {
				return err
			}
		}
	}

	// The csv writer buffers; one flush at the end instead of per row.
	w.Flush()
	return w.Error()
}

func priceRowToCSV(b *matcher.Backend, p *prices, pm map[string]map[string]*BanPrice, id string, allScrapers, allIndexes []string, condition mtgban.Condition, preferFlavor, withSKU bool) ([]string, error) {
	co, err := b.GetUUID(id)
	if err != nil {
		uuid := externalUUID(b, id)
		if uuid != "" {
			co, err = b.GetUUID(uuid)
		}
		if err != nil {
			return nil, err
		}
	}

	cardName := co.Name
	if preferFlavor && co.FlavorName != "" && allLanguageFlags[co.Language] != "" {
		cardName = co.FlavorName
	}

	prices := make([]string, len(allScrapers))
	for i, scraper := range allScrapers {
		entry, found := pm[id][scraper]
		if !found {
			continue
		}
		cond := condition
		if slices.Contains(allIndexes, scraper) {
			cond = ""
		}
		price := getPrice(entry, cond)
		prices[i] = fmt.Sprintf("%0.2f", price)
	}

	scryfallID, found := co.Identifiers["scryfallId"]
	displayID := id
	if found {
		displayID = scryfallID
	}

	finish := "nonfoil"
	if co.Etched {
		finish = "etched"
	} else if co.Foil {
		finish = "foil"
	} else if co.Sealed {
		finish = "sealed"
	}

	record := []string{displayID}
	if withSKU {
		record = append(record, uuid2TCGSKU(p, id, co.Sealed, condition))
	}
	record = append(record, cardName, co.SetCode, co.Edition, co.Number, finish)
	record = append(record, prices...)
	return record, nil
}
