package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-cleanhttp"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/sealed"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/go-mtgban/tcgplayer"

	"github.com/mtgban/mtgban-website/internal/currency"
)

var ErrMissingTCGId = errors.New("tcg id not found")

func getLastSold(ctx context.Context, b *matcher.Backend, p *prices, cardID string, anyLang bool) ([]tcgplayer.LatestSalesData, error) {
	co, err := b.GetUUID(cardID)
	if err != nil {
		return nil, err
	}

	tcgID := findTCGproductID(b, p, cardID)
	if tcgID == "" {
		return nil, ErrMissingTCGId
	}

	latestSales, err := tcgplayer.LatestSales(ctx, tcgID, co.Foil || co.Etched, anyLang)
	if err != nil {
		return nil, err
	}

	// If we got an empty response, try again with all the possible languages
	if len(latestSales) == 0 && !anyLang {
		return getLastSold(ctx, b, p, cardID, true)
	}

	return latestSales, nil
}

func getDecklist(b *matcher.Backend, uuid string) ([]string, error) {
	co, err := b.GetUUID(uuid)
	if err != nil {
		return nil, err
	}

	return sealed.ProductDecklist(b, co.SetCode, co.UUID)
}

// TCGHandler serves a card's sealed product decklist as a TCGplayer CSV.
func (s *site) TCGHandler(w http.ResponseWriter, r *http.Request) {
	b := s.backend()
	p := s.prices()
	w.Header().Set("Content-Type", "application/json")

	cardID := strings.TrimPrefix(r.URL.Path, "/search/decklist/tcgplayer/")
	UserNotify("tcgDecklist", cardID)
	data, err := getDecklist(b, cardID)
	if err != nil {
		log.Println(err)
		errorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}

	co, _ := b.GetUUID(cardID)
	setCSVDownloadHeaders(w, co.Name+".csv")

	csvWriter := csv.NewWriter(w)
	err = UUID2TCGCSV(b, p, csvWriter, data, nil, nil, nil)
	if err != nil {
		dropDownloadHeaders(w)
		errorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	observe(r, "export.decklist", "tcgplayer")
}

func UUID2CKCSV(p *prices, w *csv.Writer, ids, qtys []string) error {
	header := []string{"Title", "Edition", "Foil", "Quantity"}
	return uuid2BuylistCSV(p, w, ids, qtys, "CK", header, func(entry mtgban.BuylistEntry, quantity string) []string {
		name, found := entry.CustomFields["CKTitle"]
		if !found {
			return nil
		}
		return []string{name, entry.CustomFields["CKEdition"], entry.CustomFields["CKFoil"], quantity}
	})
}

func UUID2SCGCSV(p *prices, w *csv.Writer, ids, qtys []string) error {
	header := []string{"quantity", "productid", "name", "set_name", "language", "finish"}
	return uuid2BuylistCSV(p, w, ids, qtys, "SCG", header, func(entry mtgban.BuylistEntry, quantity string) []string {
		fields := entry.CustomFields
		return []string{quantity, entry.InstanceID, fields["SCGName"], fields["SCGEdition"], fields["SCGLanguage"], fields["SCGFinish"]}
	})
}

// uuid2BuylistCSV writes a row for each id the vendor buys, as row renders
// its first buylist entry and quantity; a nil row skips the card. Quantities
// default to 1, for a "0" or when qtys is not the size of ids.
func uuid2BuylistCSV(p *prices, w *csv.Writer, ids, qtys []string, vendor string, header []string, row func(mtgban.BuylistEntry, string) []string) error {
	buylist, err := p.vendorBuylist(vendor)
	if err != nil {
		return err
	}

	err = w.Write(header)
	if err != nil {
		return err
	}
	for i, id := range ids {
		blEntries, found := buylist[id]
		if !found {
			continue
		}
		quantity := "1"
		if len(qtys) == len(ids) && qtys[i] != "0" {
			quantity = qtys[i]
		}
		record := row(blEntries[0], quantity)
		if record == nil {
			continue
		}

		err = w.Write(record)
		if err != nil {
			return err
		}

		w.Flush()
	}
	w.Flush()
	return w.Error()
}

func SCGRetailRedirect(ctx context.Context, b *matcher.Backend, p *prices, ids, qtys, conds []string) (string, error) {
	if len(qtys) != len(ids) || len(conds) != len(ids) {
		return "", errors.New("mismatched card, quantity and condition lists")
	}
	var data strings.Builder
	for i, hash := range ids {
		co, err := b.GetUUID(hash)
		if err != nil {
			continue
		}
		sku := findInstanceID(p, "SCG", hash, mtgban.Condition(conds[i]))

		data.WriteString(qtys[i])
		data.WriteString(" ")
		data.WriteString(co.Name)
		data.WriteString(" [sku: '")
		data.WriteString(sku)
		data.WriteString("']||")
	}

	var requestPayload struct {
		Redirect bool   `json:"redirect"`
		Data     string `json:"data"`
	}
	requestPayload.Data = data.String()

	payload, err := json.Marshal(requestPayload)
	if err != nil {
		return "", err
	}

	return postSCGMassEntry(ctx, scgMassEntryURL, payload)
}

const (
	// scgMassEntryURL takes a card list and answers the id of the deck
	// builder holding it.
	scgMassEntryURL = "https://api.starcitygames.com/ajax/affiliate"
	// scgMassEntryTimeout bounds the call, which a reader waits on.
	scgMassEntryTimeout = 10 * time.Second
	// scgMassEntryMaxBody caps the answer, a small JSON object.
	scgMassEntryMaxBody = 1 << 20
)

// postSCGMassEntry posts payload to SCG's mass entry at endpoint and returns
// the deck builder's id, or an error for a refusal, an answer naming none, or
// no answer within scgMassEntryTimeout.
func postSCGMassEntry(ctx context.Context, endpoint string, payload []byte) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, scgMassEntryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("X-API-KEY", Config().API["scg_mass_entry"])

	resp, err := cleanhttp.DefaultClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("scg mass entry: %s", resp.Status)
	}

	var responsePayload struct {
		AffiliateDataID string `json:"affiliateDataId"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, scgMassEntryMaxBody)).Decode(&responsePayload)
	if err != nil {
		return "", err
	}
	if responsePayload.AffiliateDataID == "" {
		return "", errors.New("scg mass entry: no affiliateDataId in the answer")
	}

	return responsePayload.AffiliateDataID, nil
}

var tcgcsvHeader = []string{
	"TCGplayer Id",
	"Product Line",
	"Set Name",
	"Product Name",
	"Title",
	"Number",
	"Rarity",
	"Condition",
	"TCG Market Price",
	"TCG Direct Low",
	"TCG Low Price With Shipping",
	"TCG Low Price",
	"Total Quantity",
	"Add to Quantity",
	"My Store Price",
	"TCG Marketplace Price",
	"My Store Reserve Quantity",
	"Photo URL",
}

var tcgConditionMap = map[mtgban.Condition]string{
	mtgban.NM: "Near Mint",
	mtgban.SP: "Lightly Played",
	mtgban.MP: "Moderately Played",
	mtgban.HP: "Heavily Played",
	mtgban.PO: "Damaged",
}

// csvRow is one row of a marketplace CSV: a card in one condition, its
// quantity across every entry naming that pair, and the first price loaded
// for it.
type csvRow struct {
	id    string
	cond  mtgban.Condition
	qty   int
	price float64
}

// mergeCSVRows merges the entries naming the same card in the same condition
// into one row, in first-seen order. qtys, conds and prices line up with ids
// and may be absent or shorter: a missing quantity counts as 1 and a missing
// condition as NM, and a row takes the first finite price above zero.
func mergeCSVRows(ids, qtys, conds []string, prices []float64) []csvRow {
	var rows []csvRow
	index := map[csvRow]int{}
	for i, id := range ids {
		quantity := 1
		if i < len(qtys) {
			q, err := strconv.Atoi(qtys[i])
			if err == nil {
				quantity = q
			}
		}
		cond := mtgban.NM
		if i < len(conds) && conds[i] != "" {
			cond = mtgban.Condition(conds[i])
		}
		key := csvRow{id: id, cond: cond}
		j, found := index[key]
		if !found {
			j = len(rows)
			index[key] = j
			rows = append(rows, key)
		}
		rows[j].qty += quantity
		if i < len(prices) && rows[j].price == 0 && prices[i] > 0 && !math.IsInf(prices[i], 1) {
			rows[j].price = prices[i]
		}
	}
	return rows
}

// sealedAsNM is conds with NM for each sealed product of ids, the condition
// TCGplayer's one sku of it is on file in.
func sealedAsNM(b *matcher.Backend, ids, conds []string) []string {
	out := slices.Clone(conds)
	for i := range min(len(ids), len(out)) {
		co, err := b.GetUUID(ids[i])
		if err == nil && co.Sealed {
			out[i] = string(mtgban.NM)
		}
	}
	return out
}

// Convert a slice of ids (BAN uuids) to a list of TCG product SKUs on a CSV
//
// If present, qtys and conds need to be the same size of ids.
// If absent, quantity will be computed on the fly and entries will be merged
// in a single entry (tcgplayer does not support csv operations with identical
// items) and conditions will be set to NM.
// UUID2TCGCSV writes a TCGplayer-importable CSV. The edition, display-name,
// number, and rarity columns come from the tcg catalog snapshot, i.e. from
// TCGplayer's own catalog, so they always pass TCGplayer's name-match check
// (our names don't always match theirs exactly, see commit 1e39d5d). Cards
// missing from the catalog keep these columns blank - TCGplayer skips the
// check when they're empty. The four TCG price columns are the row's sku in
// its condition, as TCGplayer's own export fills them: its market price
// (TCGTrends), Direct low (TCGDirect), lowest listing with shipping
// (TCGPlayer, or TCGSealed) and without it (TCGItemLow). A loaded price goes
// in My Store Price and TCG Marketplace Price; where none was loaded, TCG
// Marketplace Price is the market price, or the lowest listing with shipping
// where there is none, as for sealed product, and My Store Price stays blank.
func UUID2TCGCSV(b *matcher.Backend, p *prices, w *csv.Writer, ids, qtys, conds []string, loaded []float64) error {
	listing, err := p.sellerInventory("TCGPlayer")
	if err != nil {
		return err
	}
	market, _ := p.sellerInventory("TCGTrends")
	direct, _ := p.sellerInventory("TCGDirect")
	itemLow, _ := p.sellerInventory("TCGItemLow")
	sealed, _ := p.sellerInventory("TCGSealed")

	// TCGplayer's own identifiers, from the catalog dump
	productLine, tcgProducts := GetTCGCatalog()

	err = w.Write(tcgcsvHeader)
	if err != nil {
		return err
	}

	for _, row := range mergeCSVRows(ids, qtys, sealedAsNM(b, ids, conds), loaded) {
		id, cond := row.id, row.cond
		// The four TCG price columns, in the header's order
		var prices [4]float64

		co, err := b.GetUUID(id)
		if err != nil {
			continue
		}

		var tcgSkuID string
		if co.Sealed {
			tcgSkuID = findInstanceID(p, "TCGSealed", id, cond)
			for _, entry := range sealed[id] {
				prices[2] = entry.Price
				break
			}
		} else {
			tcgSkuID = findInstanceID(p, "TCGPlayer", id, cond)
			for j, inv := range []mtgban.InventoryRecord{market, direct, listing, itemLow} {
				for _, entry := range inv[id] {
					if entry.Conditions == cond {
						prices[j] = entry.Price
						break
					}
				}
			}
		}

		tcgEntry := tcgProducts[findTCGproductID(b, p, id)]

		record := make([]string, 0, len(tcgcsvHeader))
		record = append(record, tcgSkuID)
		record = append(record, productLine)
		record = append(record, tcgEntry.Edition)
		record = append(record, tcgEntry.Name)
		record = append(record, "")
		record = append(record, tcgEntry.Number)
		record = append(record, tcgEntry.Rarity)
		record = append(record, tcgCSVCondition(co, cond))
		for _, price := range prices {
			record = append(record, fmt.Sprintf("%0.2f", price))
		}
		record = append(record, "")
		var storePrice string
		if row.price > 0 {
			storePrice = fmt.Sprintf("%0.2f", row.price)
		}
		marketplacePrice := cmp.Or(row.price, prices[0], prices[2])
		record = append(record, fmt.Sprint(row.qty))
		// My Store Price and its reserve are a Pro seller's own site: only
		// a loaded price goes there, and a blank leaves it as it is
		record = append(record, storePrice)
		record = append(record, fmt.Sprintf("%0.2f", marketplacePrice))
		record = append(record, "")
		record = append(record, "")

		err = w.Write(record)
		if err != nil {
			return err
		}

		w.Flush()
	}
	w.Flush()
	return w.Error()
}

// tcgCSVCondition is the Condition column TCGplayer imports: the condition
// and the printing, which the plain "Normal" leaves off.
func tcgCSVCondition(co *matcher.CardObject, cond mtgban.Condition) string {
	if co.Sealed {
		return "Unopened"
	}
	printing := salesPrinting(co)
	if printing == "" || printing == "Normal" {
		return tcgConditionMap[cond]
	}
	return tcgConditionMap[cond] + " " + printing
}

// MKMHandler serves a card's sealed product decklist as a Cardmarket CSV.
func (s *site) MKMHandler(w http.ResponseWriter, r *http.Request) {
	b := s.backend()
	p := s.prices()
	w.Header().Set("Content-Type", "application/json")

	cardID := strings.TrimPrefix(r.URL.Path, "/search/decklist/cardmarket/")
	UserNotify("mkmDecklist", cardID)
	data, err := getDecklist(b, cardID)
	if err != nil {
		log.Println(err)
		errorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}

	co, _ := b.GetUUID(cardID)
	setCSVDownloadHeaders(w, co.Name+".csv")

	csvWriter := csv.NewWriter(w)
	err = UUID2MKMCSV(b, p, csvWriter, data, nil, nil)
	if err != nil {
		dropDownloadHeaders(w)
		errorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	observe(r, "export.decklist", "cardmarket")
}

var mkmcsvHeader = []string{
	"cardmarketId",
	"quantity",
	"name",
	"set",
	"setCode",
	"cn",
	"condition",
	"language",
	"isFoil",
	"isPlayset",
	"isSigned",
	"price",
	"comment",
	"nameDE",
	"nameES",
	"nameFR",
	"nameIT",
	"rarity",
	"listedAt",
}

var mkmConditionMap = map[mtgban.Condition]string{
	mtgban.NM: "NM",
	mtgban.SP: "EX",
	mtgban.MP: "GD",
	mtgban.HP: "HP",
	mtgban.PO: "PO",
}

// Convert a slice of ids (BAN uuids) to a list of TCG product SKUs on a CSV
//
// If present, qtys and conds need to be the same size of ids.
// If absent, quantity will be computed on the fly and entries will be merged
// in a single entry (tcgplayer does not support csv operations with identical
// items) and conditions will be set to NM.
func UUID2MKMCSV(b *matcher.Backend, p *prices, w *csv.Writer, ids, qtys, conds []string) error {
	trend, _ := p.sellerInventory("MKMTrend")
	low, _ := p.sellerInventory("MKMLow")

	err := w.Write(mkmcsvHeader)
	if err != nil {
		return err
	}

	for _, row := range mergeCSVRows(ids, qtys, conds, nil) {
		id, cond := row.id, row.cond

		co, err := b.GetUUID(id)
		if err != nil {
			continue
		}

		mkmID := findOriginalID(p, "MKMTrend", id)
		if mkmID == "" {
			mkmID = findOriginalID(p, "MKMLow", id)
		}

		var price float64
		entries, found := trend[id]
		if !found {
			entries, found = low[id]
		}
		if found {
			price = entries[0].Price
		}

		foil := ""
		if co.Foil || co.Etched {
			foil = "Y"
		}

		record := make([]string, 0, len(mkmcsvHeader))

		record = append(record, mkmID)
		record = append(record, fmt.Sprint(row.qty))
		record = append(record, co.Name)
		record = append(record, co.Edition)
		record = append(record, co.SetCode)
		record = append(record, co.Number)
		record = append(record, mkmConditionMap[cond])
		record = append(record, co.Language)
		record = append(record, foil)
		record = append(record, "") //isPlayset
		record = append(record, "") //isSigned
		record = append(record, fmt.Sprintf("%0.2f", price))
		record = append(record, "") //comment
		record = append(record, "")
		record = append(record, "")
		record = append(record, "")
		record = append(record, "")
		record = append(record, b.RarityLabel(co.Rarity))
		record = append(record, "") //listedAt

		err = w.Write(record)
		if err != nil {
			return err
		}

		w.Flush()
	}
	w.Flush()
	return w.Error()
}

type OpenSearchDescriptionType struct {
	XMLName       xml.Name          `xml:"OpenSearchDescription"`
	Text          string            `xml:",chardata"`
	Xmlns         string            `xml:"xmlns,attr"`
	ShortName     string            `xml:"ShortName"`
	Description   string            `xml:"Description"`
	Language      string            `xml:"Language"`
	InputEncoding string            `xml:"InputEncoding"`
	Tags          string            `xml:"Tags"`
	Image         []OpenSearchImage `xml:"Image"`
	URL           []OpenSearchURL   `xml:"Url"`
}

type OpenSearchImage struct {
	Text   string `xml:",chardata"`
	Width  string `xml:"width,attr"`
	Height string `xml:"height,attr"`
	Type   string `xml:"type,attr"`
}
type OpenSearchURL struct {
	Text     string `xml:",chardata"`
	Method   string `xml:"method,attr,omitempty"`
	Rel      string `xml:"rel,attr"`
	Type     string `xml:"type,attr"`
	Template string `xml:"template,attr"`
}

// OpenSearchDesc describes this site's search to the browser's search bar,
// at the origin the request reached it by, so each game's host names its own
// search; a request from a host that is not ours gets this game's public one.
func OpenSearchDesc(w http.ResponseWriter, r *http.Request) {
	observe(r, "opensearch.fetch", "")
	gameName := matcher.Title(string(Config().Game))
	base := externalURL(r)

	images := []OpenSearchImage{
		{
			Text:   base + "/img/favicon/favicon.ico",
			Width:  "32",
			Height: "32",
			Type:   "image/x-icon",
		},
		{
			Text:   base + "/img/favicon/apple-touch-icon.png",
			Width:  "120",
			Height: "120",
			Type:   "image/png",
		},
	}

	urls := []OpenSearchURL{
		{
			Method:   "get",
			Rel:      "results",
			Type:     "text/html",
			Template: base + "/search?q={searchTerms}",
		},
		{
			Rel:      "self",
			Type:     "application/opensearchdescription+xml",
			Template: base + "/api/opensearch.xml",
		},
		{
			Rel:      "suggestions",
			Type:     "application/json",
			Template: base + "/api/suggest?q={searchTerms}",
		},
	}

	openSearchDescription := OpenSearchDescriptionType{
		Xmlns:         "http://a9.com/-/spec/opensearch/1.1/",
		ShortName:     "BAN Price Search",
		Description:   "Search BAN for " + gameName + " prices",
		Language:      "en",
		InputEncoding: "UTF-8",
		Tags:          "BAN " + gameName + " Price Search",
		Image:         images,
		URL:           urls,
	}

	xml.NewEncoder(w).Encode(&openSearchDescription)
}

// SearchAPI answers the price API's searches, /api/v2/search/ and
// /api/mtgban/search/, in JSON or CSV, to an API key's signature.
func (s *site) SearchAPI(w http.ResponseWriter, r *http.Request) {
	s.searchPrices(w, r, true)
}

// SearchExport answers the search page's CSV downloads under /search/export/
// to a reader signed into the site.
func (s *site) SearchExport(w http.ResponseWriter, r *http.Request) {
	s.searchPrices(w, r, false)
}

// gradedSearchPath is a search of slabs, in either version, on either side.
var gradedSearchPath = regexp.MustCompile(`^/api/(mtgban|v2)/search/(retail|buylist)/graded/`)

// searchPrices runs a search and writes its prices: for the price API when
// isAPI, else as the site's CSV export.
func (s *site) searchPrices(w http.ResponseWriter, r *http.Request, isAPI bool) {
	ds := s.datastore()
	p := s.prices()
	b := ds.backend
	// Until the stores load every API answer would be empty; a 503 makes
	// clients retry rather than cache blank prices
	if isAPI && (len(p.storeSellers()) == 0 || len(p.vendors) == 0) {
		errorResponse(w, http.StatusServiceUnavailable, http.StatusText(http.StatusServiceUnavailable))
		return
	}
	// The API middleware checks a ?sig= and lets a request without one
	// through unchecked, so a cookie counts only once it is checked here.
	sig := r.FormValue("sig")
	if sig == "" {
		sig = verifiedSignature(r)
	}
	if isAPI && sig == "" && (!DevMode || SigCheck) {
		refuseKeyless(w, r, http.StatusForbidden, "an API key is required")
		return
	}

	out := PriceAPIOutput{}
	out.Meta.Date = time.Now()
	out.Meta.Version = APIVersion
	out.Meta.BaseURL = absoluteURL(r, "/go/")

	isJSON := strings.HasSuffix(r.URL.Path, ".json")
	isCSV := strings.HasSuffix(r.URL.Path, ".csv")
	// v2 serves v1's CSV, as its price API does
	isV2 := isAPI && strings.HasPrefix(r.URL.Path, "/api/v2/search/")
	isV2JSON := isV2 && isJSON
	// Slabs are v2's alone, in JSON, and only sold
	isGraded := isV2JSON && strings.HasPrefix(r.URL.Path, "/api/v2/search/retail/graded/")
	if isAPI && !isGraded && gradedSearchPath.MatchString(r.URL.Path) {
		http.NotFound(w, r)
		return
	}

	// The site's own exports are CSV; JSON is the API's
	if !isAPI && !isCSV {
		http.NotFound(w, r)
		return
	}

	// Load whether a user can download CSV and validate the query parameter
	canDownloadCSV, _ := strconv.ParseBool(GetParamFromSig(sig, "SearchDownloadCSV"))
	canDownloadCSV = canDownloadCSV || (DevMode && !SigCheck)
	if isCSV && !canDownloadCSV {
		pageVars := genPageNav(s, r, "Error", sig)
		pageVars.Title = "Unauthorized"
		pageVars.ErrorMessage = "Unable to download CSV"
		render(w, "home.html", pageVars)
		return
	}

	// A key sees only the stores it was sold, as on the price API, and the
	// query's own store filters narrow within them.
	// A site login signs API=true for the API page, which names no store.
	storesOpt := GetParamFromSig(sig, "API")
	keyScoped := storesOpt != "" && storesOpt != "true" && isAPI

	// A key's scope is its whole store policy, as on the price API: every
	// store apiEnabledStores leaves out is blocked, and it heeds each side's
	// search block list only for ALL_ACCESS and BASE_ACCESS.
	// The rest get the site's, which hide the API-only stores.
	var blocklistRetail, blocklistBuylist []string
	if keyScoped {
		sellers, vendors := apiEnabledStores(p, storesOpt)
		blocklistRetail = p.filterSellers(func(info mtgban.ScraperInfo) bool {
			return !listsStore(sellers, info.Shorthand)
		})
		blocklistBuylist = p.filterVendors(func(info mtgban.ScraperInfo) bool {
			return !listsStore(vendors, info.Shorthand)
		})
	} else {
		blocklistRetail, blocklistBuylist = getDefaultBlocklists(sig)
	}
	// Every API search but graded leaves the sellers of slabs out
	if isAPI && !isGraded {
		blocklistRetail = slices.Concat(blocklistRetail, gradedStores(p))
	}

	refusedRetail, refusedBuylist := blocklistRetail, blocklistBuylist
	blocklistRetail, blocklistBuylist = appendSearchListCookies(r, blocklistRetail, blocklistBuylist)

	isRetail := strings.Contains(r.URL.Path, "/retail/")
	isBuylist := strings.Contains(r.URL.Path, "/buylist/")
	isSealed := strings.Contains(r.URL.Path, "/sealed/")

	// The query is the last segment of the path as sent, where a "/" in it
	// arrives escaped
	query := path.Base(r.URL.EscapedPath())
	query = strings.TrimSuffix(query, ".json")
	query = strings.TrimSuffix(query, ".csv")
	query, _ = url.PathUnescape(query)

	// Load some defaults
	enabledModes := strings.Split(GetParamFromSig(sig, "APImode"), ",")
	if enabledModes[0] == "" {
		enabledModes[0] = "all"
	}
	idOpt := r.FormValue("id")
	err := checkV2ID(idOpt)
	if isV2JSON && err != nil {
		out.Meta.Version = APIVersionV2
		out.Error = err.Error()
		json.NewEncoder(w).Encode(&out)
		return
	}
	lang, err := apiLanguage(r.FormValue("language"))
	if err != nil {
		if isV2JSON {
			out.Meta.Version = APIVersionV2
		}
		out.Error = err.Error()
		json.NewEncoder(w).Encode(&out)
		return
	}
	var shown currency.Display
	if isV2 {
		shown, err = s.apiCurrency(r, isJSON)
		if err != nil {
			out.Meta.Version = APIVersionV2
			out.Error = err.Error()
			json.NewEncoder(w).Encode(&out)
			return
		}
	}
	explicitID := idOpt != ""
	if !explicitID {
		idOpt = "scryfall"
	}
	tagName := r.FormValue("tag")
	if tagName == "" {
		tagName = "names"
	}

	miscSearchOpts := readSearchMiscOpts(r)
	// The export reads a number alone as the page does; the API keeps it the
	// product id its callers send.
	config := parseSearchPage(ds, p, query, isSealed, isAPI, blocklistRetail, blocklistBuylist, miscSearchOpts)
	// The export links carry the sticky bar as its own parameter rather
	// than spliced into the path, so the csv holds the rows the page did.
	applySearchScope(&config, scopeConfig(ds, p, strings.TrimSpace(r.FormValue("scope")), isSealed, isAPI))
	if !isAPI {
		page := "/search"
		if isSealed {
			page = "/sealed"
		}
		stores := pageStores(p, page, blocklistRetail, blocklistBuylist, false)
		applySearchScope(&config, storeConfig(ds, p, pickedStore(stores, r.FormValue("store"))))
	}
	config = config.refuseStores(refusedRetail, refusedBuylist)
	if isSealed {
		config.SearchMode = "sealed"
		// v2 keeps an id the request asks for
		if !isV2JSON || !explicitID {
			idOpt = "mtgjson"
		}
	}
	if isGraded {
		gradedSearch(&config)
	}
	// The site's export holds what the page showed, the reader's backpacks
	// included; a key's caller has none.
	if !isAPI {
		resolveBackpacks(r.Context(), sig, b, &config)
		if newspaperTier(sig) {
			config.Sales, _ = velocityFor(r)
			unlockVelocity(config.CardFilters, config.Sales)
			config.VelocitySort = true
		}
	}

	// A key sold without sealed reads no sealed product, whatever the path:
	// a sealed UUID or a contents: query reaches them from /retail/ too
	config.SkipSealed = !canAccessMode(enabledModes, "sealed")

	// Perform search; the download runs the page's own further down
	var allKeys []string
	if !isCSV {
		allKeys, _ = searchAndFilter(ds, p, config)
		if config.SkipSealed {
			allKeys = withoutSealed(b, allKeys)
		}
		if isGraded {
			allKeys = newPostStores(b, p, r, config).offered(allKeys)
		}
		sortSearchKeys(r, ds, p, allKeys, dropOdds(b, config), config.Sales, readSearchSort(r, config), readSearchReverse(r, config))
		if len(allKeys) > MaxAPISearchResults {
			allKeys = allKeys[:MaxAPISearchResults]
		}
	}
	if lang == "" {
		lang = sharedLanguage(b, allKeys)
	}

	canRetail := canAccessMode(enabledModes, "retail")
	canBuylist := canAccessMode(enabledModes, "buylist")
	// A key sold without sealed reads none, as on the price API
	if isSealed && config.SkipSealed {
		canRetail, canBuylist = false, false
	}
	if isGraded {
		canRetail = canAccessMode(enabledModes, "graded")
	}

	if isCSV {
		err := writeSearchCSV(w, r, s, ds, p, config, sig, isRetail && canRetail, isBuylist && canBuylist, tagName)
		if err == nil && !isAPI {
			kind, scope := exportKind(isRetail, isBuylist, isSealed)
			observeScoped(r, scope, "export.search", kind)
		}
		return
	}

	// Retrieve prices through the same gathering the search page uses, so
	// every filter the query carries (stores, conditions, prices) shapes
	// the output instead of only the card-level ones
	var foundSellers, foundVendors map[string]map[mtgban.Condition][]SearchEntry
	var retailV2, buylistV2 *v2Section
	if isRetail && canRetail {
		if isGraded {
			retailV2 = gradedSearchV2(b, p, idOpt, lang, allKeys, config)
		} else if isV2JSON {
			retailV2 = sellerSearchV2(b, p, idOpt, lang, allKeys, config, isSealed)
		} else {
			foundSellers = searchSellers(p, allKeys, config)
			out.Retail = banPricesFromRows(b, p, allKeys, foundSellers, idOpt, lang, tagName, true, true, false)
		}
	}
	if isBuylist && canBuylist {
		if isV2JSON {
			buylistV2 = vendorSearchV2(b, p, idOpt, lang, allKeys, config, isSealed)
		} else {
			foundVendors = searchVendors(p, allKeys, config)
			out.Buylist = banPricesFromRows(b, p, allKeys, foundVendors, idOpt, lang, tagName, true, true, true)
		}
	}

	if isV2JSON {
		out.Meta.Version = APIVersionV2
		out.Meta.Currency = string(shown.Code())
		showIn(shown, retailV2, buylistV2)
		w.Header().Set("Content-Type", "application/json")
		err := writeV2Response(w, b, p, out.Meta, retailV2, buylistV2)
		if err != nil {
			log.Println("API v2 search write:", err)
		}
		return
	}

	if isJSON {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(&out)
		return
	}

}

// writeSearchCSV downloads the search as the page lists it: the same post
// filters and order, with the offers the page shows, keyed by BAN UUID so
// foil and nonfoil stay separate, up to MaxAPISearchResults cards, with
// X-MTGBAN-Cut naming how many it left out when it left any. It returns the
// write error after answering it.
func writeSearchCSV(w http.ResponseWriter, r *http.Request, s *site, ds *datastore, p *prices, config SearchConfig, sig string, retail, buylist bool, tagName string) error {
	b := ds.backend
	result := runSearch(r, ds, p, config)
	sortSearchKeys(r, ds, p, result.keys, result.odds, config.Sales, readSearchSort(r, config), readSearchReverse(r, config))
	cut := exportCut(result)
	result.keys = result.keys[:min(len(result.keys), MaxAPISearchResults)]
	result.sellers, result.vendors = collectOffers(b, p, r, config, result.keys)

	setCSVDownloadHeaders(w, "ban_search.csv")
	if cut > 0 {
		w.Header().Set("X-MTGBAN-Cut", strconv.Itoa(cut))
	}
	var results map[string]map[string]*BanPrice
	if retail {
		results = banPricesFromRows(b, p, result.keys, result.sellers, "", "", tagName, true, true, false)
	} else if buylist {
		results = banPricesFromRows(b, p, result.keys, result.vendors, "", "", tagName, true, true, true)
	}

	err := BanPrice2CSV(b, p, w, results, result.keys)
	if err != nil {
		dropDownloadHeaders(w)
		w.Header().Del("X-MTGBAN-Cut")
		UserNotify("search", err.Error())
		pageVars := genPageNav(s, r, "Error", sig)
		pageVars.Title = "Error"
		pageVars.InfoMessage = "Unable to download CSV right now"
		render(w, "home.html", pageVars)
	}
	return err
}

// exportCut is how many of the cards a search found its export leaves out
// past MaxAPISearchResults. Past MaxSearchTotalResults keys is cut, and total
// is how many cards its filters kept.
func exportCut(result searchResults) int {
	n := len(result.keys)
	if result.message == TooManyMessage {
		n = result.total
	}
	return max(0, n-MaxAPISearchResults)
}

// validStoreName matches the names bantool publishes stores under;
// LoadFromCloud refuses anything else before listing.
var validStoreName = regexp.MustCompile(`^[a-z0-9_]+$`)

func (s *site) LoadFromCloud(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Path
	name = strings.TrimPrefix(name, "/api/load/")

	if !validStoreName.MatchString(name) {
		errorResponse(w, http.StatusNotFound, "not found")
		return
	}
	if GetParamFromSig(r.FormValue("sig"), "API") != name {
		errorResponse(w, http.StatusNotFound, "not found")
		return
	}

	prefix := string(Config().Game) + "/" + name + "/"
	idx, err := listDumpsWithRetry(DataBucket, Config().Game, prefix)
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	scrapersConfig := idx.byStore[name]
	if len(scrapersConfig) == 0 {
		errorResponse(w, http.StatusNotFound, "not found")
		return
	}

	var failed, skipped, loaded []string
	for kind, list := range scrapersConfig {
		ok := false
		for _, shorthand := range list {
			err := s.loadScraperWithRetry(DataBucket, Config().Game, name, kind, shorthand)
			if errors.Is(err, errDroppedDump) {
				skipped = append(skipped, fmt.Sprintf("%s/%s: %s", kind, shorthand, err))
				continue
			}
			if err != nil {
				log.Println(err)
				failed = append(failed, fmt.Sprintf("%s/%s: %s", kind, shorthand, err))
				continue
			}
			ok = true
		}
		if ok {
			loaded = append(loaded, kind)
		}
	}

	s.updateScraperIndexStore(name, scrapersConfig)
	// Whatever did load is news to the alerts, failures or not.
	s.pokeAlerts(loaded...)

	slices.Sort(failed)
	slices.Sort(skipped)
	msg := "Server reloaded " + name
	if len(failed) > 0 {
		msg += fmt.Sprintf(", %d did not load: %s", len(failed), strings.Join(failed, "; "))
	}
	if len(skipped) > 0 {
		msg += fmt.Sprintf(", %d skipped: %s", len(skipped), strings.Join(skipped, "; "))
	}
	switch {
	// A scraper that just finished producing and still will not load is the
	// case worth waking someone for, unlike the same absence at startup.
	case len(failed) > 0:
		ServerNotify("reload", msg, true)
		// The caller is the scraper that just published, and a reload it
		// asked for and did not get is its news as much as the channel's.
		errorResponse(w, http.StatusInternalServerError, msg)
		return
	// Nothing was installed, so only the log hears of it: the store stays
	// dropped until a newer dump arrives, and each retry would post again.
	case len(skipped) > 0 && len(loaded) == 0:
		log.Println(msg)
		errorResponse(w, http.StatusConflict, msg)
		return
	}

	ServerNotify("reload", msg)
	s.offline.RequestRefresh()
	if len(skipped) > 0 {
		json.NewEncoder(w).Encode(map[string]string{"status": "ok", "msg": msg})
		return
	}
	w.Write([]byte(`{"status": "ok"}`))
}

func (s *site) LoadDatastoreFromCloud(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	err := verify(r)
	if err != nil {
		errorResponse(w, http.StatusUnauthorized, err.Error())
		return
	}

	// Answer as soon as the reload is under way. Loading takes minutes, and
	// a caller that waits for it holds a connection open long enough that
	// whatever sits in front gives up and reports a gateway error against a
	// reload that is running perfectly well. What the load then did is on
	// the admin page, and in the server notifications.
	if !s.startDatastoreReload(Config().DatastorePath, "api") {
		// Read after the call that queued this one, so it names the reload
		// it waits for.
		state := s.reloads.Status()
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"status": "ok", "state": "queued", "after": %q}`, state.StartedAt.UTC().Format(time.RFC3339))
		return
	}

	w.WriteHeader(http.StatusAccepted)
	w.Write([]byte(`{"status": "ok", "state": "started"}`))
}

// verify checks a reload request: X-Signature is an HMAC of the body, which
// holds only the Unix time it was signed at, good for a minute.
func verify(r *http.Request) error {
	defer r.Body.Close()

	sig := r.Header.Get("X-Signature")
	if sig == "" {
		return errors.New("bad headers")
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}

	mac := hmac.New(sha256.New, []byte(os.Getenv("BAN_SECRET")))
	mac.Write(body)
	expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return errors.New("unauthorized")
	}

	// The signed time, never the X-Timestamp header, which nothing signs
	var signed struct {
		TS int64 `json:"ts"`
	}
	err = json.Unmarshal(body, &signed)
	if err != nil {
		return errors.New("bad body")
	}
	if time.Since(time.Unix(signed.TS, 0)) > 1*time.Minute {
		return errors.New("expired")
	}

	return nil
}
