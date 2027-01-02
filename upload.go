package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/xuri/excelize/v2"
	"gopkg.in/Iwark/spreadsheet.v2"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/sealed"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/archidekt"
	"github.com/mtgban/mtgban-website/cardconduit"
	"github.com/mtgban/mtgban-website/collectr"
	"github.com/mtgban/mtgban-website/cubecobra"
	"github.com/mtgban/mtgban-website/internal/bulkrates"
	"github.com/mtgban/mtgban-website/internal/docparse"
	"github.com/mtgban/mtgban-website/internal/embed"
	"github.com/mtgban/mtgban-website/internal/sessionstore"
	"github.com/mtgban/mtgban-website/internal/storeorder"
	"github.com/mtgban/mtgban-website/internal/uploadsort"
	"github.com/mtgban/mtgban-website/internal/uploadtie"
	"github.com/mtgban/mtgban-website/internal/xlsread"
	"github.com/mtgban/mtgban-website/manabox"
	"github.com/mtgban/mtgban-website/moxfield"
	"github.com/mtgban/mtgban-website/mythictools"
	"github.com/mtgban/mtgban-website/userstate"
)

const (
	MinLowValueSpread  = 60.0
	VisualPercSpread   = 100.0
	MinLowValueAbs     = 1.0
	MaxHighValueSpread = 0.0
	MaxHighValueAbs    = 0.0

	MaxUploadEntries      = 350
	MaxUploadProEntries   = 1000
	MaxUploadTotalEntries = 15000
	MaxUploadFileSize     = 5 << 20
	// MaxUploadBodySize caps the body of any request to a signed page,
	// upload's file among it. ParseMultipartForm only decides what stays in
	// memory, and spills the rest to disk.
	MaxUploadBodySize = 10 << 20
	// maxPackedRows caps the rows a page posts back packed into one field,
	// above what unpacking a full Pro upload legitimately expands to.
	maxPackedRows = 4 * MaxUploadTotalEntries
)

// Bounds on what one uploaded workbook may unpack to. excelize's own default
// is 16GB; the largest list an upload takes unpacks to about 10MB. Parsing
// shared strings costs about seven times their size, so at these limits one
// upload holds at most about 220MB.
const (
	xlsxUnzipSizeLimit    = 32 << 20
	xlsxUnzipXMLSizeLimit = 8 << 20
)

// maxUploadColumns refuses a row wider than any list. excelize pads a row
// out to its last cell, so a single cell in column XFD is 16384 of them.
const maxUploadColumns = 256

// oleSignature opens every compound file, which is what an .xls is and what
// a password-protected .xlsx is wrapped in.
var oleSignature = []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}

// uploadTagName keys every price an upload looks up by its store's
// shorthand.
const uploadTagName = "tags"

// The custom buylist's stores, the reader's own offers for singles and for
// sealed products.
const (
	customStore       = "CUSTOM"
	customSealedStore = "CUSTOM_SEALED"
)

// List of ALL index prices to track
var UploadIndexKeys = []string{
	"TCGLow", "TCGMarket", "TCGDirect", "TCGDirectLow", "MKMLow", "MKMTrend",
}

// List of index prices to show by default (must be a subset of UploadIndexKeys)
var UploadIndexKeysPublic = []string{
	"TCGLow", "TCGMarket", "TCGDirect", "MKMLow", "MKMTrend",
}

// List of index prices to use for CSVs
var UploadIndexKeysCSV = []string{
	"TCGLow", "TCGMarket", "TCGDirect", "MKMLow", "MKMTrend",
}

// List of alternative prices sources
var UploadIndexComparePriceList = []string{
	"TCGLow", "TCGMarket", "TCGDirect", "CT", "CT0", "MKMLow", "MKMTrend",
}

// List of sealed index prices to show by default: the EV calculations
// (the simulations are too noisy to price a collection against) and the
// plain TCGplayer price, which doubles as a store like TCGDirect does
// for singles
var UploadSealedIndexKeysPublic = []string{
	"TCGLowEV", "TCGDirectNetEV", "CTZeroEV", "TCGSealed",
}

var ErrUploadDecklist = docparse.ErrDecklist
var ErrReloadFirstRow = docparse.ErrReloadFirstRow

// Data coming from the user upload
type UploadEntry = docparse.Entry

// newUploadParser builds a parser bound to b, wired to the site's logger,
// the TCGplayer SKU and Cardmarket id indexes, and the set-recency ordering
// for alias candidates. Built once per upload, so every row matches against
// the same datastore and resolves its ids from the same snapshot.
func newUploadParser(b *matcher.Backend, p *prices) *docparse.Parser {
	return &docparse.Parser{
		Backend: b,
		Logf: func(format string, v ...any) {
			if logger := LogPages["Upload"]; logger != nil {
				logger.Printf(format, v...)
			}
		},
		TCGSkuToUUID:      p.tcgSKUs.Resolve,
		TCGSkuToCondition: p.tcgSKUs.Condition,
		MKMIDToUUID:       func(mkmID string) string { return p.mkmIDs.Resolve(b, mkmID) },
		PreferredPrinting: func(x, y string) bool { return sortSets(b, x, y) },
	}
}

// unpackedTally accumulates one opened product's numbers as the results loop
// walks the list: what its contents come to store by store, what is missing
// from them, and what the product itself is worth whole.
type unpackedTally struct {
	Quantity      int
	Highest       float64
	ProductPrice  float64
	Totals        map[string]float64
	Missing       map[string]int
	MissingPrices map[string]float64
	ProductIndex  map[string]float64
}

// UnpackedSection is one opened product and the cards it held, which is how
// the results read once a list has been unpacked: a box at a time, headed by
// what the box is worth against what came out of it.
type UnpackedSection struct {
	// The product, as the row it was uploaded as
	Product UploadEntry

	// The cards it held, in the order the results are sorted
	Entries []UploadEntry

	// How many cards, after the multiplier and the per-card cap
	Quantity int

	// What the contents come to, taking each card's best offer
	Contents float64

	// What the product is worth whole, by the same measure
	ProductPrice float64

	// The product's own index prices, which for a sealed product are the
	// expected values - what the box is reckoned to hold, beside what this
	// one actually did
	ProductIndex map[string]float64

	// The contents' totals, per store and per index
	Totals map[string]float64

	// The contents no store carries, and what they would have come to
	Missing       map[string]int
	MissingPrices map[string]float64
}

// buildUnpackedSections gathers an unpacked list into one section per opened
// product, in the order the sorted list first mentions each - so the sections
// follow the sorting the reader asked for, as do the cards inside them.
func buildUnpackedSections(entries []UploadEntry, tallies map[string]*unpackedTally) []UnpackedSection {
	var order []string
	sections := map[string]*UnpackedSection{}

	sectionFor := func(product string) *UnpackedSection {
		section := sections[product]
		if section == nil {
			section = &UnpackedSection{}
			sections[product] = section
			order = append(order, product)
		}
		return section
	}

	for _, entry := range entries {
		switch {
		case entry.Unpacked:
			sectionFor(entry.CardID).Product = entry
		case entry.UnpackedFrom != "":
			section := sectionFor(entry.UnpackedFrom)
			section.Entries = append(section.Entries, entry)
		}
	}

	var out []UnpackedSection
	for _, product := range order {
		section := sections[product]
		// A box with nothing under it is not a section to read: without its
		// contents there is nothing to read it against.
		if section.Product.CardID == "" || len(section.Entries) == 0 {
			continue
		}
		tally := tallies[product]
		if tally != nil {
			section.Quantity = tally.Quantity
			section.Contents = tally.Highest
			section.ProductPrice = tally.ProductPrice
			section.ProductIndex = tally.ProductIndex
			section.Totals = tally.Totals
			section.Missing = tally.Missing
			section.MissingPrices = tally.MissingPrices
		}
		out = append(out, *section)
	}

	return out
}

// resultView decides which section the results open on, whether there is a bar
// to switch between them, and whether the All tab is one of them. The All tab
// appears only when both actionable categories are present; the bar appears
// when more than one section (singles, sealed, not-found) does.
//
// An unpacked list has neither: its products head the sections and the rows
// below them are all cards, under one set of store columns. Saying so is also
// what keeps the export whole - Get CSV splits an All view into two files,
// which here would be two requests for the same rows, the second cancelling
// the first mid-download.
func resultView(unpacked int, hasSingles, hasSealed, hasNotFound bool) (view string, tabs, all bool) {
	if unpacked > 0 {
		return "singles", false, false
	}

	sections := 0
	for _, present := range []bool{hasSingles, hasSealed, hasNotFound} {
		if present {
			sections++
		}
	}
	tabs = sections > 1
	all = hasSingles && hasSealed

	switch {
	case all:
		view = "all"
	case hasSingles:
		view = "singles"
	case hasSealed:
		view = "sealed"
	default:
		view = "notfound"
	}

	return view, tabs, all
}

// Subset of data used in the optimizer
type OptimizedUploadEntry struct {
	// The UUID of the card
	CardID string

	// Moved is set when the reader put the row in this store, whatever the
	// optimizer's rules said
	Moved bool
	// Excluded is the stores the reader kept the row from, joined by commas
	Excluded string

	// MoveTo is the page's other stores that offer for the row, best offer
	// first, as "store:offer" pairs joined by commas
	MoveTo string
	// MoveNoLoss is whether one of them pays as much as this store or
	// more, or at retail asks as little or less, to the cent; never for a
	// row past a better store's limit
	MoveNoLoss bool

	// Condition as found in the source data
	Condition mtgban.Condition

	// Price of the card provided in the source data (or TCGLow)
	Price float64

	// The price and condition the row was loaded with, whatever the settings
	// compare and grade it against: what a share of the section sends, and
	// the backpack takes as paid
	LoadedPrice     float64
	LoadedIsMarket  bool
	LoadedCondition mtgban.Condition

	// Key of the source of alternative (comparison) pricing
	CompareSource string

	// Percentage of the store price vs uploaded price
	Spread float64

	// Price of the card provided by the Store (condition accounted)
	BestPrice float64

	// Quantity as found in the source data
	Quantity int

	// BuyLimit is how many copies the store's buylist takes of the card, in
	// every condition its offer covers together, 0 where it states none, and
	// OfferID the offer's id
	BuyLimit int
	OfferID  string

	// LineQty is the copies of the loaded line this row is part of, more than
	// Quantity where a buylist's limit sent the others elsewhere
	LineQty int
	// PastLimit is whether a store paying more has no room for the row
	PastLimit bool

	// Price used to display a visual indicator
	VisualPrice float64

	// Profitability index
	Profitability float64

	// The row's tie group under the sorting setting, from 1, or 0 when the
	// setting leaves the list in its order (numberSortTies)
	SortLead int

	// The row's notes, for the link back to the offer it was read from
	Notes string
}

// Checkbox options enabled by default in the settings UI when the
// preference cookie was never saved
var defaultUploadOpts = []string{"lowval", "lowvalabs", "minmargin", "customperc"}

// getUploadSetting returns the form value for field when it was submitted,
// otherwise the value of the cookie the upload settings are saved to, so
// that requests bypassing the upload form entirely (search transfers,
// shared remote links) behave the same way
func getUploadSetting(r *http.Request, field, cookieName string) string {
	if r.Form.Has(field) {
		return r.FormValue(field)
	}
	return readCookie(r, cookieName)
}

// uploadFloatSetting returns the form field (or cookie fallback) parsed as
// float64; 0 if missing or unparseable. Callers apply their own threshold
// guards (e.g. `if v := uploadFloatSetting(...); v > 0 { ... }`).
func uploadFloatSetting(r *http.Request, field, cookieName string) float64 {
	v, _ := strconv.ParseFloat(getUploadSetting(r, field, cookieName), 64)
	return v
}

// upperBound returns the cap a "hide above" filter applies, 0 for none.
// A cap at or below the floor would hide every offer, so it gives way to
// the floor, but only while the floor's own filter is on.
func upperBound(v, floor float64, floorOn bool) float64 {
	if v <= 0 || (floorOn && v <= floor) {
		return 0
	}
	return v
}

// uploadIntSetting returns the form field (or cookie fallback) parsed as
// int; 0 if missing or unparseable.
func uploadIntSetting(r *http.Request, field, cookieName string) int {
	v, _ := strconv.Atoi(getUploadSetting(r, field, cookieName))
	return v
}

// hasUploadOpt reports whether a checkbox option was submitted with the
// form or, when absent, whether it is enabled in the preference cookie
func hasUploadOpt(r *http.Request, field string) bool {
	if r.Form.Has(field) {
		return r.FormValue(field) != ""
	}
	uploadOpts := defaultUploadOpts
	if optsRaw := readCookie(r, "UploadOptimizerOpts"); optsRaw != "" {
		uploadOpts = strings.Split(optsRaw, ",")
	}
	return slices.Contains(uploadOpts, field)
}

// keepInOrder returns the elements of enabled that are present in all,
// following the order of all, so that a selection coming from a form or
// a cookie can never reorder the list or smuggle in an unknown key
func keepInOrder(all, enabled []string) []string {
	var out []string
	for _, key := range all {
		if slices.Contains(enabled, key) {
			out = append(out, key)
		}
	}
	return out
}

// leaveOut returns the keys of all that are not in picked, in order.
func leaveOut(all, picked []string) []string {
	var out []string
	for _, key := range all {
		if !slices.Contains(picked, key) {
			out = append(out, key)
		}
	}
	return out
}

// bestOffers returns the stores the optimizer keeps for a row: the one with
// the best offer, the highest on a buylist and the lowest at retail, then,
// best first, every other within the margin of it, where the lower of the
// two prices is above percMargin times the higher. Stores tied on a price
// are ordered by tie, so the order of the map plays no part.
func bestOffers(offers map[string]float64, blMode bool, percMargin float64, tie uploadtie.Breaker) []string {
	stores := slices.Collect(maps.Keys(offers))
	slices.SortFunc(stores, func(a, b string) int {
		c := cmp.Compare(offers[a], offers[b])
		if blMode {
			c = -c
		}
		if c != 0 {
			return c
		}
		return tie.Compare(a, b)
	})
	if len(stores) == 0 {
		return nil
	}

	best := offers[stores[0]]
	for n := 1; n < len(stores); n++ {
		price := offers[stores[n]]
		if min(price, best) <= max(price, best)*percMargin {
			return stores[:n]
		}
	}
	return stores
}

// UploadVars are the PageVars fields only the upload page fills and reads.
type UploadVars struct {
	// All the scrapers in singles/sealed mode
	AllScraperKeys []string
	// The custom buylist stores' rules, spelled, by shorthand
	CustomTips map[string]string
	// All the singles scrapers
	ScraperKeys []string
	IndexKeys   []string
	// All the sealed scrapers
	SealedScraperKeys []string
	SealedIndexKeys   []string

	// All the index prices that can be toggled, and the subset the user
	// enabled (shared between Retail and Buylist, they are references)
	IndexAllKeys         []string
	EnabledIndexes       []string
	SealedIndexAllKeys   []string
	EnabledSealedIndexes []string

	// The sealed stores the store picker offers, and the parsed upload rows
	SealedSellerKeys []string
	SealedVendorKeys []string
	UploadEntries    []UploadEntry

	// The singles and sealed stores the optimizer's menu offers to add to
	// the ones this list was priced against
	OptAddStores       []string
	OptAddSealedStores []string

	// The singles and sealed stores in the order the reader dragged the
	// Results columns into, which the page's re-posts carry on; empty in
	// the stores' own order
	StoreOrder       []string
	SealedStoreOrder []string

	// UnpackSealed counts the rows holding a decklist, which is what decides
	// whether the results offer to open them. The contents themselves are
	// resolved when the offer is taken, not before.
	UnpackSealed int

	// UnpackedFrom counts the products this list is the contents of, and is
	// how the results say they are that rather than an upload: the rest of
	// what was uploaded is deliberately not here.
	UnpackedFrom         int
	IsBuylist            bool
	TotalEntries         map[string]float64
	EnabledSellers       []string
	EnabledVendors       []string
	EnabledSealedSellers []string
	EnabledSealedVendors []string
	CanBuylist           bool
	MagicOnlyExports     bool
	CanChangeStores      bool
	CanPublishStore      bool
	CanShare             bool
	RemoteLinkURL        string
	TotalQuantity        int
	Optimized            map[string][]OptimizedUploadEntry
	// The buylist rows in no store's list: those no store priced here
	// offers anything for, and those whose offers the filters all drop
	NotBought   []LeftoverEntry
	FilteredOut []LeftoverEntry
	// CartLoads is each split's cart button, by store key
	CartLoads           map[string]cartLoad
	OptimizedKeys       []string
	IgnorePrices        bool
	OptimizedTotals     map[string]float64
	OptimizedQuantities map[string]int
	HighestTotal        float64
	MissingCounts       map[string]int
	MissingPrices       map[string]float64
	ResultPrices        map[string]map[string]float64
	UploadQuery         string
	// Each matched card's keys for the results' tie-breakers, by id
	SortKeys map[string]uploadsort.Keys
	// Original link of a remote-URL upload, so the results header can
	// point back at the source
	UploadSourceURL string
	// Upload singles/sealed/not-found split
	SinglesEntries    []UploadEntry
	SealedEntries     []UploadEntry
	NotFoundEntries   []UploadEntry
	SinglesQuantity   int
	SealedQuantity    int
	SinglesHighest    float64
	SealedHighest     float64
	ShowResultTabs    bool
	ShowAllTab        bool
	DefaultResultView string

	// One section per opened product, replacing the category split when the
	// list was unpacked
	UnpackedSections []UnpackedSection

	// SharePreview is a share link's unfurl, set on the public page of
	// the share (upload_shared.go), which is where a link unfurler lands.
	SharePreview *embed.SharePreview
	// PublicShare is that page: a share's Results, read-only, for a
	// reader the uploader refuses. ShareKey is its share's key.
	PublicShare bool
	ShareKey    string
	// ShareCSV offers the share's own CSV, every row: to a logged-in reader
	// of the public page, from /upload/shared at its prices, and in the
	// uploader to a tier without Get CSV, from /upload at the reader's.
	ShareCSV bool
}

func (s *site) Upload(w http.ResponseWriter, r *http.Request) {
	ds := s.datastore()
	p := s.prices()
	b := ds.backend
	sig := verifiedSignature(r)

	pageVars := genPageNav(s, r, "Upload", sig)

	// Maximum form size. ParseForm is run first and on its own so that its
	// error survives: ParseMultipartForm returns "not multipart" for a form
	// that never was one, which hides a body the parser actually refused - and
	// a refused body arrives as an empty form, indistinguishable from a
	// request that carried nothing. A body past MaxUploadBodySize, which
	// signing caps, is refused the same way, so its error is kept too.
	formErr := r.ParseForm()
	if err := r.ParseMultipartForm(MaxUploadFileSize); formErr == nil && !errors.Is(err, http.ErrNotMultipart) {
		formErr = err
	}

	// A transfer from the results posts a store's tag: answer with that
	// store's CSV, or with SCG's mass entry
	hashTag := r.FormValue("tag")
	tagged, err := serveUploadTag(w, r, b, p, hashTag)
	if errors.Is(err, errTagWithoutCards) {
		pageVars.ErrorMessage = "Invalid tag option: " + hashTag
		render(w, "upload.html", pageVars)
		return
	}
	if err != nil {
		UserNotify("upload", err.Error())
		pageVars.InfoMessage = "Unable to download CSV right now"
		if hashTag == "SCGRetail" {
			pageVars.InfoMessage = "Unable to forward your list to SCG right now"
		}
		render(w, "upload.html", pageVars)
		return
	}
	if tagged {
		observeUploadTag(r, hashTag)
		return
	}

	// A share link reopens stored rows: resolved before the input, which
	// it fills. They are priced in the reader's own mode, not the sharer's.
	var shared *userstate.UploadShare
	if key := r.FormValue("share"); key != "" {
		share, found := loadUploadShare(r.Context(), uploadShareSource(), key)
		if !found {
			if isPageView(r) {
				observe(r, "upload_share.open", "gone")
			}
			pageVars.InfoMessage = uploadShareMissingMsg
			render(w, "upload.html", pageVars)
			return
		}
		shared = &share
		pageVars.ShareKey = key
		if isPageView(r) {
			observe(r, "upload_share.open", "ok")
		}
	}

	// Check cookies to set preferences
	blMode := readSetFlag(w, r, "mode", "uploadMode")

	// Disable buylist if not permitted
	canBuylist := canUploadBuylist(sig)
	if !canBuylist {
		blMode = false
	}
	if shared != nil {
		pageVars.ShareCSV = !canBuylist
	}

	st := readUploadSettings(r, blMode)

	pageVars.CanFilterByPrice = st.visualIndicator

	// Set flags needed to show elements on the page ui
	pageVars.IsBuylist = blMode
	pageVars.CanBuylist = canBuylist
	pageVars.MagicOnlyExports = st.magicOnlyExports
	pageVars.CanChangeStores = st.canChangeStores
	pageVars.CanPublishStore = st.canPublishStore

	cachedRemoteURL := readCookie(r, "gdocURL")
	pageVars.RemoteLinkURL = cachedRemoteURL

	selected := selectUploadStores(w, r, p, blMode, st)

	fillUploadStoreKeys(&pageVars, p, selected)

	pageVars.CanShare = GetParamFromSig(sig, "UserEmail") != "" || (DevMode && !SigCheck)

	modes := readUploadModes(r, canBuylist, st.magicOnlyExports)
	in := readUploadInput(r)
	if shared != nil {
		in = withSharedRows(in, shared.Rows)
	}
	currentIDs(b, in.hashes)
	if in.fileErr != nil && in.remoteURL == "" && in.textArea == "" && len(in.hashes) == 0 {
		// A GET is someone arriving at the uploader, which is this page. A
		// POST that carries nothing is a request that went wrong on the way -
		// a body too large for the form parser, most often - and silently
		// showing the empty uploader tells whoever sent it nothing at all.
		if r.Method == http.MethodPost {
			log.Printf("POST carried no list: content-length %d, content-type %q, form error %v",
				r.ContentLength, r.Header.Get("Content-Type"), formErr)
			pageVars.WarningMessage = "No card list arrived with that request"
			if formErr != nil {
				pageVars.WarningMessage += ": " + formErr.Error()
			}
			if isPageView(r) {
				observeScoped(r, "none", "upload.parse_error", "no_list")
			}
		}
		render(w, "upload.html", pageVars)
		return
	} else if in.fileErr == nil {
		defer in.file.Close()
	}

	logUploadInput(&pageVars, in, blMode, selected)

	// Reset the cookie for this preference
	if len(in.hashes) == 0 && cachedRemoteURL != in.remoteURL {
		setForeverCookie(w, r, "gdocURL", in.remoteURL)
		pageVars.RemoteLinkURL = in.remoteURL
	}

	saveUploadStores(w, r, &pageVars, blMode, selected)

	start := time.Now()

	uploadedData, uploadName, err := loadUploadEntries(r, b, p, in, modes.maxRows)
	if err != nil {
		if FeatureCounter != nil && isPageView(r) {
			observeScoped(r, uploadErrorScope(r, in), "upload.parse_error", "load_error")
		}
		pageVars.WarningMessage = err.Error()
		render(w, "upload.html", pageVars)
		return
	}

	warnUploadTruncated(&pageVars, in, modes, uploadedData)

	uploadedData = unpackUploadRows(&pageVars, r, b, uploadedData)

	uploadedData = docparse.MergeIdenticalEntries(uploadedData)

	// Whoever holds UploadPublish may serve the list as a store instead of
	// pricing it. The rows are the ones on the page, printings picked and
	// rows removed included, since the page posts them back the way the
	// exports do; the mode says which side of the book they go on. A
	// publisher need not also hold the Admin grant that reaching /admin
	// itself takes, so the confirmation is shown right here rather than by
	// redirecting there - the results below are computed the same as any
	// other upload, just with the message added on top.
	if st.publishStore {
		msg, err := publishUploadStore(r, b, blMode, uploadedData)
		if err != nil {
			pageVars.WarningMessage = "store not published: " + err.Error()
			render(w, "upload.html", pageVars)
			return
		}

		user := GetParamFromSig(sig, "UserEmail")
		LogPages["Upload"].Printf("%s by %q", msg, user)
		UserNotify("upload", user+" "+msg)
		// The confirmation says only what happened, not what happens next -
		// the request falls through into the normal pricing/optimizer run
		// below, the same as it would have without publishstore, so the
		// list gets priced against the stores same as always.
		pageVars.InfoMessage = msg + " The list is priced below as usual."
	}

	// Every export below is a list of cards to buy, sell or price, and an
	// opened product is none of those - it is where some of the cards came
	// from. The page keeps it, where it heads the section its contents fill;
	// a file would only have it sitting beside them, counted twice by anyone
	// adding the column up.
	if modes.download || modes.estimate || modes.deckbox || modes.tcgpCSV {
		uploadedData = withoutOpenedProducts(uploadedData)
	}

	// Allow estimating on a separate page
	if modes.estimate {
		err := redirectToCardConduit(w, r, b, uploadedData, st.multiplier, st.maxQty)
		if err != nil {
			UserNotify("upload", err.Error())
			pageVars.InfoMessage = "Unable to process your list to CardConduit right now"
			render(w, "upload.html", pageVars)
			return
		}
		observeScoped(r, uploadExportScope(r.FormValue("csvscope")), "upload.export", "estimate")
		return
	}
	if modes.deckbox && canBuylist {
		err := writeDeckboxCSV(w, b, uploadedData)
		if err != nil {
			UserNotify("upload", err.Error())
			pageVars.InfoMessage = "Unable to download CSV right now"
			render(w, "upload.html", pageVars)
			return
		}
		observeScoped(r, uploadExportScope(r.FormValue("csvscope")), "upload.export", "deckbox")
		return
	}
	if modes.tcgpCSV && canBuylist {
		err := writeTCGplayerCSV(w, b, p, uploadedData, st.multiplier, st.maxQty)
		if err != nil {
			UserNotify("upload", err.Error())
			pageVars.InfoMessage = "Unable to download CSV right now"
			render(w, "upload.html", pageVars)
			return
		}
		observeScoped(r, uploadExportScope(r.FormValue("csvscope")), "upload.export", "tcgplayer_csv")
		return
	}

	ids := splitUploadIDs(b, uploadedData, st)
	log.Printf("Card IDs: %d, Sealed product IDs: %d", len(ids.cardIDs), len(ids.sealedProductIDs))

	prices := fetchUploadPrices(r, b, p, blMode, st, selected, ids)

	// Allow downloading data as CSV: a shared list's to any reader, priced
	// with their own stores as the page shows it
	if modes.download && (canBuylist || shared != nil) {
		err := writePricesCSV(w, r, b, p, st, selected, ids, prices, uploadedData)
		if err != nil {
			UserNotify("upload", err.Error())
			pageVars.InfoMessage = "Unable to download CSV right now"
			render(w, "upload.html", pageVars)
			return
		}
		observeScoped(r, uploadExportScope(r.FormValue("csvscope")), "upload.export", "download")
		return
	}

	indexes := fetchUploadIndexes(b, p, blMode, st, selected, ids, prices)

	fillUploadKeys(&pageVars.UploadVars, blMode, selected, ids, prices, indexes)

	fillUploadEntries(&pageVars.UploadVars, r, b, in, uploadName, uploadedData)

	pageVars.Metadata = uploadMetadata(b, p, st, uploadedData)
	sales, _ := velocityFor(r)
	pageVars.Metadata.fillSales(sales, pageVars.Currency)
	pageVars.SortKeys = uploadSortKeys(b, p, uploadedData)

	rows := priceUploadRows(b, blMode, st, prices, indexes, ds.bulk, uploadedData)
	fillUploadTotals(&pageVars, in, st, rows)

	fillUploadResults(&pageVars.UploadVars, b, p, ds.editions.ReprintParents, st, ids, prices, rows, uploadedData)
	// Not bought rows and bulk ones may offer the alert link
	if len(pageVars.NotBought) > 0 || slices.ContainsFunc(pageVars.FilteredOut, func(e LeftoverEntry) bool { return e.Bulk.Link != "" }) {
		pageVars.AlertChannelList = readerAlertChannels(s, r)
		pageVars.CanAlerts = pageVars.AlertChannelList != ""
	}

	// Logs
	logUpload(sig, pageVars.UploadQuery, blMode, ids, start)

	if FeatureCounter != nil && isPageView(r) {
		run := readUploadRun(r, in, blMode, st, selected, len(uploadedData), ids, prices, time.Since(start))
		observeFacts(r, p, uploadFacts(run))
	}

	// Touchdown!
	render(w, "upload.html", pageVars)
}

// canUploadBuylist reports whether Upload prices on buylist for sig's
// reader; everyone else gets retail whatever mode asks.
func canUploadBuylist(sig string) bool {
	if DevMode && !SigCheck {
		return true
	}
	can, _ := strconv.ParseBool(GetParamFromSig(sig, "UploadBuylistEnabled"))
	return can
}

// errTagWithoutCards is serveUploadTag's error for a store's tag posted with
// no cards.
var errTagWithoutCards = errors.New("tag without cards")

// serveUploadTag answers a transfer from the results, which posts a store's
// tag, with that store's CSV or with SCG's mass entry. It reports whether
// hashTag names such a store, and the error the answer failed with.
func serveUploadTag(w http.ResponseWriter, r *http.Request, b *matcher.Backend, p *prices, hashTag string) (bool, error) {
	switch hashTag {
	case "CK", "SCG", "SCGRetail", "TCG":
	default:
		return false, nil
	}
	hashes := r.Form[hashTag+"hashes"]
	hashesQtys := r.Form[hashTag+"hashesQtys"]
	hashesCond := r.Form[hashTag+"hashesCond"]
	currentIDs(b, hashes)
	if hashes == nil {
		return true, errTagWithoutCards
	}
	if hashTag == "SCGRetail" {
		return true, redirectToSCGMassEntry(w, r, b, p, hashes, hashesQtys, hashesCond)
	}
	var loaded []float64
	for _, value := range r.Form[hashTag+"hashesPrice"] {
		// One that does not parse counts as no price
		price, _ := strconv.ParseFloat(value, 64)
		loaded = append(loaded, price)
	}
	return true, writeTagCSV(w, b, p, hashTag, hashes, hashesQtys, hashesCond, loaded)
}

// fillUploadStoreKeys fills the store lists the page offers and ticks.
func fillUploadStoreKeys(pageVars *PageVars, p *prices, selected uploadStores) {
	// Set the store names for the <select> box, and the ones it ticks
	pageVars.SellerKeys = selected.singlesSellers
	pageVars.VendorKeys = selected.singlesVendors
	pageVars.SealedSellerKeys = selected.sealedSellers
	pageVars.SealedVendorKeys = selected.sealedVendors
	pageVars.EnabledSellers = selected.tickedSellers
	pageVars.EnabledVendors = selected.tickedVendors
	pageVars.EnabledSealedSellers = selected.tickedSealedSellers
	pageVars.EnabledSealedVendors = selected.tickedSealedVendors
	pageVars.IndexAllKeys = UploadIndexKeysPublic
	pageVars.SealedIndexAllKeys = selected.sealedIndexes
	pageVars.StoreNames = p.storeNames()
	pageVars.EnabledIndexes = selected.enabledIndexKeys
	pageVars.EnabledSealedIndexes = selected.enabledSealedIndexKeys
}

// logUploadInput logs where the list came from and the stores it runs on,
// and keeps the posted hashes for the page.
func logUploadInput(pageVars *PageVars, in uploadInput, blMode bool, selected uploadStores) {
	if len(in.hashes) != 0 {
		log.Printf("Loading from POST %d cards", len(in.hashes))
		pageVars.CardHashes = in.hashes
	} else if in.textArea != "" {
		log.Printf("Loading freeform text area (%d bytes)", len(in.textArea))
	} else if in.remoteURL != "" {
		log.Printf("Loading spreadsheet: %+v", in.remoteURL)
	} else {
		log.Printf("Uploaded File: %+v", in.handler.Filename)
		log.Printf("File Size: %+v bytes", in.handler.Size)
		log.Printf("MIME Header: %+v", in.handler.Header)
	}
	log.Printf("Buylist mode: %+v", blMode)
	log.Printf("Enabled stores: %+v", selected.enabledStores)
	if blMode {
		log.Printf("Sealed vendors: %+v", selected.sealedVendors)
	} else {
		log.Printf("Sealed sellers: %+v", selected.sealedSellers)
	}
}

// saveUploadStores saves the stores the upload ran with to the reader's
// cookies, and ticks them on the page.
func saveUploadStores(w http.ResponseWriter, r *http.Request, pageVars *PageVars, blMode bool, selected uploadStores) {
	// Save user preferred stores in cookies and make sure the page is updated with those.
	// A list comes out empty either because the reader cleared it, which the
	// page saved already, or because every store its cookie named has gone.
	if blMode {
		setForeverCookie(w, r, "enabledVendors", storeListCookie(selected.enabledStores, readCookie(r, "enabledVendors") == noStores))
		setForeverCookie(w, r, "enabledSealedVendors", storeListCookie(selected.enabledSealedStores, readCookie(r, "enabledSealedVendors") == noStores))
		pageVars.EnabledVendors = selected.enabledStores
		pageVars.EnabledSealedVendors = selected.enabledSealedStores
	} else {
		setForeverCookie(w, r, "enabledSellers", storeListCookie(selected.enabledStores, readCookie(r, "enabledSellers") == noStores))
		setForeverCookie(w, r, "enabledSealedSellers", storeListCookie(selected.enabledSealedStores, readCookie(r, "enabledSealedSellers") == noStores))
		pageVars.EnabledSellers = selected.enabledStores
		pageVars.EnabledSealedSellers = selected.enabledSealedStores
	}
}

// warnUploadTruncated warns when the input was cut at a row cap. It runs
// before the rows are merged, which can shrink the count back under the
// cap. The hash paths say when they cut; the loaders all stop at maxRows.
func warnUploadTruncated(pageVars *PageVars, in uploadInput, modes uploadModes, uploadedData []UploadEntry) {
	if in.rowsCap > 0 {
		pageVars.WarningMessage = fmt.Sprintf("Input truncated to the first %d entries", in.rowsCap)
	} else if len(in.hashes) == 0 && len(uploadedData) >= modes.maxRows {
		pageVars.WarningMessage = fmt.Sprintf("Input truncated to the first %d entries", modes.maxRows)
	}
}

// unpackUploadRows opens the list's sealed products when the reader asks:
// the results say what a list of products is worth, and this what the cards
// inside amount to. It runs before the rows are merged, so a card that turns
// up twice, loose and inside a box, adds up like any other repeated row.
func unpackUploadRows(pageVars *PageVars, r *http.Request, b *matcher.Backend, uploadedData []UploadEntry) []UploadEntry {
	if r.FormValue("unpack") == "true" {
		var cut bool
		uploadedData, cut = unpackSealed(b, uploadedData)
		if cut && pageVars.WarningMessage == "" {
			pageVars.WarningMessage = fmt.Sprintf("Products opened up to the first %d entries", maxPackedRows)
		}
	}
	return uploadedData
}

// fillUploadTotals fills the results' totals and the tab title they name.
func fillUploadTotals(pageVars *PageVars, in uploadInput, st uploadSettings, rows uploadRows) {
	pageVars.TotalEntries = rows.totalEntries
	pageVars.TotalQuantity = rows.totalQuantity
	pageVars.SinglesQuantity = rows.singlesQuantity
	pageVars.SealedQuantity = rows.sealedQuantity
	isFile := in.handler != nil && in.handler.Filename == pageVars.UploadQuery
	pageVars.Title = uploadTabLabel(pageVars.UploadQuery, isFile, rows.totalQuantity) + " - " + pageVars.Title

	// Avoid printing the credit conversion if the price source is already in store credit
	if rows.anyCounted {
		pageVars.CanFilterByPrice = st.priceSource == ""
	}
}

// logUpload logs the upload and tells the channel of it: who, how many
// cards, on which side, and how long it took.
func logUpload(sig, query string, blMode bool, ids uploadIDs, start time.Time) {
	user := GetParamFromSig(sig, "UserEmail")
	msgMode := "retail"
	if blMode {
		msgMode = "buylist"
	}
	msg := fmt.Sprintf("%s uploaded %d %s entries from %s, took %v", user, len(ids.cardIDs), msgMode, query, time.Since(start))
	UserNotify("upload", msg)
	LogPages["Upload"].Println(msg)
}

// fillUploadKeys sets the stores and indexes the results have columns for,
// for singles and for sealed products.
func fillUploadKeys(pageVars *UploadVars, blMode bool, selected uploadStores, ids uploadIDs, prices uploadPrices, indexes uploadIndexes) {
	// Set card and sealed keys separately — the template picks per entry,
	// with the same store/index deduplication applied above for sealed
	for _, key := range selected.enabledIndexKeys {
		if !blMode && slices.Contains(prices.enabledStores, key) {
			continue
		}
		pageVars.IndexKeys = append(pageVars.IndexKeys, key)
	}
	pageVars.ScraperKeys = prices.enabledStores
	pageVars.CustomTips = prices.customTips
	if len(ids.sealedProductIDs) > 0 {
		pageVars.SealedIndexKeys = indexes.sealedKeys
		pageVars.SealedScraperKeys = prices.enabledSealedStores
	}

	if !pageVars.CanChangeStores {
		return
	}
	offered, offeredSealed := selected.singlesSellers, selected.sealedSellers
	if blMode {
		offered, offeredSealed = selected.singlesVendors, selected.sealedVendors
	}
	if len(ids.cardIDs) > 0 {
		pageVars.OptAddStores = leaveOut(offered, selected.enabledStores)
	}
	if !slices.Equal(selected.enabledStores, keepInOrder(offered, selected.enabledStores)) {
		pageVars.StoreOrder = selected.enabledStores
	}
	if !slices.Equal(selected.enabledSealedStores, keepInOrder(offeredSealed, selected.enabledSealedStores)) {
		pageVars.SealedStoreOrder = selected.enabledSealedStores
	}
	if len(ids.sealedProductIDs) > 0 {
		pageVars.OptAddSealedStores = leaveOut(offeredSealed, selected.enabledSealedStores)
	}
}

// fillUploadEntries puts the rows on the page, with the line naming where they
// came from, and counts the products left to open and those already opened.
func fillUploadEntries(pageVars *UploadVars, r *http.Request, b *matcher.Backend, in uploadInput, uploadName string, uploadedData []UploadEntry) {
	// Orders implies priority of argument search
	// Read here rather than passed dereferenced: a paste reaches this line
	// with no file behind it at all.
	var uploadFilename string
	if in.handler != nil {
		uploadFilename = in.handler.Filename
	}
	pageVars.UploadQuery, pageVars.UploadSourceURL = uploadQuery(
		in.shared, in.hashes, in.textArea, r.FormValue("uploadSource"), in.remoteURL, uploadName, uploadFilename,
	)
	pageVars.UploadEntries = uploadedData

	// Offer to open the sealed rows only when there are any left to open, and
	// say so when this list is already the contents of some.
	pageVars.UnpackSealed = unpackableSealed(b, uploadedData)
	for i := range uploadedData {
		if uploadedData[i].Unpacked {
			pageVars.UnpackedFrom++
		}
	}
}

// uploadTabLabel names a list in the browser tab, so two uploads open side
// by side can be told apart: the list's own name where it has one, and how
// many cards it holds where it does not.
func uploadTabLabel(query string, isFile bool, quantity int) string {
	switch query {
	case "", "hashes", "pasted text", "a shared list", "remote URL":
		return plural(quantity, "card")
	}
	name := query
	if isFile && path.Ext(name) != name {
		name = strings.TrimSuffix(name, path.Ext(name))
	}
	const maxRunes = 24
	if runes := []rune(name); len(runes) > maxRunes {
		name = string(runes[:maxRunes-1]) + "…"
	}
	return name
}

// uploadMetadata reads what the page shows of every matched card, and of the
// other printings the printing picker offers for it.
func uploadMetadata(b *matcher.Backend, p *prices, st uploadSettings, uploadedData []UploadEntry) cardMetadata {
	metadata := cardMetadata{}

	// Load up image links
	for _, data := range uploadedData {
		if data.MismatchError != nil {
			continue
		}

		metadata.add(b, p, data.CardID, st.preferFlavor)

		// Load metadata for alternative printings (used by pick-printing picker)
		for _, alias := range data.PossibleAliases {
			metadata.add(b, p, alias, st.preferFlavor)
		}
	}

	return metadata
}

// uploadSortKeys is every matched card's tie-breaker keys, by id. A sealed
// product's TCGplayer Low is its price at TCGSealed, TCGLow being singles only.
func uploadSortKeys(b *matcher.Backend, p *prices, uploadedData []UploadEntry) map[string]uploadsort.Keys {
	singles, _ := p.sellerInventory("TCGLow")
	sealed, _ := p.sellerInventory("TCGSealed")
	keys := map[string]uploadsort.Keys{}
	for _, data := range uploadedData {
		if data.MismatchError != nil {
			continue
		}
		key := uploadsort.For(b, data.CardID)
		entries := singles[data.CardID]
		if len(entries) == 0 {
			entries = sealed[data.CardID]
		}
		if len(entries) > 0 && entries[0].Price > 0 {
			key.TCGLow = strconv.FormatFloat(entries[0].Price, 'f', 2, 64)
		}
		keys[data.CardID] = key
	}
	return keys
}

// fillCarts gives each split its cart button and each row the stores it can
// be moved to, among stores, the page's stores in their order, filtered out
// and not bought rows included.
func (v *UploadVars) fillCarts(p *prices, stores []string) {
	v.CartLoads = map[string]cartLoad{}
	for key, entries := range v.Optimized {
		v.CartLoads[key] = cartLoadFor(p, key, v.IsBuylist, entries)
		for i := range entries {
			offerKey := entries[i].CardID + string(entries[i].Condition)
			entries[i].MoveTo = moveOptions(stores, key, v.ResultPrices[offerKey], v.IsBuylist)
			entries[i].MoveNoLoss = !entries[i].PastLimit && moveNoLoss(stores, key, v.ResultPrices[offerKey], v.IsBuylist)
		}
	}
	for _, leftovers := range [][]LeftoverEntry{v.FilteredOut, v.NotBought} {
		for i := range leftovers {
			offerKey := leftovers[i].CardID + string(leftovers[i].Condition)
			leftovers[i].MoveTo = moveOptions(stores, "", v.ResultPrices[offerKey], v.IsBuylist)
		}
	}
}

// moveNoLoss reports whether a store other than from offers in prices at
// least what from does, in cents, in the page's direction.
func moveNoLoss(stores []string, from string, prices map[string]float64, blMode bool) bool {
	own := math.Round(prices[from] * 100)
	for _, store := range stores {
		offer := math.Round(prices[store] * 100)
		if store == from || offer <= 0 {
			continue
		}
		if blMode && offer >= own || !blMode && offer <= own {
			return true
		}
	}
	return false
}

// moveOptions lists the stores other than from that offer in prices, best
// first in the page's direction and in their order on a tie, as
// "store:offer" pairs joined by commas.
func moveOptions(stores []string, from string, prices map[string]float64, blMode bool) string {
	var picks []string
	for _, store := range stores {
		if store != from && prices[store] > 0 && !slices.Contains(picks, store) {
			picks = append(picks, store)
		}
	}
	slices.SortStableFunc(picks, func(a, b string) int {
		c := cmp.Compare(prices[a], prices[b])
		if blMode {
			return -c
		}
		return c
	})
	pairs := make([]string, len(picks))
	for i, store := range picks {
		pairs[i] = store + ":" + strconv.FormatFloat(prices[store], 'f', 2, 64)
	}
	return strings.Join(pairs, ",")
}

// fillUploadResults sorts the rows and the optimizer's picks, and lays them
// out on the page: the tabs, the opened products' sections, the totals row
// and the optimizer's sections.
func fillUploadResults(pageVars *UploadVars, b *matcher.Backend, p *prices, reprintParents map[string]string, st uploadSettings, ids uploadIDs, prices uploadPrices, rows uploadRows, uploadedData []UploadEntry) {
	sortResults(b, reprintParents, uploadedData, rows.optimizedResults, st.sorting)
	if st.sorting == "storeorder" && pageVars.IsBuylist {
		sortStoreOrder(b, p, rows.optimizedResults)
	}
	numberSortTies(uploadedData, rows.optimizedResults, st.sorting)

	// Split sorted entries into singles, sealed, and not-found for the tabbed view
	singlesEntries, sealedEntries, notFoundEntries := docparse.PartitionEntries(uploadedData, ids.sealedProductIDs)
	pageVars.SinglesEntries = singlesEntries
	pageVars.SealedEntries = sealedEntries
	pageVars.NotFoundEntries = notFoundEntries
	pageVars.SinglesHighest = rows.singlesHighest
	pageVars.SealedHighest = rows.sealedHighest

	// An unpacked list is read a box at a time rather than by category: the
	// products are all opened ones, and the cards are all their contents.
	pageVars.UnpackedSections = buildUnpackedSections(uploadedData, rows.tallies)

	pageVars.DefaultResultView, pageVars.ShowResultTabs, pageVars.ShowAllTab = resultView(
		len(pageVars.UnpackedSections),
		len(singlesEntries) > 0, len(sealedEntries) > 0, len(notFoundEntries) > 0)

	pageVars.MissingCounts = rows.missingCounts
	pageVars.MissingPrices = rows.missingPrices
	pageVars.ResultPrices = rows.resultPrices

	// For the totals row: show all enabled card stores (even with "-"),
	// but only include sealed stores that actually returned prices.
	activeTotalStores := append([]string{}, prices.enabledStores...)
	for _, key := range prices.enabledSealedStores {
		if pageVars.TotalEntries[key] != 0 {
			activeTotalStores = append(activeTotalStores, key)
		}
	}
	pageVars.AllScraperKeys = activeTotalStores

	// When prices are ignored, the loaded price IS the alternate source, so
	// it can be linked directly; otherwise it's the user's uploaded price
	// and only a separate symbol should link out to the alternate source.
	pageVars.IgnorePrices = st.skipPrices
	pageVars.NotBought = rows.notBought.rows
	pageVars.FilteredOut = rows.filteredOut.rows

	// Assign the resulting optimized data to the page variables
	if len(rows.optimizedResults) > 0 {
		pageVars.Optimized = rows.optimizedResults
		// Only the stores that render a results section, in display order,
		// so that the template can link each section to the previous/next one
		for _, key := range activeTotalStores {
			if len(rows.optimizedResults[key]) > 0 {
				pageVars.OptimizedKeys = append(pageVars.OptimizedKeys, key)
			}
		}
		pageVars.OptimizedTotals = rows.optimizedTotals
		pageVars.OptimizedQuantities = rows.optimizedQtys
		pageVars.HighestTotal = rows.highestTotal
	}
	pageVars.fillCarts(p, slices.Concat(prices.enabledStores, prices.enabledSealedStores))
}

// uploadRows are what pricing an upload's rows adds up to: each row's price at
// every store and index, each store's total and the rows it lacks, the
// optimizer's picks and totals, the buylist rows in no store's list, the
// quantities, and the same tallies per opened product. anyCounted says
// whether any row counted, matched and not an opened product.
type uploadRows struct {
	resultPrices     map[string]map[string]float64
	totalEntries     map[string]float64
	missingCounts    map[string]int
	missingPrices    map[string]float64
	optimizedResults map[string][]OptimizedUploadEntry
	optimizedAt      map[optimizedKey]int
	openedCounted    map[optimizedKey]int
	openedListed     map[string]int
	optimizedTotals  map[string]float64
	optimizedQtys    map[string]int
	offersFilled     map[filledOffer]int
	notBought        leftovers
	filteredOut      leftovers
	highestTotal     float64
	singlesHighest   float64
	sealedHighest    float64
	totalQuantity    int
	singlesQuantity  int
	sealedQuantity   int
	tallies          map[string]*unpackedTally
	anyCounted       bool
}

// optimizedKey names a card in a store's optimizer list: the store, and the
// key the card's prices are filed under, its condition included.
type optimizedKey struct {
	store    string
	priceKey string
}

// filledOffer names a buylist's offer for a card, which its conditions share
// where they state one id and limit, as js/load-lists.js tells them apart.
type filledOffer struct {
	store, cardID, offerID string
	limit                  int
}

// priceUploadRows prices each matched row at the stores and indexes fetched,
// adds up the totals, and picks the best stores for the optimizer. On a
// buylist, a row the bulk shelf pays more for than any store goes to
// Filtered out at the bulk rate.
func priceUploadRows(b *matcher.Backend, blMode bool, st uploadSettings, prices uploadPrices, indexes uploadIndexes, bulk *bulkrates.Rates, uploadedData []UploadEntry) uploadRows {
	rows := uploadRows{
		resultPrices:     map[string]map[string]float64{},
		totalEntries:     map[string]float64{},
		missingCounts:    map[string]int{},
		missingPrices:    map[string]float64{},
		optimizedResults: map[string][]OptimizedUploadEntry{},
		optimizedAt:      map[optimizedKey]int{},
		openedCounted:    map[optimizedKey]int{},
		openedListed:     map[string]int{},
		optimizedTotals:  map[string]float64{},
		optimizedQtys:    map[string]int{},
		offersFilled:     map[filledOffer]int{},
		tallies:          map[string]*unpackedTally{},
	}

	var priced []pricedRow
	shares := uploadtie.Shares{}
	capped := map[string]int{}
	for i := range uploadedData {
		// Skip unmatched cards
		if uploadedData[i].MismatchError != nil {
			continue
		}

		row := newUploadRow(b, st, &uploadedData[i])
		// A card's lines at different prices share its cap; opened copies
		// are capped as the optimizer lists them
		if row.counts && row.UnpackedFrom == "" {
			row.qty = capShared(capped, row.priceKey, row.qty, st.maxQty)
		}
		rows.tallyIndexes(row, st, indexes)
		if row.counts {
			rows.tallyQuantity(row)
		}

		offers := rows.tallyOffers(row, blMode, st, prices, indexes)
		rows.tallyMissing(row, prices, indexes)
		open := lessStores(offers, optExcluded(st.excluded, row))
		priced = append(priced, pricedRow{row, offers, open})
		// A row moved to Not bought goes to no store, so it tips no tie
		if row.counts && !(blMode && optMove(st.moves, row) == notBoughtMove) {
			shares.Add(open, blMode)
		}
	}

	// A tie may go to the store with the most of the list, which is known
	// only once every row is priced
	tie := uploadTiebreak(blMode, st, prices, shares)
	for _, pr := range priced {
		row, offers := pr.row, pr.offers
		bestStores := bestOffers(pr.open, blMode, st.percMargin, tie)

		// What the box is worth whole, which is the number its section is read
		// against. The cards it became are the optimizer's business; it is not.
		if !row.counts {
			if len(bestStores) > 0 {
				rows.tallyFor(row.CardID).ProductPrice = offers[bestStores[0]]
			}
			continue
		}
		// Its card's earlier lines took every copy the cap allows
		if row.qty == 0 {
			continue
		}

		// A row the reader moved goes to their store alone, while that
		// store still offers for it, even one they excluded, or to Not
		// bought, which a buylist has
		moved := optMove(st.moves, row)
		if offers[moved] > 0 {
			bestStores = []string{moved}
		}
		movedOut := blMode && moved == notBoughtMove
		if movedOut {
			bestStores = nil
		}

		// Copies past a buylist's limit go on, as a row of their own, to the
		// best of the stores with room for them
		row.lineQty = row.qty
		open := pr.open
		for {
			// The bulk shelf takes the row from the stores when it pays more
			tier, bulkTakes := bulkOffer(bulk, blMode, st, row, rows.resultPrices[row.priceKey], bestStores, movedOut || offers[moved] > 0)
			if bulkTakes {
				bestStores = nil
			}

			row.qty = rows.optimizeRow(row, bestStores, st, prices, indexes)
			if !blMode || row.qty == 0 {
				break
			}
			full := rows.fullStores(row, bestStores, prices)
			if len(full) > 0 {
				row.pastLimit = true
				open = lessStores(open, full)
				bestStores = bestOffers(open, blMode, st.percMargin, tie)
				continue
			}

			// Copies past the cap are in no list, this one included
			if row.UnpackedFrom != "" {
				row.qty = rows.openedFits(row, st.maxQty)
				if row.qty == 0 {
					break
				}
			}

			e := LeftoverEntry{CardID: row.CardID, Condition: row.conds, Quantity: row.qty, Loaded: rowComparePrice(row, st, indexes), CompareSource: st.altPriceSource, Moved: movedOut, Excluded: strings.Join(optExcluded(st.excluded, row), ","), LoadedPrice: row.OriginalPrice, LoadedIsMarket: row.PriceIsMarket, LoadedCondition: cmp.Or(row.OriginalCondition, row.IgnoredCondition), Notes: row.Notes}
			if row.UnpackedFrom == "" {
				e.LineQty = row.lineQty
			}
			if len(bestStores) == 0 && !bulkTakes {
				rows.notBought.add(row, e)
				break
			}
			if bulkTakes {
				e.Bulk = tier
				e.Price = tier.Each()
			} else {
				e.Store = bestStores[0]
				e.Price = rows.resultPrices[row.priceKey][e.Store]
			}
			if e.Loaded != 0 {
				e.Spread = e.Price / e.Loaded * 100
			}
			rows.filteredOut.add(row, e)
			break
		}
		rows.anyCounted = true
	}

	return rows
}

// bulkOffer is the bulk shelf's tier for a buylist row, in the reader's
// price source, when it pays more a copy than the best store on the page,
// at prices, unless the reader placed the row; a store keeps a tie.
func bulkOffer(bulk *bulkrates.Rates, blMode bool, st uploadSettings, row uploadRow, prices map[string]float64, bestStores []string, placed bool) (bulkrates.Tier, bool) {
	if !blMode || placed || row.co == nil {
		return bulkrates.Tier{}, false
	}
	tier, takes := bulk.Offer(row.co)
	tier = tier.Times(bulkRate(st))
	// A rate the price source zeroes, as a store with no market credit, pays
	// nothing
	if !takes || tier.Each() == 0 || (len(bestStores) > 0 && prices[bestStores[0]] >= tier.Each()) {
		return bulkrates.Tier{}, false
	}
	return tier, true
}

// bulkRate is what the reader's price source makes of a dollar of the bulk
// shelf's cash, as tallyOffers does of a store's.
func bulkRate(st uploadSettings) float64 {
	switch st.priceSource {
	case "credit":
		return bulkrates.CreditRate
	case "marketCredit":
		return bulkrates.CreditRate * Config().BuylistMarketCredit[bulkrates.Store]
	}
	return 1
}

// pricedRow is a matched row, its offers by store, and those the optimizer
// picks its best from, less the stores the reader excluded.
type pricedRow struct {
	row    uploadRow
	offers map[string]float64
	open   map[string]float64
}

// lessStores is offers less stores, offers itself when there are none.
func lessStores(offers map[string]float64, stores []string) map[string]float64 {
	if len(stores) == 0 {
		return offers
	}
	open := maps.Clone(offers)
	for _, store := range stores {
		delete(open, store)
	}
	return open
}

// uploadTiebreak is the tiebreak the settings pick. Credit is a buylist's
// alone, so at retail the credit rules compare shorthands.
func uploadTiebreak(blMode bool, st uploadSettings, prices uploadPrices, shares uploadtie.Shares) uploadtie.Breaker {
	switch st.tiebreak {
	case uploadtie.Credit, uploadtie.MarketCredit:
		if !blMode {
			return uploadtie.Breaker{}
		}
		rates := map[string]uploadtie.Rates{}
		for store, credit := range prices.credits {
			rates[store] = uploadtie.Rates{Credit: credit, Market: Config().BuylistMarketCredit[store]}
			// The custom buylist pays what the reader set, in credit as in cash
			if store == customStore || store == customSealedStore {
				rates[store] = uploadtie.Rates{Credit: 1, Market: 1}
			}
		}
		return uploadtie.ByCredit(st.tiebreak, st.priceSource, rates)
	case uploadtie.Consolidate:
		return uploadtie.ByShare(shares)
	case uploadtie.Custom:
		// The custom buylist the reader picks answers for sealed rows too
		order := st.tieOrder
		at := slices.Index(order, customStore)
		if at >= 0 {
			order = slices.Insert(slices.Clone(order), at+1, customSealedStore)
		}
		return uploadtie.ByOrder(order)
	}
	return uploadtie.Breaker{}
}

// LeftoverEntry is an upload row in no store's list: the price it is
// compared against, and when a store buys it, the best offer a copy, its
// store and its spread.
type LeftoverEntry struct {
	CardID        string
	Condition     mtgban.Condition
	Quantity      int
	Loaded        float64
	CompareSource string
	Store         string
	Price         float64
	Spread        float64
	// MoveTo is the stores that offer for the row, as OptimizedUploadEntry's
	MoveTo string
	// Moved is whether the reader moved the row to Not bought
	Moved bool
	// LineQty is the loaded line's copies, as OptimizedUploadEntry's
	LineQty int
	// Excluded is the stores the reader kept the row from, as
	// OptimizedUploadEntry's
	Excluded string
	// LoadedPrice is the row's own price, which names its line in a move,
	// and with LoadedCondition what a share sends, as OptimizedUploadEntry's
	LoadedPrice     float64
	LoadedIsMarket  bool
	LoadedCondition mtgban.Condition
	// Bulk is the bulk shelf's row that takes it, when it pays more than
	// every store
	Bulk bulkrates.Tier
	// Notes is the row's, for the link back to its offer
	Notes string
}

// leftovers lists upload rows in no store's list, copies of a card opened
// from different products as one line, as a store's list takes them.
type leftovers struct {
	rows []LeftoverEntry
	at   map[string]int
}

func (l *leftovers) add(row uploadRow, e LeftoverEntry) {
	opened := row.UnpackedFrom != ""
	at, seen := l.at[row.priceKey]
	if opened && seen {
		l.rows[at].Quantity += row.qty
		if l.rows[at].Notes != row.Notes {
			l.rows[at].Notes = ""
		}
		return
	}
	if opened {
		if l.at == nil {
			l.at = map[string]int{}
		}
		l.at[row.priceKey] = len(l.rows)
	}
	l.rows = append(l.rows, e)
}

// openedFits is how many of an opened row's copies are within the cap its card
// shares across products.
func (rows *uploadRows) openedFits(row uploadRow, maxQty int) int {
	listed := rows.openedListed[row.priceKey]
	return adjustQty(listed+row.qty, 1, maxQty) - listed
}

// fullStores are the stores whose buylist has no room left for the row's card.
func (rows *uploadRows) fullStores(row uploadRow, stores []string, prices uploadPrices) []string {
	var full []string
	for _, store := range stores {
		limit, offerID := prices.buyLimit(store, row.CardID, row.conds)
		if limit > 0 && rows.offersFilled[filledOffer{store, row.CardID, offerID, limit}] >= limit {
			full = append(full, store)
		}
	}
	return full
}

// optimizeRow files the row under each of its best stores that the
// optimizer's filters keep, as many copies as the store's buylist has room
// for, with its spread and profitability against the comparison price, adds
// the best offer for each copy to the highest totals, and returns the copies
// no store took. A row the reader moved lists whole at their store, and the
// totals leave out what is past its limit.
func (rows *uploadRows) optimizeRow(row uploadRow, bestStores []string, st uploadSettings, prices uploadPrices, indexes uploadIndexes) int {
	comparePrice := rowComparePrice(row, st, indexes)
	opened := row.UnpackedFrom != ""
	// Copies of a card opened from different products are capped as one
	// card's: fits is how many of the row's are within the cap
	fits := row.qty
	if opened {
		fits = rows.openedFits(row, st.maxQty)
	}
	left, leftFits := row.qty, fits
	for _, bestStore := range bestStores {
		// Load the single item priceprice
		price := rows.resultPrices[row.priceKey][bestStore]

		// Skip if needed, unless the reader put the row here
		moved := optMove(st.moves, row) == bestStore
		if !moved && st.skipLowValueAbs && price < st.minLowVal {
			continue
		}
		if !moved && st.skipHighValueAbs && st.maxHighVal != 0 && price >= st.maxHighVal {
			continue
		}

		var factor float64
		// Compute spread (and skip if needed)
		if comparePrice != 0 {
			factor = price / comparePrice * 100

			if !moved && st.skipLowValue && factor < st.percSpread {
				continue
			}
			if !moved && st.skipHighValue && st.percSpreadMax != 0 && factor >= st.percSpreadMax {
				continue
			}
		}

		limit, offerID := prices.buyLimit(bestStore, row.CardID, row.conds)
		offer := filledOffer{bestStore, row.CardID, offerID, limit}
		taken := row.qty
		if limit > 0 {
			taken = min(taken, limit-rows.offersFilled[offer])
		}
		if taken <= 0 && !moved {
			continue
		}
		sold := min(taken, fits)
		listed := sold
		if moved {
			listed = fits
		}
		if limit > 0 {
			rows.offersFilled[offer] += sold
		}

		// Opened copies are one row here, as a store's list takes them; the
		// sections keep them apart. They carry no price of their own, so they
		// all compare alike; an uploaded row is judged on its own and stays
		// its own.
		key := optimizedKey{bestStore, row.priceKey}
		at, seen := rows.optimizedAt[key]
		if opened && seen {
			entry := &rows.optimizedResults[bestStore][at]
			entry.Quantity += listed
			entry.Profitability = mtgban.Profitability(entry.BestPrice, entry.Price, entry.Quantity, 0)
			if entry.Notes != row.Notes {
				entry.Notes = ""
			}
		} else if listed > 0 {
			// Break down by store
			lineQty := row.lineQty
			if opened {
				rows.optimizedAt[key] = len(rows.optimizedResults[bestStore])
				lineQty = 0
			}
			rows.optimizedResults[bestStore] = append(rows.optimizedResults[bestStore], OptimizedUploadEntry{
				CardID:          row.CardID,
				Condition:       row.conds,
				Price:           comparePrice,
				LoadedPrice:     row.OriginalPrice,
				LoadedIsMarket:  row.PriceIsMarket,
				LoadedCondition: cmp.Or(row.OriginalCondition, row.IgnoredCondition),
				CompareSource:   st.altPriceSource,
				Moved:           moved,
				Excluded:        strings.Join(optExcluded(st.excluded, row), ","),
				Spread:          factor,
				BestPrice:       price,
				Quantity:        listed,
				LineQty:         lineQty,
				PastLimit:       row.pastLimit,
				BuyLimit:        limit,
				OfferID:         offerID,
				VisualPrice:     comparePrice * st.visualPerc / 100.0,
				Profitability:   mtgban.Profitability(price, comparePrice, listed, 0),
				Notes:           row.Notes,
			})
		}

		// Save totals
		rows.optimizedTotals[bestStore] += price * float64(sold)
		rows.optimizedQtys[bestStore] += sold
		// Each copy counts once, at the first store that kept it, which a
		// high-value filter may have moved off the best. Its product's
		// section is read a box at a time, so it counts past the cap.
		best := price * float64(min(sold, leftFits))
		rows.highestTotal += best
		if row.isSealed {
			rows.sealedHighest += best
		} else {
			rows.singlesHighest += best
		}
		if opened {
			rows.tallyFor(row.UnpackedFrom).Highest += price * float64(min(taken, left))
		}
		left -= min(taken, left)
		leftFits -= min(sold, leftFits)
		if moved {
			left = 0
		}
	}
	if opened {
		rows.openedListed[row.priceKey] += fits - leftFits
	}
	return left
}

// rowComparePrice is the price a row's offers are compared against, either
// the loaded one or one of the alternatives.
func rowComparePrice(row uploadRow, st uploadSettings, indexes uploadIndexes) float64 {
	if !st.skipPrices {
		return row.OriginalPrice
	}
	var compareConds mtgban.Condition
	prices := indexes.results[row.CardID][st.altPriceSource]
	if slices.Index(indexes.keys, st.altPriceSource) >= len(UploadIndexKeys) {
		compareConds = row.conds
	}

	// Normally index has no conditions to check, but the price might be coming
	// from a regular store (in which case we attempt to match it)
	return getPrice(prices, compareConds)
}

// tallyOffers files the row's price at every store, in credit when the price
// source asks for it, adds it by quantity to the store totals, and returns
// the offers the best store is picked from.
func (rows *uploadRows) tallyOffers(row uploadRow, blMode bool, st uploadSettings, prices uploadPrices, indexes uploadIndexes) map[string]float64 {
	// Run summaries for each vendor
	offers := map[string]float64{}
	for shorthand, banPrice := range prices.results[row.CardID] {
		price := getPrice(banPrice, row.conds)

		// Adjust for preferred price source. The custom buylist pays what
		// the reader set it to, in credit as in cash.
		isCustom := shorthand == customStore || shorthand == customSealedStore
		if blMode && !isCustom {
			if st.priceSource == "credit" {
				price *= prices.credits[shorthand]
			} else if st.priceSource == "marketCredit" {
				price *= prices.credits[shorthand] * Config().BuylistMarketCredit[shorthand]
			}
		}

		// Store computed price
		if rows.resultPrices[row.priceKey] == nil {
			rows.resultPrices[row.priceKey] = map[string]float64{}
		}
		rows.resultPrices[row.priceKey][shorthand] = price

		// Skip empty results
		if price == 0 {
			continue
		}

		// Add to totals (unless it was an index, since it was already added)
		_, found := indexes.results[row.CardID][shorthand]
		if !found && row.counts {
			rows.totalEntries[shorthand] += price * float64(rows.openedQty(shorthand, row, st.maxQty))
			if row.UnpackedFrom != "" {
				rows.tallyFor(row.UnpackedFrom).Totals[shorthand] += price * float64(row.qty)
			}
		}

		offers[shorthand] = price * float64(row.qty)
	}
	return offers
}

// openedQty is how many of the row's copies the page's total at store counts:
// copies of a card opened from several products count as one card's, capped
// at maxQty together as the optimizer lists them. Uploaded rows count whole.
func (rows *uploadRows) openedQty(store string, row uploadRow, maxQty int) int {
	if row.UnpackedFrom == "" {
		return row.qty
	}
	key := optimizedKey{store, row.priceKey}
	had := rows.openedCounted[key]
	qty := adjustQty(had+row.qty, 1, maxQty) - had
	rows.openedCounted[key] = had + qty
	return qty
}

// tallyQuantity adds the row's quantity to the totals.
func (rows *uploadRows) tallyQuantity(row uploadRow) {
	rows.totalQuantity += row.qty
	if row.isSealed {
		rows.sealedQuantity += row.qty
	} else {
		rows.singlesQuantity += row.qty
	}
	if row.UnpackedFrom != "" {
		rows.tallyFor(row.UnpackedFrom).Quantity += row.qty
	}
}

// tallyIndexes files the row's index prices and adds them, by quantity, to
// the index totals. An opened product keeps them in its own tally instead.
func (rows *uploadRows) tallyIndexes(row uploadRow, st uploadSettings, indexes uploadIndexes) {
	// Summary of the index entries. We pass the row's condition to
	// every index; getPrice handles the MetadataOnly sources
	// (TCGLow/TCGMarket/MKM*) by falling back to their flat price
	// while still using TCGDirect's per-condition listing.
	for indexKey, indexResult := range indexes.results[row.CardID] {
		indexPrice := getPrice(indexResult, row.conds)

		if rows.resultPrices[row.priceKey] == nil {
			rows.resultPrices[row.priceKey] = map[string]float64{}
		}
		rows.resultPrices[row.priceKey][indexKey] = indexPrice

		// An opened product keeps its own index prices - for a sealed
		// product those are the expected values, which is the number its
		// section is read against - and adds nothing to the page: the
		// cards it became are in the list already, and counting both
		// would count them twice.
		if row.Unpacked {
			rows.tallyFor(row.CardID).ProductIndex[indexKey] = indexPrice * float64(row.qty)
			continue
		}

		rows.totalEntries[indexKey] += indexPrice * float64(rows.openedQty(indexKey, row, st.maxQty))
		if row.UnpackedFrom != "" {
			rows.tallyFor(row.UnpackedFrom).Totals[indexKey] += indexPrice * float64(row.qty)
		}
	}
}

// tallyMissing counts, at each store the row could be priced at, whether the
// store has no price for it in the row's condition, as its blank cell shows,
// adding up the row's TCG Low price where it does. It runs after tallyOffers,
// which files those prices.
func (rows *uploadRows) tallyMissing(row uploadRow, prices uploadPrices, indexes uploadIndexes) {
	// Pick the right store list for this entry
	entryStores := prices.enabledStores
	if row.isSealed {
		entryStores = prices.enabledSealedStores
	}

	// An opened product is not being traded as itself, so a store not
	// carrying it is not a gap in this list.
	for _, shorthand := range entryStores {
		if row.Unpacked {
			break
		}
		if rows.resultPrices[row.priceKey][shorthand] != 0 {
			continue
		}
		reference := getPrice(indexes.results[row.CardID]["TCGLow"], "")
		rows.missingCounts[shorthand]++
		rows.missingPrices[shorthand] += reference
		if row.UnpackedFrom != "" {
			tally := rows.tallyFor(row.UnpackedFrom)
			tally.Missing[shorthand]++
			tally.MissingPrices[shorthand] += reference
		}
	}
}

// uploadRow is one matched row and what its tallies share: whether it is a
// sealed product, the condition it is priced in, the key its prices are filed
// under, its quantity after the multiplier and cap, its line's where a
// buylist's limit split it, and whether it counts.
type uploadRow struct {
	*UploadEntry
	// co is the row's card, nil when the datastore lacks it
	co       *matcher.CardObject
	isSealed bool
	conds    mtgban.Condition
	priceKey string
	qty      int
	lineQty  int
	// pastLimit is whether a better store has no room for the row
	pastLimit bool
	counts    bool
}

// newUploadRow reads what pricing the entry needs to know about it.
func newUploadRow(b *matcher.Backend, st uploadSettings, entry *UploadEntry) uploadRow {
	// The sealed id list was built from this same lookup, so ask the
	// datastore directly instead of scanning the list per row.
	co, err := b.GetUUID(entry.CardID)
	if err != nil {
		co = nil
	}

	conds := entry.OriginalCondition
	if st.skipConds {
		conds = ""
	}

	return uploadRow{
		UploadEntry: entry,
		co:          co,
		isSealed:    err == nil && co.Sealed,
		conds:       conds,
		priceKey:    entry.CardID + string(conds),
		qty:         adjustQty(entry.QuantityOrOne(), st.multiplier, st.maxQty),
		// An opened product is still priced - its section is headed by what
		// the box is worth against what came out of it - but it counts for
		// nothing else: not a quantity, not a store's summary, and not a row
		// in the optimizer, which would otherwise be told to buy the box as
		// well as its contents.
		counts: !entry.Unpacked,
	}
}

// tallyFor returns the tallies of the opened product, starting them on its
// first row. They are the store and index tallies again, per product, so an
// unpacked list can be read a box at a time: what came out of this one,
// against what the box itself is worth. Keyed by the product's uuid - its own
// row keys on the card id, the cards it produced on the product they name.
func (rows *uploadRows) tallyFor(product string) *unpackedTally {
	tally := rows.tallies[product]
	if tally == nil {
		tally = &unpackedTally{
			Totals:        map[string]float64{},
			Missing:       map[string]int{},
			MissingPrices: map[string]float64{},
			ProductIndex:  map[string]float64{},
		}
		rows.tallies[product] = tally
	}
	return tally
}

// redirectToSCGMassEntry sends the cards to Star City Games' mass entry and
// redirects to the deck builder holding them.
func redirectToSCGMassEntry(w http.ResponseWriter, r *http.Request, b *matcher.Backend, p *prices, hashes, hashesQtys, hashesCond []string) error {
	log.Println("Preparing a mass-entry call to SCG")
	dataID, err := SCGRetailRedirect(r.Context(), b, p, hashes, hashesQtys, hashesCond)
	if err != nil {
		return err
	}
	log.Println("SCG dataId:", dataID)

	deck := "https://starcitygames.com/shop/deck-builder/?data=" + url.QueryEscape(dataID)
	link := "https://goto.starcitygames.com/c/" + Affiliates().Codes["SCG"] + "/3052179/37198/?u=" + url.QueryEscape(deck)
	http.Redirect(w, r, link, http.StatusFound)
	return nil
}

// writeTagCSV answers with the CSV the store hashTag names (CK, SCG or TCG)
// imports, listing the cards hashes names; loaded is their loaded prices, which
// TCG's alone carries. When it fails it drops the download headers, so the
// caller can answer with a page instead.
func writeTagCSV(w http.ResponseWriter, b *matcher.Backend, p *prices, hashTag string, hashes, hashesQtys, hashesCond []string, loaded []float64) error {
	setCSVDownloadHeaders(w, "ban_"+strings.ToLower(hashTag)+".csv")
	csvWriter := csv.NewWriter(w)

	var err error
	switch hashTag {
	case "CK":
		err = UUID2CKCSV(p, csvWriter, hashes, hashesQtys)
	case "SCG":
		err = UUID2SCGCSV(p, csvWriter, hashes, hashesQtys)
	case "TCG":
		err = UUID2TCGCSV(b, p, csvWriter, hashes, hashesQtys, hashesCond, loaded)
	}
	if err != nil {
		dropDownloadHeaders(w)
	}
	return err
}

// redirectToCardConduit sends the cards that have a Scryfall id to a
// CardConduit estimate and redirects to it.
func redirectToCardConduit(w http.ResponseWriter, r *http.Request, b *matcher.Backend, uploadedData []UploadEntry, multiplier, maxQty int) error {
	var items []cardconduit.Item
	capped := map[string]int{}
	for i := range uploadedData {
		if uploadedData[i].CardID == "" {
			continue
		}
		co, err := b.GetUUID(uploadedData[i].CardID)
		if err != nil {
			continue
		}
		scryfallID, found := co.Identifiers["scryfallId"]
		if !found {
			continue
		}

		var cond string
		if uploadedData[i].OriginalCondition != "" {
			cond = map[mtgban.Condition]string{
				mtgban.NM: "nm",
				mtgban.SP: "lp",
				mtgban.MP: "mp",
				mtgban.HP: "hp",
				mtgban.PO: "dmg",
			}[uploadedData[i].OriginalCondition]
		}
		qty := uploadedData[i].QuantityOrOne()
		qty = adjustQty(qty, multiplier, maxQty)
		qty = capShared(capped, exportCapKey(&uploadedData[i]), qty, maxQty)
		if qty == 0 {
			continue
		}

		items = append(items, cardconduit.Item{
			ScryfallID: scryfallID,
			Condition:  cond,
			Quantity:   qty,
			IsFoil:     co.Foil,
			IsEtched:   co.Etched,
		})
	}

	link, err := cardconduit.SendEstimate(r.Context(), Config().API["cardconduit"], items)
	if err != nil {
		return err
	}

	http.Redirect(w, r, link, http.StatusFound)
	return nil
}

// writeDeckboxCSV answers with the cards as a Deckbox import. When it fails
// it drops the download headers, so the caller can answer with a page.
func writeDeckboxCSV(w http.ResponseWriter, b *matcher.Backend, uploadedData []UploadEntry) error {
	setCSVDownloadHeaders(w, "ban_deckbox.csv")
	csvWriter := csv.NewWriter(w)

	err := deckboxIDConvert(b, csvWriter, uploadedData)
	if err != nil {
		dropDownloadHeaders(w)
	}
	return err
}

// writeTCGplayerCSV answers with the cards as a TCGplayer import. When it
// fails it drops the download headers, so the caller can answer with a page.
func writeTCGplayerCSV(w http.ResponseWriter, b *matcher.Backend, p *prices, uploadedData []UploadEntry, multiplier, maxQty int) error {
	setCSVDownloadHeaders(w, "ban_tcgplayer.csv")
	csvWriter := csv.NewWriter(w)

	var ids, qtys, conds []string
	var loaded []float64
	capped := map[string]int{}
	for i := range uploadedData {
		if uploadedData[i].CardID == "" {
			continue
		}

		qty := uploadedData[i].QuantityOrOne()
		qty = adjustQty(qty, multiplier, maxQty)
		// A card's lines share its cap, as they share its row
		qty = capShared(capped, exportCapKey(&uploadedData[i]), qty, maxQty)
		if qty == 0 {
			continue
		}

		ids = append(ids, uploadedData[i].CardID)
		qtys = append(qtys, fmt.Sprintf("%d", qty))
		conds = append(conds, string(uploadedData[i].OriginalCondition))
		loaded = append(loaded, uploadedData[i].OriginalPrice)
	}

	err := UUID2TCGCSV(b, p, csvWriter, ids, qtys, conds, loaded)
	if err != nil {
		dropDownloadHeaders(w)
	}
	return err
}

// uploadSettings are the upload page's grants and optimizer options, read once
// from the request, its cookies and the signature.
type uploadSettings struct {
	canChangeStores  bool
	canUploadCustom  bool
	canPublishStore  bool
	publishStore     bool
	skipLowValue     bool
	skipLowValueAbs  bool
	skipHighValue    bool
	skipHighValueAbs bool
	useMargin        bool
	skipConds        bool
	skipPrices       bool
	visualIndicator  bool
	sorting          string
	percSpread       float64
	percSpreadMax    float64
	minLowVal        float64
	maxHighVal       float64
	percMargin       float64
	visualPerc       float64
	multiplier       int
	maxQty           int
	magicOnlyExports bool
	priceSource      string
	altPriceSource   string
	preferFlavor     bool
	// What breaks a tie on a row's best offer (uploadtie's rules), and
	// the stores that win it under the Custom rule, first one first
	tiebreak string
	tieOrder []string
	// The optimizer rows the reader moved, their store by price key
	// (readOptMoves)
	moves map[string]string
	// The stores the reader kept optimizer rows from, keyed as moves
	// (readOptExcluded)
	excluded map[string][]string
}

// readUploadSettings parses the upload page's settings from the request. The
// optimizer options apply to buylist mode only, so it takes the mode.
func readUploadSettings(r *http.Request, blMode bool) uploadSettings {
	sig := verifiedSignature(r)

	// Disable changing stores if not permitted
	canChangeStores, _ := strconv.ParseBool(GetParamFromSig(sig, "UploadChangeStoresEnabled"))
	if DevMode && !SigCheck {
		canChangeStores = true
	}

	// Allow setting up a custom buylist
	canUploadCustom, _ := strconv.ParseBool(GetParamFromSig(sig, "UploadCustom"))
	canUploadCustom = canUploadCustom || (DevMode && !SigCheck)

	// Publishing the list as a store changes what every page serves until
	// the store is removed or the server restarts, so it needs its own
	// grant - UploadPublish - rather than riding along with any other one
	canPublishStore, _ := strconv.ParseBool(GetParamFromSig(sig, "UploadPublish"))
	canPublishStore = canPublishStore || (DevMode && !SigCheck)
	publishStore := canPublishStore && r.FormValue("publishstore") == "true"

	// Enable optimizer customization
	var skipLowValue, skipLowValueAbs, skipHighValue, skipHighValueAbs bool
	var skipConds, skipPrices bool
	var useMargin bool
	var visualIndicator bool
	if blMode {
		skipLowValue = hasUploadOpt(r, "lowval")
		skipLowValueAbs = hasUploadOpt(r, "lowvalabs")
		skipHighValue = hasUploadOpt(r, "highval")
		skipHighValueAbs = hasUploadOpt(r, "highvalabs")
		useMargin = hasUploadOpt(r, "minmargin")
		skipConds = hasUploadOpt(r, "nocond")
		skipPrices = hasUploadOpt(r, "noprice")
		visualIndicator = hasUploadOpt(r, "customperc")
	}
	sorting := getUploadSetting(r, "sorting", "UploadSorting")

	percSpread := MinLowValueSpread
	if v := uploadFloatSetting(r, "percspread", "UploadPercSpread"); v > 0 {
		percSpread = v
	}

	percSpreadMax := MaxHighValueSpread
	if v := upperBound(uploadFloatSetting(r, "percspreadmax", "UploadPercSpreadMax"), percSpread, skipLowValue); v > 0 {
		percSpreadMax = v
	}

	minLowVal := MinLowValueAbs
	if v := uploadFloatSetting(r, "minval", "UploadMinVal"); v > 0 {
		minLowVal = v
	}

	maxHighVal := MaxHighValueAbs
	if v := upperBound(uploadFloatSetting(r, "maxval", "UploadMaxVal"), minLowVal, skipLowValueAbs); v > 0 {
		maxHighVal = v
	}

	percMargin := 1.0
	if useMargin {
		// A margin neither posted nor saved, or not a number, is the page's
		// 10%; one over 100 is 100, which lists every store
		margin, err := strconv.ParseFloat(getUploadSetting(r, "margin", "UploadMargin"), 64)
		if err != nil || math.IsNaN(margin) || margin < 0 {
			margin = defaultUploadMargin
		}
		percMargin = 1 - min(margin, 100)/100.0
	}

	visualPerc := VisualPercSpread
	if v := uploadFloatSetting(r, "custompercmax", "UploadCustomPercMax"); v > 0 {
		visualPerc = v
	}

	multiplier := 1
	if v := uploadIntSetting(r, "multiplier", "UploadMultiplier"); v > 1 {
		multiplier = v
	}

	// Cap each card's quantity to this maximum (0 = no cap)
	maxQty := 0
	if v := uploadIntSetting(r, "maxqty", "UploadMaxQty"); v > 0 {
		maxQty = v
	}

	// CardConduit and Deckbox are Magic-only destinations, and each addresses
	// a card by an identifier only Magic cards carry - a Scryfall id for the
	// estimate, a Deckbox id for the CSV. Anywhere else the export has nothing
	// to name the cards with, so the page does not offer it.
	magicOnlyExports := Config().Game == DefaultGame

	priceSource := getUploadSetting(r, "pricesource", "UploadPriceSource")

	// Choose the alternative reference pricing source when one is not loaded in
	altPriceSource := getUploadSetting(r, "altPrice", "UploadAltPrice")
	if !slices.Contains(UploadIndexComparePriceList, altPriceSource) {
		altPriceSource = UploadIndexKeys[0]
	}

	preferFlavor := readSearchMiscOpts(r).has("preferFlavor")

	tiebreak := getUploadSetting(r, "tiebreak", "UploadTiebreak")
	// A buylist's multi-select margin lists a row under every tied store,
	// leaving no tie to break
	if percMargin < 1 {
		tiebreak = ""
	}
	var tieOrder []string
	for store := range strings.SplitSeq(getUploadSetting(r, "tieorder", "UploadTiebreakOrder"), ",") {
		if store != "" && len(tieOrder) < maxTieOrder {
			tieOrder = append(tieOrder, store)
		}
	}

	return uploadSettings{
		canChangeStores:  canChangeStores,
		canUploadCustom:  canUploadCustom,
		canPublishStore:  canPublishStore,
		publishStore:     publishStore,
		skipLowValue:     skipLowValue,
		skipLowValueAbs:  skipLowValueAbs,
		skipHighValue:    skipHighValue,
		skipHighValueAbs: skipHighValueAbs,
		useMargin:        useMargin,
		skipConds:        skipConds,
		skipPrices:       skipPrices,
		visualIndicator:  visualIndicator,
		sorting:          sorting,
		percSpread:       percSpread,
		percSpreadMax:    percSpreadMax,
		minLowVal:        minLowVal,
		maxHighVal:       maxHighVal,
		percMargin:       percMargin,
		visualPerc:       visualPerc,
		multiplier:       multiplier,
		maxQty:           maxQty,
		magicOnlyExports: magicOnlyExports,
		priceSource:      priceSource,
		altPriceSource:   altPriceSource,
		preferFlavor:     preferFlavor,
		tiebreak:         tiebreak,
		tieOrder:         tieOrder,
		moves:            readOptMoves(r, blMode, skipConds),
		excluded:         readOptExcluded(r, blMode, skipConds),
	}
}

// notBoughtMove is the store a row moved to Not bought names, which no
// store's shorthand is.
const notBoughtMove = "-"

// maxTieOrder is how many stores the Custom tiebreak names.
const maxTieOrder = 3

// readOptMoves reads the optimizer rows the reader moved to a store of their
// choosing, the store by price key (card id and condition) and the row's
// price. A results page pricing its own rows again sends them, and so does
// the backpack for the stores its entries keep, as a first line naming the
// mode and one "id<TAB>condition<TAB>store<TAB>price" line a row, the store
// notBoughtMove for a row moved to Not bought; a line with no price moves
// every line of the card. A store's shorthand names its buylist and its
// retail alike, so a move made in the other mode is dropped. A store after
// a "!" is one the row is kept from (readOptExcluded), not a move.
func readOptMoves(r *http.Request, blMode, skipConds bool) map[string]string {
	moves := map[string]string{}
	for line := range strings.SplitSeq(optMoveLines(r, blMode), "\n") {
		if len(moves) >= maxPackedRows {
			break
		}
		fields := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
		if len(fields) < 3 || len(fields) > 4 || fields[0] == "" || fields[2] == "" || strings.HasPrefix(fields[2], "!") {
			continue
		}
		// No row holds a condition once the settings ignore them, and a
		// card its conditions sent to two stores then moves to neither
		key := optMoveKey(fields, skipConds)
		store, found := moves[key]
		if found && store != fields[2] {
			fields[2] = ""
		}
		moves[key] = fields[2]
	}
	return moves
}

// readOptExcluded reads the stores the reader kept optimizer rows from,
// sent among the moves as "!" and the store's shorthand, by the keys
// readOptMoves gives its moves.
func readOptExcluded(r *http.Request, blMode, skipConds bool) map[string][]string {
	excluded := map[string][]string{}
	n := 0
	for line := range strings.SplitSeq(optMoveLines(r, blMode), "\n") {
		if n >= maxPackedRows {
			break
		}
		fields := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
		if len(fields) < 3 || len(fields) > 4 || fields[0] == "" {
			continue
		}
		store, found := strings.CutPrefix(fields[2], "!")
		if !found || store == "" {
			continue
		}
		key := optMoveKey(fields, skipConds)
		if !slices.Contains(excluded[key], store) {
			excluded[key] = append(excluded[key], store)
			n++
		}
	}
	return excluded
}

// optMoveLines is the lines of the reader's moves when they were made in
// the page's mode, past the line naming it.
func optMoveLines(r *http.Request, blMode bool) string {
	if r.FormValue("rows") == "" && r.FormValue("hashes") == "" {
		return ""
	}
	mode, lines, _ := strings.Cut(r.FormValue("opt_moves"), "\n")
	want := "retail"
	if blMode {
		want = "buylist"
	}
	if strings.TrimSpace(mode) != want {
		return ""
	}
	return lines
}

// optMoveKey is the key a move's line files it under: its card and
// condition, and its price when it names one.
func optMoveKey(fields []string, skipConds bool) string {
	cond := fields[1]
	if skipConds {
		cond = ""
	}
	key := fields[0] + cond
	if len(fields) == 4 {
		key += "\t" + fields[3]
	}
	return key
}

// optMove is the store the reader moved the row's line to: the move naming
// its price as the page shows it (data-share-price), else its card's.
func optMove(moves map[string]string, row uploadRow) string {
	store, found := moves[optLineKey(row)]
	if !found {
		store = moves[row.priceKey]
	}
	return store
}

// optExcluded is the stores the reader kept the row's line from, by its
// price or its card's, sorted.
func optExcluded(excluded map[string][]string, row uploadRow) []string {
	stores := slices.Concat(excluded[optLineKey(row)], excluded[row.priceKey])
	slices.Sort(stores)
	return slices.Compact(stores)
}

// optLineKey is the key of a move naming the row's line by its price, as
// the page shows it (data-share-price).
func optLineKey(row uploadRow) string {
	price := fmt.Sprint(row.OriginalPrice)
	if row.PriceIsMarket {
		price += "m"
	}
	return row.priceKey + "\t" + price
}

// uploadStores are the stores and index prices an upload is priced against,
// the store lists the page offers, and the ones it shows ticked.
type uploadStores struct {
	enabledStores          []string
	enabledSealedStores    []string
	enabledIndexKeys       []string
	enabledSealedIndexKeys []string
	sealedSellers          []string
	sealedVendors          []string
	singlesSellers         []string
	singlesVendors         []string
	sealedIndexes          []string
	tickedSellers          []string
	tickedVendors          []string
	tickedSealedSellers    []string
	tickedSealedVendors    []string
}

// selectUploadStores picks the stores and index prices an upload in the given
// mode is priced against, from the form, the cookies and what the reader may
// change, and the store lists the page offers and ticks. It writes only the
// cookies that keep a new index choice.
func selectUploadStores(w http.ResponseWriter, r *http.Request, p *prices, blMode bool, st uploadSettings) uploadStores {
	sig := verifiedSignature(r)

	var enabledStores []string
	var enabledSealedStores []string

	singlesSellers, sealedSellers, singlesVendors, sealedVendors := uploadStoreLists(p, sig)

	// Load the preferred list of enabled stores for the <select> box
	// The first check is for when the cookie is not yet set
	// Force stores if not allowed to change them
	tickedSellers := tickedStores(r, "enabledSellers", Affiliates().List, st.canChangeStores)
	tickedVendors := tickedStores(r, "enabledVendors", singlesVendors, st.canChangeStores)
	tickedSealedSellers := tickedStores(r, "enabledSealedSellers", sealedSellers, st.canChangeStores)
	tickedSealedVendors := tickedStores(r, "enabledSealedVendors", sealedVendors, st.canChangeStores)

	// The sealed indexes are the sealed sellers that were made public;
	// unlike the EV ones, TCGSealed is not MetadataOnly, since it is a
	// store too
	sealedIndexes := p.filterSellers(func(info mtgban.ScraperInfo) bool {
		return info.SealedMode &&
			slices.Contains(UploadSealedIndexKeysPublic, info.Shorthand)
	})

	// Index prices are reference prices, so their selection is shared
	// between Retail and Buylist mode, but singles and sealed keep their
	// own list, like the stores above. The form always carries the
	// index_pref marker, so an empty list submitted from the page means
	// "no index at all" and not "field was never sent" (as it would for
	// requests that skip the form, like search transfers or remote links)
	enabledIndexes := UploadIndexKeysPublic
	enabledSealedIndexes := sealedIndexes
	if r.Form.Has("index_pref") {
		enabledIndexes = r.Form["index_stores"]
		enabledSealedIndexes = r.Form["sealed_index_stores"]
		// The page lists only the index prices with a store name
		names := p.storeNames()
		var offeredIndexes []string
		for _, key := range UploadIndexKeysPublic {
			if names[key] != "" {
				offeredIndexes = append(offeredIndexes, key)
			}
		}
		setForeverCookie(w, r, "enabledIndexes", storeListCookie(enabledIndexes, len(offeredIndexes) > 0))
		setForeverCookie(w, r, "enabledSealedIndexes", storeListCookie(enabledSealedIndexes, len(sealedIndexes) > 0))
	} else {
		if raw := readCookie(r, "enabledIndexes"); raw != "" {
			enabledIndexes = strings.Split(raw, "|")
		}
		if raw := readCookie(r, "enabledSealedIndexes"); raw != "" {
			enabledSealedIndexes = strings.Split(raw, "|")
		}
	}

	enabledIndexKeys := keepInOrder(UploadIndexKeysPublic, enabledIndexes)
	enabledSealedIndexKeys := keepInOrder(sealedIndexes, enabledSealedIndexes)

	// Filter out any unselected store from the full list
	stores := r.Form["stores"]
	sealedStores := r.Form["sealed_stores"]
	if blMode {
		// Override in case not allowed to change list
		if !st.canChangeStores {
			stores = singlesVendors
			sealedStores = sealedVendors
		}
		for _, store := range stores {
			if slices.Contains(singlesVendors, store) {
				enabledStores = append(enabledStores, store)
			}
		}
		for _, store := range sealedStores {
			if slices.Contains(sealedVendors, store) {
				enabledSealedStores = append(enabledSealedStores, store)
			}
		}

	} else {
		// Override in case not allowed to change list
		if !st.canChangeStores {
			stores = Affiliates().List
			sealedStores = sealedSellers
		}
		for _, store := range stores {
			if slices.Contains(singlesSellers, store) {
				enabledStores = append(enabledStores, store)
			}
		}
		for _, store := range sealedStores {
			if slices.Contains(sealedSellers, store) {
				enabledSealedStores = append(enabledSealedStores, store)
			}
		}
	}

	// Make sure there are some enabled stores for direct access: what the
	// form would have sent. The defaults are filtered like any submitted
	// list, since the affiliate list is every deployment's and names sealed
	// stores and ones this game does not carry.
	if len(stores) == 0 && len(enabledStores) == 0 {
		if blMode {
			enabledStores = keepInOrder(singlesVendors, tickedVendors)
		} else {
			enabledStores = keepInOrder(singlesSellers, tickedSellers)
		}
	}
	// Same as above, covering requests that carry no sealed_stores field
	// at all (hash transfers from search, remote links)
	if len(sealedStores) == 0 && len(enabledSealedStores) == 0 {
		if blMode {
			enabledSealedStores = keepInOrder(sealedVendors, tickedSealedVendors)
		} else {
			enabledSealedStores = keepInOrder(sealedSellers, tickedSealedSellers)
		}
	}

	return uploadStores{
		enabledStores:          enabledStores,
		enabledSealedStores:    enabledSealedStores,
		enabledIndexKeys:       enabledIndexKeys,
		enabledSealedIndexKeys: enabledSealedIndexKeys,
		sealedSellers:          sealedSellers,
		sealedVendors:          sealedVendors,
		singlesSellers:         singlesSellers,
		singlesVendors:         singlesVendors,
		sealedIndexes:          sealedIndexes,
		tickedSellers:          tickedSellers,
		tickedVendors:          tickedVendors,
		tickedSealedSellers:    tickedSealedSellers,
		tickedSealedVendors:    tickedSealedVendors,
	}
}

// tickedStores reads the stores the named cookie keeps ticked, or fallback
// when it was never saved or the reader may not change stores.
func tickedStores(r *http.Request, cookie string, fallback []string, canChangeStores bool) []string {
	saved := readCookie(r, cookie)
	if len(saved) == 0 || !canChangeStores {
		return fallback
	}
	return strings.Split(saved, "|")
}

// noStores is the store list cookie of a reader who ticked none, since an
// empty cookie means the defaults.
const noStores = "|"

// storeListCookie is the value the stores picked are saved as: their names
// joined with a bar, or noStores when none were picked and the reader said
// none. Otherwise an empty list saves an empty cookie, and the defaults stay.
func storeListCookie(picked []string, saidNone bool) string {
	if len(picked) == 0 && saidNone {
		return noStores
	}
	return strings.Join(picked, "|")
}

// uploadInput is the list a request carries: the rows a page of results posts
// back, a link to a spreadsheet, deck or collection, a pasted list, or a file.
// fileErr is FormFile's, set whenever no file came.
type uploadInput struct {
	hashes         []string
	hashesQtys     []string
	hashesCond     []string
	hashesPrice    []string
	hashesNotes    []string
	hashesFrom     []string
	hashesFromQtys []string
	remoteURL      string
	textArea       string
	file           multipart.File
	handler        *multipart.FileHeader
	fileErr        error
	// shared is set when the rows came from a share link.
	shared bool
	// rowsCap is the cap the rows were cut at, 0 when they were not.
	rowsCap int
}

// readUploadInput reads the list a request carries. A file that came is left
// open for the caller to close.
func readUploadInput(r *http.Request) uploadInput {
	// Load a list of uuids from newspaper or search
	hashes := r.Form["hashes"]
	hashesQtys := r.Form["hashesQtys"]
	hashesCond := r.Form["hashesCond"]
	hashesPrice := r.Form["hashesPrice"]
	hashesNotes := r.Form["hashesNotes"]
	var hashesFrom, hashesFromQtys []string

	// A page of results posts its rows packed into one field instead, for the
	// reason splitRows gives.
	packed := r.FormValue("rows")
	var rowsCap int
	if packed != "" {
		var cut bool
		hashes, hashesQtys, hashesCond, hashesPrice, hashesNotes,
			hashesFrom, hashesFromQtys, cut = splitRows(packed)
		if cut {
			rowsCap = maxPackedRows
		}
	}

	// Load spreadsheet cloud url if present
	remoteURL := r.FormValue("gdocURL")

	// Load from the freeform text area
	textArea := r.FormValue("textArea")

	// FormFile returns the first file for the given key `cardListFile`
	// it also returns the FileHeader so we can get the Filename,
	// the Header and the size of the file
	file, handler, err := r.FormFile("cardListFile")

	return uploadInput{
		hashes:         hashes,
		hashesQtys:     hashesQtys,
		hashesCond:     hashesCond,
		hashesPrice:    hashesPrice,
		hashesNotes:    hashesNotes,
		hashesFrom:     hashesFrom,
		hashesFromQtys: hashesFromQtys,
		remoteURL:      remoteURL,
		textArea:       textArea,
		file:           file,
		handler:        handler,
		fileErr:        err,
		rowsCap:        rowsCap,
	}
}

// uploadShareReader is the one read a share link makes.
type uploadShareReader interface {
	UploadShareByKey(ctx context.Context, key, game string) (userstate.UploadShare, bool, error)
}

// uploadShareSource is the userstate client as a reader, or a nil
// interface without one, so loadUploadShare's nil check holds.
var uploadShareSource = func() uploadShareReader {
	if UserStateDB == nil {
		return nil
	}
	return UserStateDB
}

// loadUploadShare resolves a share key; found is false without a reader
// and for a malformed, unknown or expired key, or a read error.
func loadUploadShare(ctx context.Context, rd uploadShareReader, key string) (userstate.UploadShare, bool) {
	if rd == nil || !userstate.ValidUploadShareKey(key) {
		return userstate.UploadShare{}, false
	}
	share, found, err := rd.UploadShareByKey(ctx, key, string(Config().Game))
	if err != nil {
		log.Println("upload share:", err)
		return userstate.UploadShare{}, false
	}
	return share, found
}

// uploadSharePreview is share's link preview, or nil.
func uploadSharePreview(b *matcher.Backend, share userstate.UploadShare) *embed.SharePreview {
	hashes, qtys, _, _, _, _, _, _ := splitRows(share.Rows)
	currentIDs(b, hashes)
	preview := embed.UploadShare(b, hashes, qtys, share.Buylist, share.ExpiresAt)
	if preview.Title == "" {
		return nil
	}
	return &preview
}

// knownShareCondition reports whether a shared row's condition is one of
// the five grades an upload maps to, or empty.
func knownShareCondition(cond string) bool {
	switch mtgban.Condition(cond) {
	case "", mtgban.NM, mtgban.SP, mtgban.MP, mtgban.HP, mtgban.PO:
		return true
	}
	return false
}

// withSharedRows puts a share's rows where the hash path reads them, all
// of them: a shared list is seen whole, whatever the reader's own row cap.
// The owner's notes stay behind and an unknown condition is blanked: the
// reader's CSV copies both as they are, and a URL note would become their
// price link.
func withSharedRows(in uploadInput, rows string) uploadInput {
	var cut bool
	in.hashes, in.hashesQtys, in.hashesCond, in.hashesPrice, _,
		in.hashesFrom, in.hashesFromQtys, cut = splitRows(rows)
	if cut {
		in.rowsCap = maxPackedRows
	}
	for i, cond := range in.hashesCond {
		if !knownShareCondition(cond) {
			in.hashesCond[i] = ""
		}
	}
	in.hashesNotes = make([]string, len(in.hashes))
	in.shared = true
	return in
}

// uploadModes are the exports a request asks for, and the most rows it may
// load.
type uploadModes struct {
	download bool
	estimate bool
	deckbox  bool
	tcgpCSV  bool
	maxRows  int
}

// readUploadModes reads the exports a request asks for, and the row cap that
// they and the reader's grants allow.
func readUploadModes(r *http.Request, canBuylist, magicOnlyExports bool) uploadModes {
	sig := verifiedSignature(r)

	// Load optional modes
	download, _ := strconv.ParseBool(r.FormValue("download"))
	estimate, _ := strconv.ParseBool(r.FormValue("estimate"))
	estimate = estimate && magicOnlyExports
	deckbox, _ := strconv.ParseBool(r.FormValue("deckbox"))
	deckbox = deckbox && magicOnlyExports
	tcgpCSV, _ := strconv.ParseBool(r.FormValue("tcgplayer_csv"))

	// Increase upload limit if allowed
	optimizerOpt, _ := strconv.ParseBool(GetParamFromSig(sig, "UploadOptimizer"))
	increaseMaxRows := optimizerOpt || (DevMode && !SigCheck)
	// Allow a larger upload limit if set, if dev, or if it's an external call.
	// UploadPublish carries no row-count privilege of its own - a store
	// published site-wide is capped the same as any other upload unless the
	// publisher separately holds UploadOptimizer/UploadNoLimit too. An export
	// lifts it only where it runs, since a refused one falls through to the page.
	noLimitOpt, _ := strconv.ParseBool(GetParamFromSig(sig, "UploadNoLimit"))
	uploadNoLimit := noLimitOpt || (DevMode && !SigCheck) || estimate || ((deckbox || tcgpCSV || download) && canBuylist)

	return uploadModes{
		download: download,
		estimate: estimate,
		deckbox:  deckbox,
		tcgpCSV:  tcgpCSV,
		maxRows:  uploadMaxRows(increaseMaxRows, uploadNoLimit),
	}
}

// uploadMaxRows is the most rows a list may have: pro is what the Optimizer
// grants, noLimit what UploadNoLimit does.
func uploadMaxRows(pro, noLimit bool) int {
	switch {
	case noLimit:
		return MaxUploadTotalEntries
	case pro:
		return MaxUploadProEntries
	}
	return MaxUploadEntries
}

// loadUploadEntries reads the rows of the list the request carries, up to
// maxRows, and the name of the deck or collection a link points at.
func loadUploadEntries(r *http.Request, b *matcher.Backend, p *prices, in uploadInput, maxRows int) ([]UploadEntry, string, error) {
	parser := newUploadParser(b, p)

	// Load data
	var uploadedData []UploadEntry
	var uploadName string
	var err error
	if len(in.hashes) != 0 {
		uploadedData, err = loadHashes(in.hashes, in.hashesQtys, in.hashesCond, in.hashesPrice,
			in.hashesNotes, in.hashesFrom, in.hashesFromQtys)
		uploadedData = restoreOpenedProducts(uploadedData)
	} else if in.textArea != "" {
		uploadedData, err = loadCsv(parser, strings.NewReader(in.textArea), ',', maxRows)
	} else if in.handler != nil {
		uploadedData, err = loadUploadFile(parser, in.file, in.handler.Filename, maxRows)
	} else if in.remoteURL != "" {
		var u *url.URL
		u, err = url.Parse(in.remoteURL)
		if err == nil {
			switch u.Host {
			case "store.tcgplayer.com":
				uploadedData, uploadName, err = loadCollection(r.Context(), parser, in.remoteURL, maxRows)
			case "www.moxfield.com", "moxfield.com":
				uploadedData, uploadName, err = loadMoxfield(r.Context(), b, u.Path, maxRows)
			case "manabox.app", "www.manabox.app":
				uploadedData, uploadName, err = loadManabox(r.Context(), b, in.remoteURL, maxRows)
			case "archidekt.com", "www.archidekt.com":
				uploadedData, uploadName, err = loadArchidekt(r.Context(), b, in.remoteURL, maxRows)
			case "cubecobra.com", "www.cubecobra.com":
				uploadedData, uploadName, err = loadCubeCobra(r.Context(), b, in.remoteURL, maxRows)
			case "mythic.tools", "www.mythic.tools":
				uploadedData, uploadName, err = loadMythicTools(r.Context(), b, in.remoteURL, maxRows)
			case "app.getcollectr.com":
				uploadedData, uploadName, err = loadCollectr(r.Context(), b, in.remoteURL, maxRows)
			case "docs.google.com":
				uploadedData, uploadName, err = loadSpreadsheet(r.Context(), parser, u.Path, maxRows)
			default:
				err = errors.New("unsupported URL")
			}
		}
	}
	return uploadedData, uploadName, err
}

// publishUploadStore serves the rows as a store, on the side of the book the
// mode names, and says what it published.
func publishUploadStore(r *http.Request, b *matcher.Backend, blMode bool, uploadedData []UploadEntry) (string, error) {
	kind := sessionstore.Retail
	if blMode {
		kind = sessionstore.Buylist
	}
	info := sessionstore.InfoFromForm(r)

	report, err := Sessions.Publish(b, kind, info, uploadedData)
	if err != nil {
		return "", err
	}

	msg := fmt.Sprintf("Published %s (%s) as a %s store: %s", info.Name, info.Shorthand, kind, report)
	return msg, nil
}

// uploadIDs are an upload's cards split into singles and sealed products, and
// whether any row has a condition to price.
type uploadIDs struct {
	cardIDs                  []string
	sealedProductIDs         []string
	shouldCheckForConditions bool
}

// splitUploadIDs splits the rows' cards into singles and sealed products. When
// the settings skip conditions it also moves each row's condition to
// IgnoredCondition, in place.
func splitUploadIDs(b *matcher.Backend, uploadedData []UploadEntry, st uploadSettings) uploadIDs {
	var shouldCheckForConditions bool

	// Extract card Ids, separating sealed from singles
	var cardIDs, sealedProductIDs []string
	for i := range uploadedData {
		// Filter out empty ids
		if uploadedData[i].CardID == "" {
			continue
		}

		co, err := b.GetUUID(uploadedData[i].CardID)
		if err == nil && co.Sealed {
			sealedProductIDs = append(sealedProductIDs, uploadedData[i].CardID)
		} else {
			cardIDs = append(cardIDs, uploadedData[i].CardID)
		}

		// Check if conditions should be retrieved
		if uploadedData[i].OriginalCondition != "" {
			if st.skipConds {
				uploadedData[i].IgnoredCondition = uploadedData[i].OriginalCondition
				uploadedData[i].OriginalCondition = ""
			} else {
				shouldCheckForConditions = true
			}
		}
	}

	return uploadIDs{
		cardIDs:                  cardIDs,
		sealedProductIDs:         sealedProductIDs,
		shouldCheckForConditions: shouldCheckForConditions,
	}
}

// uploadPrices are the prices an upload is priced at, the credit each store
// gives, and the stores it is priced against, the custom buylist included
// when one was built. buylists, by store, are for the limits they state: the
// custom buylist has none, and neither has retail.
type uploadPrices struct {
	buylists            map[string]mtgban.BuylistRecord
	results             map[string]map[string]*BanPrice
	credits             map[string]float64
	enabledStores       []string
	enabledSealedStores []string
	customTips          map[string]string
}

// buyLimit is how many copies store's buylist takes of a card in cond, and
// the id of the offer that says so, from the entry that priced it; 0 where it
// states no limit.
func (u uploadPrices) buyLimit(store, cardID string, cond mtgban.Condition) (int, string) {
	entries := u.buylists[store][cardID]
	i := pricedEntry(entries, cond)
	if i < 0 {
		return 0, ""
	}
	return entries[i].Quantity, entries[i].InstanceID
}

// fetchUploadPrices looks up the upload's singles and sealed products in the
// stores selected, and in the custom buylist when the settings allow one and
// the request asks for it.
func fetchUploadPrices(r *http.Request, b *matcher.Backend, p *prices, blMode bool, st uploadSettings, selected uploadStores, ids uploadIDs) uploadPrices {
	enabledStores := selected.enabledStores
	enabledSealedStores := selected.enabledSealedStores

	// Search — fetch card and sealed prices separately then merge
	var results map[string]map[string]*BanPrice
	var credits map[string]float64
	var customTips map[string]string
	buylists := map[string]mtgban.BuylistRecord{}

	if blMode {
		for _, store := range slices.Concat(enabledStores, enabledSealedStores) {
			buylist, err := p.vendorBuylist(store)
			if err == nil {
				buylists[store] = buylist
			}
		}

		// Only fetch singles prices when the upload actually has singles. A nil
		// or empty hash list is the "dump the whole inventory" signal to
		// getSellerPrices/getVendorPrices, so a sealed-only upload would
		// otherwise pull every enabled singles store's full catalog — spurious
		// empty singles columns plus a GetUUID-per-card dump. Guard it the same
		// way the sealed and index fetches below already do.
		results = map[string]map[string]*BanPrice{}
		if len(ids.cardIDs) > 0 {
			results = getVendorPrices(b, p, "", "", enabledStores, "", ids.cardIDs, "", false, ids.shouldCheckForConditions, false, uploadTagName)
		}

		// Build the custom buylist if requested
		rules := uploadCustomBuylistRules(r)
		if st.canUploadCustom && len(rules) > 0 {
			rules = withCustomEditions(r, rules)
			refs := customBuylistRefs(p, rules)
			customTips = map[string]string{}

			if slices.ContainsFunc(rules, func(rule customBuylistRule) bool { return !rule.sealed && rule.seller != "" }) {
				for _, cardID := range ids.cardIDs {
					entries, rule := uploadCustomBuylistEntries(b, refs, cardID)
					processEntry(b, p, results, entries, "", "", cardID, customStore, false, ids.shouldCheckForConditions, true, rule)
				}
				enabledStores = append(enabledStores, customStore)
				customTips[customStore] = customBuylistTips(p, rules, false)
			}

			hasSealed := slices.ContainsFunc(rules, func(rule customBuylistRule) bool { return rule.sealed && rule.seller != "" })
			if hasSealed && len(ids.sealedProductIDs) > 0 && len(enabledSealedStores) > 0 {
				for _, productID := range ids.sealedProductIDs {
					entries, rule := uploadCustomBuylistEntries(b, refs, productID)
					processEntry(b, p, results, entries, "", "", productID, customSealedStore, false, false, false, rule)
				}
				enabledSealedStores = append(enabledSealedStores, customSealedStore)
				customTips[customSealedStore] = customBuylistTips(p, rules, true)
			}
		}

		// Fetch sealed vendor prices and merge
		if len(ids.sealedProductIDs) > 0 && len(enabledSealedStores) > 0 {
			mergePrices(results, getVendorPrices(b, p, "", "", enabledSealedStores, "", ids.sealedProductIDs, "", false, false, true, uploadTagName))
		}

		if st.priceSource != "" || st.tiebreak == uploadtie.Credit || st.tiebreak == uploadtie.MarketCredit {
			credits = map[string]float64{}
			allStores := append(enabledStores, enabledSealedStores...)
			for _, store := range allStores {
				credits[store] = p.credit(store)
			}
		}
	} else {
		// Same guard as the buylist branch: skip the singles dump when the
		// upload has no singles (see the comment above).
		results = map[string]map[string]*BanPrice{}
		if len(ids.cardIDs) > 0 {
			results = getSellerPrices(b, p, "", "", enabledStores, "", ids.cardIDs, "", false, ids.shouldCheckForConditions, false, uploadTagName)
		}

		// Fetch sealed seller prices and merge
		if len(ids.sealedProductIDs) > 0 && len(enabledSealedStores) > 0 {
			mergePrices(results, getSellerPrices(b, p, "", "", enabledSealedStores, "", ids.sealedProductIDs, "", false, false, true, uploadTagName))
		}
	}

	return uploadPrices{
		buylists:            buylists,
		results:             results,
		credits:             credits,
		enabledStores:       enabledStores,
		enabledSealedStores: enabledSealedStores,
		customTips:          customTips,
	}
}

// uploadCustomBuylistRules reads the custom buylist rules the upload asks
// for: the form's for a re-post, which says whether it has one, the
// cookies otherwise. A rate that is not a positive number drops its rule,
// as on search and arbit.
func uploadCustomBuylistRules(r *http.Request) []customBuylistRule {
	customBuylist, _ := strconv.ParseBool(r.FormValue("custombuylist"))
	fallback := r.FormValue("customfallback")
	sealedFallback := r.FormValue("customsealedfallback")
	extra := r.FormValue("customrules")
	sealedExtra := r.FormValue("customsealedrules")
	product := r.FormValue("customsealedproduct")
	kind := r.FormValue("customsealedkind")
	if !r.Form.Has("custombuylist") {
		customOpts := strings.Split(readCookie(r, "UploadCustomOpts"), ",")
		customBuylist = slices.Contains(customOpts, "enabled")
		fallback = readCookie(r, "UploadCustomSinglesFallback")
		sealedFallback = readCookie(r, "UploadCustomSealedFallback")
		extra = readCookie(r, "UploadCustomRules")
		sealedExtra = readCookie(r, "UploadCustomSealedRules")
		product = readCookie(r, "UploadCustomSealedProduct")
		kind = readCookie(r, "UploadCustomSealedKind")
	}
	if !customBuylist {
		return nil
	}
	singles := [6]string{
		getUploadSetting(r, "customrate", "UploadCustomRate"),
		getUploadSetting(r, "customminprice", "UploadCustomMinPrice"),
		getUploadSetting(r, "customseller", "UploadCustomBuyer"),
		fallback,
	}
	sealed := [6]string{
		getUploadSetting(r, "customsealedrate", "UploadCustomSealedRate"),
		getUploadSetting(r, "customsealedminprice", "UploadCustomSealedMinPrice"),
		getUploadSetting(r, "customsealedseller", "UploadCustomSealedBuyer"),
		sealedFallback,
		product,
		kind,
	}
	limit := customBuylistRulesMax(verifiedSignature(r))
	return slices.Concat(
		parseCustomBuylistRules(singles, extra, limit, false),
		parseCustomBuylistRules(sealedFirstRule(singles, sealed), sealedExtra, limit, true),
	)
}

// uploadCustomBuylistEntries is what the first rule covering one card or
// sealed product that applies to it prices it off, and that rule as
// processEntry takes it: one rule a call, since processEntry ANDs the rules
// it is given and keeps the lowest of the inventory prices it is handed
// again.
func uploadCustomBuylistEntries(b *matcher.Backend, refs []customBuylistRef, cardID string) ([]mtgban.InventoryEntry, EntryRule) {
	rule := EntryRule{SkipSets: customBuylistSkipSets, SkipOversized: true, ReleasedBy: time.Now().Add(-customBuylistMinAge)}
	co, err := b.GetUUID(cardID)
	if err != nil {
		return nil, rule
	}
	for _, ref := range refs {
		if !ref.rule.covers(co) {
			continue
		}
		entries := ref.reference(cardID)
		// The rule applies to the first priced listing, as processEntry reads it
		first := slices.IndexFunc(entries, func(e mtgban.InventoryEntry) bool { return !unpriced(e.Price) })
		if first < 0 || entries[first].Price < ref.rule.minPrice {
			continue
		}
		rule.MinPrice = ref.rule.minPrice
		rule.Rate = ref.rule.at(co).rate
		if ref.isIndex {
			// One price whatever the grade, so it names none for getPrice
			entries = []mtgban.InventoryEntry{entries[first]}
			entries[0].Conditions = ""
		}
		return entries, rule
	}
	return nil, rule
}

// writePricesCSV answers with the upload's prices as a CSV, adding to them in
// place the CSV index prices the reader keeps enabled. When it fails it drops
// the download headers, so the caller can answer with a page.
func writePricesCSV(w http.ResponseWriter, r *http.Request, b *matcher.Backend, p *prices, st uploadSettings, selected uploadStores, ids uploadIDs, prices uploadPrices, uploadedData []UploadEntry) error {
	csvName := "ban_prices"
	if scope := r.FormValue("csvscope"); scope == "singles" || scope == "sealed" {
		csvName += "_" + scope
	}
	setCSVDownloadHeaders(w, csvName+".csv")

	// Search for the csv-specific indexes that were left enabled
	// (skip the dump when there are no singles)
	var csvIndexKeys []string
	for _, key := range UploadIndexKeysCSV {
		if slices.Contains(selected.enabledIndexKeys, key) {
			csvIndexKeys = append(csvIndexKeys, key)
		}
	}
	indexResults := map[string]map[string]*BanPrice{}
	if len(ids.cardIDs) > 0 && len(csvIndexKeys) > 0 {
		indexResults = getSellerPrices(b, p, "", "", csvIndexKeys, "", ids.cardIDs, "", false, ids.shouldCheckForConditions, false, uploadTagName)
	}

	// Copy these index prices in the final results
	for _, cardID := range ids.cardIDs {
		for _, index := range csvIndexKeys {
			if prices.results[cardID] == nil {
				prices.results[cardID] = map[string]*BanPrice{}
			}
			prices.results[cardID][index] = indexResults[cardID][index]
		}
	}

	csvWriter := csv.NewWriter(w)
	err := SimplePrice2CSV(b, p, csvWriter, prices.results, uploadedData, nil, st.preferFlavor)
	if err != nil {
		dropDownloadHeaders(w)
	}
	return err
}

// uploadIndexes are the index stores an upload's singles and sealed products
// are compared against, and their prices.
type uploadIndexes struct {
	keys       []string
	sealedKeys []string
	results    map[string]map[string]*BanPrice
}

// fetchUploadIndexes looks up the index prices of the upload's singles, the
// comparison price included, and of its sealed products, leaving out in
// retail mode a sealed index that is also a selected store.
func fetchUploadIndexes(b *matcher.Backend, p *prices, blMode bool, st uploadSettings, selected uploadStores, ids uploadIDs, prices uploadPrices) uploadIndexes {
	var indexKeys []string
	indexResults := map[string]map[string]*BanPrice{}

	if len(ids.cardIDs) > 0 {
		indexKeys = UploadIndexKeys
		if !slices.Contains(indexKeys, st.altPriceSource) {
			indexKeys = append(indexKeys, st.altPriceSource)
		}
		indexResults = getSellerPrices(b, p, "", "", indexKeys, "", ids.cardIDs, "", false, ids.shouldCheckForConditions, false, uploadTagName)
	}

	// An index that is also a selected store (TCGSealed) already gets its
	// own column in retail mode, so drop it here to avoid listing it twice
	var sealedIndexKeys []string
	for _, key := range selected.enabledSealedIndexKeys {
		if !blMode && slices.Contains(prices.enabledSealedStores, key) {
			continue
		}
		sealedIndexKeys = append(sealedIndexKeys, key)
	}

	// Fetch sealed index prices
	if len(ids.sealedProductIDs) > 0 && len(sealedIndexKeys) > 0 {
		mergePrices(indexResults, getSellerPrices(b, p, "", "", sealedIndexKeys, "", ids.sealedProductIDs, "", false, false, true, uploadTagName))
	}

	return uploadIndexes{
		keys:       indexKeys,
		sealedKeys: sealedIndexKeys,
		results:    indexResults,
	}
}

// mergePrices adds every price in src to dst, card by card and store by
// store.
func mergePrices(dst, src map[string]map[string]*BanPrice) {
	for cardID, stores := range src {
		if dst[cardID] == nil {
			dst[cardID] = map[string]*BanPrice{}
		}
		maps.Copy(dst[cardID], stores)
	}
}

func sortResults(b *matcher.Backend, reprintParents map[string]string, uploadedData []UploadEntry, optimizedResults map[string][]OptimizedUploadEntry, sorting string) {
	// The card-data sorts below order both the uploaded rows and every
	// per-store optimized list, so resolve the ids of both up front.
	resolveUploadSortingData := func() map[string]*SortingData {
		cardIDs := make([]string, 0, len(uploadedData))
		for i := range uploadedData {
			cardIDs = append(cardIDs, uploadedData[i].CardID)
		}
		for _, entries := range optimizedResults {
			for i := range entries {
				cardIDs = append(cardIDs, entries[i].CardID)
			}
		}
		return resolveSortingData(b, cardIDs)
	}

	switch sorting {
	case "highprice":
		sort.Slice(uploadedData, func(i, j int) bool {
			return uploadedData[i].OriginalPrice > uploadedData[j].OriginalPrice
		})

		for store := range optimizedResults {
			sort.Slice(optimizedResults[store], func(i, j int) bool {
				return optimizedResults[store][i].BestPrice > optimizedResults[store][j].BestPrice
			})
		}
	case "alphabetical":
		sortData := resolveUploadSortingData()
		sort.Slice(uploadedData, func(i, j int) bool {
			return cmpSetsAlphabetical(sortData[uploadedData[i].CardID], sortData[uploadedData[j].CardID])
		})

		for store := range optimizedResults {
			sort.Slice(optimizedResults[store], func(i, j int) bool {
				return cmpSetsAlphabetical(sortData[optimizedResults[store][i].CardID], sortData[optimizedResults[store][j].CardID])
			})
		}
	case "setalpha":
		sortData := resolveUploadSortingData()
		fileReprintsUnderParent(sortData, reprintParents)
		sort.Slice(uploadedData, func(i, j int) bool {
			return cmpSetsAlphabeticalSet(sortData[uploadedData[i].CardID], sortData[uploadedData[j].CardID])
		})

		for store := range optimizedResults {
			sort.Slice(optimizedResults[store], func(i, j int) bool {
				return cmpSetsAlphabeticalSet(sortData[optimizedResults[store][i].CardID], sortData[optimizedResults[store][j].CardID])
			})
		}
	case "setchrono":
		sortData := resolveUploadSortingData()
		sort.Slice(uploadedData, func(i, j int) bool {
			return cmpSets(sortData[uploadedData[i].CardID], sortData[uploadedData[j].CardID])
		})

		for store := range optimizedResults {
			sort.Slice(optimizedResults[store], func(i, j int) bool {
				return cmpSets(sortData[optimizedResults[store][i].CardID], sortData[optimizedResults[store][j].CardID])
			})
		}
	case "highspread":
		for store := range optimizedResults {
			sort.Slice(optimizedResults[store], func(i, j int) bool {
				return optimizedResults[store][i].Spread > optimizedResults[store][j].Spread
			})
		}
	case "profitability":
		for store := range optimizedResults {
			sort.Slice(optimizedResults[store], func(i, j int) bool {
				if optimizedResults[store][i].Spread < 0 || optimizedResults[store][j].Spread < 0 {
					return optimizedResults[store][i].Spread > optimizedResults[store][j].Spread
				}
				// Profitability is how far the offer falls short of the base
				// price, so the comparison is reversed. An offer at or over
				// the base scores zero: those lead, the highest factor first.
				if optimizedResults[store][i].Profitability != optimizedResults[store][j].Profitability {
					return optimizedResults[store][i].Profitability < optimizedResults[store][j].Profitability
				}
				return optimizedResults[store][i].Spread > optimizedResults[store][j].Spread
			})
		}
	}
}

// sortStoreOrder lays each buylist store's table out in the order its
// invoice lists cards (internal/storeorder), leaving a store with no order
// of its own as it came.
func sortStoreOrder(b *matcher.Backend, p *prices, optimizedResults map[string][]OptimizedUploadEntry) {
	for store, entries := range optimizedResults {
		if !storeorder.Ordered(store) {
			continue
		}
		bl, err := p.vendorBuylist(store)
		if err != nil {
			continue
		}
		rows := map[string]storeorder.Row{}
		for _, entry := range entries {
			var fields map[string]string
			offers := bl[entry.CardID]
			i := pricedEntry(offers, mtgban.NM)
			if i >= 0 {
				fields = offers[i].CustomFields
			}
			rows[entry.CardID] = storeorder.For(b, store, entry.CardID, fields)
		}
		slices.SortStableFunc(entries, func(x, y OptimizedUploadEntry) int {
			return storeorder.Compare(store, rows[x.CardID], rows[y.CardID])
		})
	}
}

// sortTie is what sortResults orders a row by: rows with the same one are a
// tie. Under a card-data sort only the same printing ties.
type sortTie struct {
	first, second float64
	id            string
}

// uploadedTie is the row's tie under sorting, false where sortResults
// leaves the rows as uploaded.
func uploadedTie(entry UploadEntry, sorting string) (sortTie, bool) {
	switch sorting {
	case "highprice":
		return sortTie{first: entry.OriginalPrice}, true
	case "alphabetical", "setalpha", "setchrono":
		return sortTie{id: entry.CardID}, true
	}
	return sortTie{}, false
}

// optimizedTie is the optimized row's tie under sorting, false where
// sortResults leaves the rows as they came.
func optimizedTie(entry OptimizedUploadEntry, sorting string) (sortTie, bool) {
	switch sorting {
	case "highprice":
		return sortTie{first: entry.BestPrice}, true
	case "highspread":
		return sortTie{first: entry.Spread}, true
	case "profitability":
		// A negative spread is ordered by the spread alone
		if entry.Spread < 0 {
			return sortTie{first: entry.Spread}, true
		}
		return sortTie{first: entry.Profitability, second: entry.Spread}, true
	case "alphabetical", "setalpha", "setchrono", "storeorder":
		return sortTie{id: entry.CardID}, true
	}
	return sortTie{}, false
}

// numberSortTies gives each row sortResults ordered its tie group, from 1 in
// SortLead, for the page's tie-breakers to sort within. A group is numbered
// where its first row stands: a card-data sort can interleave one printing's
// rows with another's it calls equal.
func numberSortTies(uploadedData []UploadEntry, optimizedResults map[string][]OptimizedUploadEntry, sorting string) {
	groups := map[sortTie]int{}
	for i := range uploadedData {
		tie, sorted := uploadedTie(uploadedData[i], sorting)
		if !sorted {
			break
		}
		if groups[tie] == 0 {
			groups[tie] = len(groups) + 1
		}
		uploadedData[i].SortLead = groups[tie]
	}

	for _, entries := range optimizedResults {
		groups = map[sortTie]int{}
		for i := range entries {
			tie, sorted := optimizedTie(entries[i], sorting)
			if !sorted {
				break
			}
			if groups[tie] == 0 {
				groups[tie] = len(groups) + 1
			}
			entries[i].SortLead = groups[tie]
		}
	}
}

func getPrice(banPrice *BanPrice, conds mtgban.Condition) float64 {
	if banPrice == nil {
		return 0
	}

	var price float64

	// Check sealed price first
	if banPrice.Sealed > 0 {
		return banPrice.Sealed
	}

	// Grab the correct Price
	if conds == "" {
		price = banPrice.Regular
		if price == 0 {
			price = banPrice.Foil
			if price == 0 {
				price = banPrice.Etched
			}
		}
	} else {
		grade := string(conds)
		price = banPrice.Conditions.Get(grade)
		if price == 0 {
			price = banPrice.Conditions.Get(grade + "_foil")
			if price == 0 {
				price = banPrice.Conditions.Get(grade + "_etched")
			}
		}
		// A source with no grades of its own carries one price, filed under
		// whatever condition its scraper happens to use - the TCGplayer
		// indexes file everything under "NM". Asking it for the grade in
		// hand finds nothing, which is not the same answer as a store that
		// lists per grade and does not stock this one, so fall back to the
		// flat price rather than report it as unavailable.
		//
		// Cond is what tells them apart: processEntry stamps it from the
		// entry only for a source that reports a real grade, so an empty one
		// means there is a single price here whatever the caller asked for.
		// Conditions cannot answer this - it is built for any source once
		// conditions are requested at all, an index included, so testing it
		// for nil never fired for the sources this fallback is here for.
		if price == 0 && banPrice.Cond == "" {
			price = banPrice.Regular
			if price == 0 {
				price = banPrice.Foil
				if price == 0 {
					price = banPrice.Etched
				}
			}
		}
	}

	return price
}

// Apply multiplier and max cap to a quantity
func adjustQty(qty, multiplier, maxQty int) int {
	qty *= multiplier
	if maxQty > 0 && qty > maxQty {
		qty = maxQty
	}
	return qty
}

// exportCapKey names the copies an export caps together, as the optimizer
// lists them: a card's loose lines in a grade, and apart from them its
// copies opened from any product.
func exportCapKey(e *UploadEntry) string {
	return e.CardID + string(e.OriginalCondition) + strconv.FormatBool(e.UnpackedFrom != "")
}

// capShared is how many of qty copies fit under maxQty after the copies
// already taken under key, which it adds them to.
func capShared(taken map[string]int, key string, qty, maxQty int) int {
	had := taken[key]
	qty = adjustQty(had+qty, 1, maxQty) - had
	taken[key] = had + qty
	return qty
}

// unpackableSealed counts the rows that hold a decklist, which is what decides
// whether the results offer to open them. Counting rather than opening: the
// answer is wanted on every result page, the contents only when asked for.
func unpackableSealed(b *matcher.Backend, entries []UploadEntry) int {
	var n int
	for _, entry := range entries {
		// A product already opened is not one left to open, so the offer goes
		// away once it has been taken rather than inviting a second round.
		if entry.CardID == "" || entry.Unpacked {
			continue
		}
		co, err := b.GetUUID(entry.CardID)
		if err != nil || !co.Sealed {
			continue
		}
		if sealed.HasDecklist(b, co.SetCode, co.UUID) {
			n++
		}
	}
	return n
}

// unpackSealed answers what is inside the sealed products of an upload: every
// product holding a decklist, and the cards it holds. Everything else is left
// out - the loose cards, the products with nothing to open, the rows that did
// not match.
//
// Dropping the rest is what makes the answer readable. Kept, a card held loose
// as well as inside a box would arrive as two of that card, which is true of
// the collection and says nothing about the box; a reader comparing the number
// against the product would find it does not add up. The whole-collection view
// is the one the reader already had, a click away.
//
// Only what a product is guaranteed to contain: sealed.ProductDecklist walks
// the decks, the cards filed beside them, and nested sealed within those, but
// never the packs - a booster's contents are drawn when it is opened and are
// nobody's to list beforehand. So a booster box is not opened here, and not shown either:
// it has nothing to say about its contents.
//
// Quantities travel into the contents: two of a precon is two of every card in
// it. Duplicates are left to MergeIdenticalEntries, which the caller runs next
// and which already knows how to add a card to itself - two precons sharing a
// staple hold two of it.
//
// The rows stop at maxPackedRows, as a posted list does, and cut says when a
// product was left closed for it.
func unpackSealed(b *matcher.Backend, entries []UploadEntry) (out []UploadEntry, cut bool) {
	for _, entry := range entries {
		co, err := b.GetUUID(entry.CardID)
		if entry.CardID == "" || entry.Unpacked || err != nil || !co.Sealed ||
			!sealed.HasDecklist(b, co.SetCode, co.UUID) {
			continue
		}

		picks, err := sealed.ProductDecklist(b, co.SetCode, co.UUID)
		if err != nil || len(picks) == 0 {
			continue
		}
		if len(out)+1+len(picks) > maxPackedRows {
			cut = true
			break
		}

		qty := entry.Quantity
		if qty < 1 {
			qty = 1
		}

		// The product stays, marked as opened, so the cards below it have a
		// provenance. Ahead of them, since that is the order it reads in.
		opened := entry
		opened.Unpacked = true
		out = append(out, opened)

		for _, pick := range picks {
			// The condition and the price came off the product and say
			// nothing about a card inside it. What the product was is worth
			// keeping though: it is the one thing a card in this list has
			// that an uploaded one does not, and Notes is where a row's own
			// words already travel to the export.
			out = append(out, UploadEntry{
				CardID:           pick,
				HasQuantity:      true,
				Quantity:         qty,
				Notes:            co.Name,
				UnpackedFrom:     co.UUID,
				UnpackedQuantity: qty,
			})
		}
	}

	// Nothing opened, nothing to say: hand the list back as it arrived. The
	// setting asks for this on every upload, so a list with no product in it
	// - or none that can be opened - would otherwise come back empty, which
	// answers a question nobody asked.
	if len(out) == 0 {
		return entries, cut
	}

	return out, cut
}

// withoutOpenedProducts drops the products an unpacked list opened, leaving
// only the cards. See the call site for why the exports want that and the page
// does not.
func withoutOpenedProducts(entries []UploadEntry) []UploadEntry {
	out := make([]UploadEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.Unpacked {
			continue
		}
		out = append(out, entry)
	}

	return out
}

// restoreOpenedProducts puts back the products an unpacked page does not post.
// Its sections are headed by the box and its rows are only the cards that came
// out of one, so a re-submission - a reload, a printing picked, an export -
// carried the contents and lost what they were the contents of.
//
// Every card names its product and says how many were opened, which is all the
// row needs: the same row the unpacking made, marked as opened and counting
// for nothing, priced by uuid like any other. Rebuilding it here rather than
// posting it keeps the box out of the exports, where it would otherwise turn
// up beside its own contents.
func restoreOpenedProducts(entries []UploadEntry) []UploadEntry {
	present := map[string]bool{}
	for _, entry := range entries {
		if entry.Unpacked {
			present[entry.CardID] = true
		}
	}

	out := make([]UploadEntry, 0, len(entries))
	for _, entry := range entries {
		product := entry.UnpackedFrom
		if product != "" && !present[product] {
			present[product] = true
			quantity := entry.UnpackedQuantity
			if quantity < 1 {
				quantity = 1
			}
			out = append(out, UploadEntry{
				CardID:      product,
				Unpacked:    true,
				HasQuantity: true,
				Quantity:    quantity,
			})
		}
		out = append(out, entry)
	}

	return out
}

// splitRows unpacks the row list a page of results posts back: one line per
// row, tab-separated, in the order loadHashes reads them.
//
// It travels as a single form value rather than as five parallel arrays
// because the form parser counts values, not bytes. Go stops at 10,000 of them
// and hands back an empty form - not a truncated one - so five values a row
// put the ceiling at 2,000 rows, which a handful of opened precons clears on
// its own. What came back then was the uploader, as though the request had
// carried nothing at all, which is exactly what the handler saw.
//
// The arrays are still read when this is absent: a hash transfer from search
// or the newspaper posts those. Search cuts its list to MaxUploadTransfer to
// stay under the ceiling; the newspaper's lists never come near it.
//
// The rows stop at maxPackedRows, and cut says when they did: only the
// body cap bounded them, about 250k lines, and the hash path has no row
// cap of its own.
func splitRows(packed string) (hashes, qtys, cond, prices, notes, from, fromQtys []string, cut bool) {
	for line := range strings.SplitSeq(packed, "\n") {
		if line == "" {
			continue
		}
		if len(hashes) >= maxPackedRows {
			cut = true
			break
		}

		// Positional, and short lines are padded: a column added here is a
		// column an older page simply does not send.
		fields := strings.SplitN(line, "\t", 7)
		for len(fields) < 7 {
			fields = append(fields, "")
		}

		hashes = append(hashes, fields[0])
		qtys = append(qtys, fields[1])
		cond = append(cond, fields[2])
		prices = append(prices, fields[3])
		notes = append(notes, fields[4])
		from = append(from, fields[5])
		fromQtys = append(fromQtys, fields[6])
	}

	return hashes, qtys, cond, prices, notes, from, fromQtys, cut
}

func loadHashes(hashes, qtys, cond, prices, notes, from, fromQtys []string) ([]UploadEntry, error) {
	var uploadEntries []UploadEntry

	for i := range hashes {
		entry := UploadEntry{
			CardID: hashes[i],
		}

		if len(qtys) > i {
			qty, err := strconv.Atoi(qtys[i])
			entry.HasQuantity = err == nil && qty > 0
			entry.Quantity = qty
		}

		if len(cond) > i {
			entry.OriginalCondition = mtgban.Condition(cond[i])
		}

		// A market price the row's owner never set is posted back with an
		// "m" after it
		if len(prices) > i {
			price, isMarket := strings.CutSuffix(prices[i], "m")
			entry.OriginalPrice, _ = strconv.ParseFloat(price, 64)
			entry.PriceIsMarket = isMarket && entry.OriginalPrice != 0
		}

		// Carried so a row keeps what it knows about itself across a
		// re-submission - which is how an unpacked card still says which
		// product it came out of once the results are exported.
		if len(notes) > i {
			entry.Notes = notes[i]
		}

		// And which product that was, so the sections can be rebuilt rather
		// than flattened every time the page posts itself back.
		if len(from) > i {
			entry.UnpackedFrom = from[i]
		}
		if len(fromQtys) > i {
			opened, err := strconv.Atoi(fromQtys[i])
			if err == nil {
				entry.UnpackedQuantity = opened
			}
		}

		// Force a quantity to be set to avoid empty values in the UI
		if !entry.HasQuantity {
			entry.HasQuantity = true
			entry.Quantity = 1
		}

		uploadEntries = append(uploadEntries, entry)
	}

	return uploadEntries, nil
}

// moxfieldURL builds the proxy URL for a Moxfield deck, binder or
// collection link from its kind and id alone, so a sub-page such as
// /decks/<id>/primer fetches the deck. Checking the id is what keeps "..",
// even encoded, from walking the fetch anywhere on the proxy host.
func moxfieldURL(proxyBase, link string) (string, error) {
	parts := strings.Split(link, "/")
	if len(parts) < 3 || parts[0] != "" || !isURLID(parts[2]) {
		return "", errors.New("invalid Moxfield deck URL")
	}
	switch parts[1] {
	case "decks", "binders", "collection":
	default:
		return "", errors.New("invalid Moxfield deck URL")
	}

	base, err := url.Parse(proxyBase)
	if err != nil {
		return "", errors.New("invalid Moxfield uploader configuration")
	}
	base.Path = path.Join(base.Path, parts[1], parts[2])
	return base.String(), nil
}

// isURLID reports whether s is a non-empty run of the base64url characters
// Moxfield and Google Sheets ids are made of.
func isURLID(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

func loadMoxfield(ctx context.Context, b *matcher.Backend, link string, maxRows int) ([]UploadEntry, string, error) {
	var uploadEntries []UploadEntry

	moxURL, err := moxfieldURL(Infrastructure().Uploader["moxfield"], link)
	if err != nil {
		return nil, "", err
	}

	items, deckName, err := moxfield.Load(ctx, moxURL, maxRows)
	if err != nil {
		return nil, "", fmt.Errorf("failed to fetch Moxfield deck: %w", err)
	}

	for _, item := range items {
		cardID, err := resolveMoxItem(b, item)
		entry := UploadEntry{
			Card: matcher.InputCard{
				Name: item.Name,
				Foil: item.IsFoil,
			},
			HasQuantity:       true,
			Quantity:          item.Quantity,
			CardID:            cardID,
			MismatchError:     err,
			OriginalPrice:     item.Price,
			OriginalCondition: item.Condition,
		}
		uploadEntries = append(uploadEntries, entry)
	}

	return uploadEntries, deckName, nil
}

func loadManabox(ctx context.Context, b *matcher.Backend, link string, maxRows int) ([]UploadEntry, string, error) {
	items, deckName, err := manabox.Load(ctx, link, maxRows)
	if err != nil {
		return nil, "", fmt.Errorf("failed to fetch ManaBox deck: %w", err)
	}

	var uploadEntries []UploadEntry
	for _, item := range items {
		uploadEntries = append(uploadEntries, scryfallEntry(b, item.ScryfallID, item.Name, item.Quantity, item.IsFoil, item.IsEtched))
	}

	return uploadEntries, deckName, nil
}

// scryfallEntry is the upload row of a deck link's card, matched by its
// Scryfall id. It keeps the name the site gave it, which is all an unmatched
// row has to show.
func scryfallEntry(b *matcher.Backend, scryfallID, name string, quantity int, foil, etched bool) UploadEntry {
	cardID, err := b.MatchID(scryfallID, foil, etched)
	return UploadEntry{
		Card: matcher.InputCard{
			Name: name,
			Foil: foil,
		},
		HasQuantity:   true,
		Quantity:      quantity,
		CardID:        cardID,
		MismatchError: err,
	}
}

func loadArchidekt(ctx context.Context, b *matcher.Backend, link string, maxRows int) ([]UploadEntry, string, error) {
	items, deckName, err := archidekt.Load(ctx, link, maxRows)
	if err != nil {
		return nil, "", fmt.Errorf("failed to fetch Archidekt deck: %w", err)
	}

	var uploadEntries []UploadEntry
	for _, item := range items {
		uploadEntries = append(uploadEntries, scryfallEntry(b, item.ScryfallID, item.Name, item.Quantity, item.IsFoil, item.IsEtched))
	}

	return uploadEntries, deckName, nil
}

func loadCubeCobra(ctx context.Context, b *matcher.Backend, link string, maxRows int) ([]UploadEntry, string, error) {
	items, cubeName, err := cubecobra.Load(ctx, link, maxRows)
	if err != nil {
		return nil, "", fmt.Errorf("failed to fetch CubeCobra cube: %w", err)
	}

	var uploadEntries []UploadEntry
	for _, item := range items {
		uploadEntries = append(uploadEntries, scryfallEntry(b, item.ScryfallID, item.Name, 1, item.IsFoil, item.IsEtched))
	}

	return uploadEntries, cubeName, nil
}

func loadMythicTools(ctx context.Context, b *matcher.Backend, link string, maxRows int) ([]UploadEntry, string, error) {
	items, listName, err := mythictools.Load(ctx, link, maxRows)
	if err != nil {
		return nil, "", fmt.Errorf("failed to fetch Mythic Tools list: %w", err)
	}

	var uploadEntries []UploadEntry
	for _, item := range items {
		entry := scryfallEntry(b, item.ScryfallID, item.Name, item.Quantity, item.IsFoil, item.IsEtched)
		entry.OriginalCondition = item.Condition
		uploadEntries = append(uploadEntries, entry)
	}

	return uploadEntries, listName, nil
}

// loadCollectr fetches a public Collectr showcase (through the configured
// proxy, which carries a browser TLS fingerprint - direct fetches from
// datacenter IPs get blocked by Cloudflare) and matches its products.
func loadCollectr(ctx context.Context, b *matcher.Backend, link string, maxRows int) ([]UploadEntry, string, error) {
	proxyBase := Infrastructure().Uploader["collectr"]
	if proxyBase == "" {
		return nil, "", errors.New("no Collectr proxy is configured")
	}

	items, err := collectr.Load(ctx, proxyBase, link, b.Game, maxRows)
	if err != nil {
		return nil, "", fmt.Errorf("failed to fetch Collectr showcase: %w", err)
	}

	var uploadEntries []UploadEntry
	for _, item := range items {
		var cardID string
		var matchErr error

		// Try matching via TCGplayer product ID first
		uuid := b.ConvertID(matcher.IDSpaceTCGplayer, item.ProductID)
		if uuid != "" {
			cardID, matchErr = b.MatchID(uuid, item.IsFoil)
		}

		// Fall back to name-based matching
		if cardID == "" {
			if item.IsSealed {
				// Search sealed products by name
				results, err := b.SearchSealedEquals(item.Name)
				if err != nil {
					// Try a looser search
					results, err = b.SearchSealedContains(item.Name)
				}
				if err != nil {
					matchErr = err
				} else if len(results) > 0 {
					cardID = results[0]
				}
			} else {
				card := matcher.InputCard{
					Name:      item.Name,
					Edition:   item.SetName,
					Variation: item.Number,
					Foil:      item.IsFoil,
				}
				cardID, matchErr = b.Match(&card)
			}
		}

		entry := UploadEntry{
			Card: matcher.InputCard{
				Name:    item.Name,
				Edition: item.SetName,
				Foil:    item.IsFoil,
			},
			HasQuantity:       true,
			Quantity:          item.Quantity,
			CardID:            cardID,
			MismatchError:     matchErr,
			OriginalPrice:     item.Price,
			OriginalCondition: item.Condition,
		}
		uploadEntries = append(uploadEntries, entry)
	}

	// The showcase handle doubles as the display name
	handle, _ := collectr.ParseShowcaseURL(link)
	return uploadEntries, handle, nil
}

// resolveMoxItem resolves a Moxfield item to a uuid. Most items carry a
// scryfall id; deck per-copy printings carry name plus set and collector
// number instead, resolved through the set catalog with the finish applied
// on top.
func resolveMoxItem(b *matcher.Backend, item moxfield.Item) (string, error) {
	if item.ScryfallID != "" {
		return b.MatchID(item.ScryfallID, item.IsFoil, item.IsEtched)
	}

	printings := b.MatchWithNumber(item.Name, strings.ToUpper(item.SetCode), item.Number)
	if len(printings) == 0 {
		return "", fmt.Errorf("unknown printing %s (%s) %s", item.Name, item.SetCode, item.Number)
	}
	return b.MatchID(printings[0].UUID, item.IsFoil, item.IsEtched)
}

// tcgCollectionClient gives up on a stalled TCGplayer rather than holding
// the upload, and retries nothing, so one that is down fails at once.
var tcgCollectionClient = mtgban.NewHTTPClient(
	mtgban.WithHTTPTimeout(30*time.Second),
	mtgban.WithHTTPRetries(0),
	mtgban.WithHTTPErrorHandler(retryablehttp.PassthroughErrorHandler),
)

// maxCollectionPage is the cap the other importers read a vendor's answer
// under.
const maxCollectionPage = 32 << 20

func loadCollection(ctx context.Context, parser *docparse.Parser, link string, maxRows int) ([]UploadEntry, string, error) {
	// Re-validate the URL locally rather than trusting the caller's host
	// switch: parse it here and require the exact TCGplayer store host so
	// the request target can't be pointed at an arbitrary (e.g. internal)
	// address. This also gives the static analyzer a sanitizer it can see.
	u, err := url.Parse(link)
	if err != nil {
		return nil, "", errors.New("unsupported URL")
	}
	if u.Scheme != "https" || u.Host != "store.tcgplayer.com" {
		return nil, "", errors.New("unsupported URL")
	}
	_, collectionID, found := strings.Cut(u.Path, "/collection/view/")
	collectionID, _, _ = strings.Cut(collectionID, "/")
	if !found || !isURLID(collectionID) {
		return nil, "", errors.New("unsupported URL")
	}

	// TCGplayer refuses datacenter IPs, so where a proxy is configured the
	// page is fetched through it
	target := u.String()
	proxyBase := Infrastructure().Uploader["tcgplayer"]
	if proxyBase != "" {
		target = strings.TrimSuffix(proxyBase, "/") + "/" + collectionID
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return nil, "", err
	}
	resp, err := tcgCollectionClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("could not load the TCGplayer collection (%s)", resp.Status)
	}

	// Read whole before parsing, since a cut-off page would parse as fewer rows
	page, err := io.ReadAll(io.LimitReader(resp.Body, maxCollectionPage+1))
	if err != nil {
		return nil, "", err
	}
	if len(page) > maxCollectionPage {
		return nil, "", fmt.Errorf("collection page larger than %d bytes", maxCollectionPage)
	}

	return readCollectionPage(parser, bytes.NewReader(page), maxRows)
}

// readCollectionPage parses a TCGplayer collection page: its title, and its
// table's rows under the header the page gives them.
func readCollectionPage(parser *docparse.Parser, body io.Reader, maxRows int) ([]UploadEntry, string, error) {
	doc, err := goquery.NewDocumentFromReader(body)
	if err != nil {
		return nil, "", err
	}

	// The page title names the collection ("<owner>'s Collection")
	collectionName := strings.TrimSpace(doc.Find("title").First().Text())
	if idx := strings.Index(collectionName, "|"); idx > 0 {
		collectionName = strings.TrimSpace(collectionName[:idx])
	}

	var header []string
	doc.Find(`div[id="collectionContainer"] table thead`).Find("th").Each(func(i int, s *goquery.Selection) {
		header = append(header, s.Text())
	})
	// A collection that does not exist redirects to TCGplayer's home page
	if len(header) == 0 {
		return nil, "", errors.New("no TCGplayer collection found at this link")
	}

	indexMap, err := parser.ParseHeader(header)
	if err != nil {
		return nil, "", err
	}

	var uploadEntries []UploadEntry
	doc.Find(`div[id="collectionContainer"] table tbody`).Find("tr").EachWithBreak(func(i int, s *goquery.Selection) bool {
		if i >= maxRows {
			return false
		}

		record := make([]string, len(header))
		// Cells past the header have no column to go in
		s.Find("td").Each(func(i int, se *goquery.Selection) {
			if i < len(record) {
				record[i] = se.Text()
			}
		})

		// Look for the tcgplayer Id
		var tcgID string
		trID, _ := s.Attr("id")
		fields := strings.Split(trID, "_")
		if len(fields) > 1 {
			tcgID = fields[1]
		}

		// Override header map and save relevant fields, where the header has
		// the columns of the page's own layout; the override is this row's
		// alone, so a later row with no known id reads the page's header
		rowMap := indexMap
		if len(record) > 5 && parser.Backend.ConvertID(matcher.IDSpaceTCGplayer, tcgID) != "" {
			record[5] = tcgID

			record[2] = "Normal"
			if strings.Contains(s.Find("td").Text(), "[Foil]") {
				record[2] = "Foil"
			}

			rowMap = maps.Clone(indexMap)
			rowMap["id"] = 5
			rowMap["printing"] = 2
		}

		res, err := parser.ParseRow(rowMap, record)
		if err != nil {
			return true
		}

		uploadEntries = append(uploadEntries, res)
		return true
	})

	return uploadEntries, collectionName, nil
}

// spreadsheetID is the id after /d/ in the path of a Google Sheets link,
// whatever page follows it. It goes into the Sheets API path unescaped.
func spreadsheetID(urlPath string) (string, error) {
	parts := strings.Split(strings.Trim(urlPath, "/"), "/")
	for i := 0; i+1 < len(parts); i++ {
		// A "Publish to web" link, /d/e/<pubid>/pubhtml, has no id the API takes
		if parts[i] == "d" && parts[i+1] == "e" {
			return "", errors.New("published Google Sheets links aren't supported, share the /d/<id>/edit link")
		}
		if parts[i] == "d" && isURLID(parts[i+1]) {
			return parts[i+1], nil
		}
	}
	return "", errors.New("invalid Google Sheets URL")
}

// maxSpreadsheet is the cap the other importers read a vendor's answer under.
const maxSpreadsheet = 32 << 20

// sheetsTransport ends the Sheets library's requests with ctx, which the
// library takes none of, and caps the answer it reads whole.
type sheetsTransport struct {
	ctx  context.Context
	next http.RoundTripper
}

func (st sheetsTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(st.ctx)
	// Without the indentation more rows fit under the cap
	query := req.URL.Query()
	query.Set("prettyPrint", "false")
	req.URL.RawQuery = query.Encode()

	resp, err := st.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = http.MaxBytesReader(nil, resp.Body, maxSpreadsheet)
	return resp, nil
}

func loadSpreadsheet(ctx context.Context, parser *docparse.Parser, urlPath string, maxRows int) ([]UploadEntry, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client := *GoogleDocsClient
	client.Transport = sheetsTransport{ctx: ctx, next: GoogleDocsClient.Transport}
	service := spreadsheet.NewServiceWithClient(&client)

	hash, err := spreadsheetID(urlPath)
	if err != nil {
		return nil, "", err
	}
	spreadsheet, err := service.FetchSpreadsheet(hash)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, "", fmt.Errorf("spreadsheet larger than %d bytes", tooLarge.Limit)
	}
	if err != nil {
		return nil, "", err
	}

	docName := spreadsheet.Properties.Title

	sheetIndex := 0
	for i := 0; i < len(spreadsheet.Sheets); i++ {
		if strings.Contains(strings.ToLower(spreadsheet.Sheets[i].Properties.Title), "mtgban") {
			sheetIndex = i
			break
		}
	}

	sheet, err := spreadsheet.SheetByIndex(uint(sheetIndex))
	if err != nil {
		return nil, "", err
	}

	if len(sheet.Rows) == 0 {
		return nil, "", errors.New("empty xls file")
	}

	record := make([]string, len(sheet.Rows[0]))
	for i := range record {
		record[i] = sheet.Rows[0][i].Value
	}

	var i int
	indexMap, err := parser.ParseHeader(record)
	if errors.Is(err, ErrUploadDecklist) || errors.Is(err, ErrReloadFirstRow) {
		i-- // Parse the first line again
	} else if err != nil {
		return nil, "", err
	}

	var uploadEntries []UploadEntry
	for {
		i++
		if i > maxRows || i >= len(sheet.Rows) {
			break
		} else if len(record) > len(sheet.Rows[i]) {
			var res UploadEntry
			res.MismatchError = errors.New("wrong number of fields")
			uploadEntries = append(uploadEntries, res)
			continue
		}

		for j := range record {
			record[j] = sheet.Rows[i][j].Value
		}

		res, err := parser.ParseRow(indexMap, record)
		if err != nil {
			continue
		}

		uploadEntries = append(uploadEntries, res)
	}

	return uploadEntries, docName, nil
}

// loadUploadFile reads an uploaded file by its extension, in any case,
// except that a compound file is read as an .xls whatever it is named:
// excelize must never see one, and an .xls renamed .xlsx still loads.
func loadUploadFile(parser *docparse.Parser, file io.ReadSeeker, name string, maxRows int) ([]UploadEntry, error) {
	head := make([]byte, 8)
	n, err := io.ReadFull(file, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	name = strings.ToLower(name)
	switch {
	case xlsread.IsOLE(head[:n]), strings.HasSuffix(name, ".xls"):
		return loadOldXls(parser, file, maxRows)
	case strings.HasSuffix(name, ".xlsx"):
		return loadXlsx(parser, file, maxRows)
	}
	return loadCsv(parser, file, ',', maxRows)
}

func loadOldXls(parser *docparse.Parser, reader io.Reader, maxRows int) ([]UploadEntry, error) {
	// The reader works on the file in memory, which signing caps at
	// MaxUploadBodySize
	data, err := io.ReadAll(io.LimitReader(reader, MaxUploadBodySize+1))
	if err != nil {
		return nil, err
	} else if len(data) > MaxUploadBodySize {
		return nil, errors.New("xls file too large")
	}

	book, err := xlsread.Open(data)
	if errors.Is(err, xlsread.ErrEncrypted) {
		return nil, errors.New("this workbook is password-protected, save it without a password or as .csv")
	} else if err != nil {
		return nil, err
	}

	sheets := book.SheetNames()
	if len(sheets) == 0 {
		return nil, errors.New("empty xls file")
	}

	// Search for the possible main sheet
	sheetIndex := 0
	for i, sheet := range sheets {
		if strings.Contains(strings.ToLower(sheet), "mtgban") {
			sheetIndex = i
			break
		}
	}

	// The header and up to maxRows rows after it; a cell past the column cap
	// refuses the sheet, as loadXlsx refuses it
	rows, err := book.Rows(sheetIndex, maxRows+1, maxUploadColumns)
	var wide *xlsread.WideRowError
	if errors.As(err, &wide) {
		return nil, wideRowError(wide.Row, wide.Cols)
	} else if err != nil {
		return nil, err
	}

	n := 0
	return loadSheetRows(parser, func() ([]string, bool, error) {
		if n >= len(rows) {
			return nil, false, nil
		}
		n++
		return rows[n-1], true, nil
	}, maxRows)
}

func wideRowError(row, cols int) error {
	return fmt.Errorf("row %d has %d columns, more than the %d an upload can have", row, cols, maxUploadColumns)
}

func loadXlsx(parser *docparse.Parser, reader io.Reader, maxRows int) ([]UploadEntry, error) {
	// excelize hands any compound file to its decryptor, whose container
	// reader sizes slices from counts in the file. An .xlsx is a zip, so a
	// compound file is refused before it gets there.
	br := bufio.NewReader(reader)
	if head, _ := br.Peek(len(oleSignature)); bytes.Equal(head, oleSignature) {
		return nil, errors.New("this is an .xls or a password-protected workbook, save it as .xlsx or .csv")
	}

	// excelize spills a part over UnzipXMLSizeLimit to a temp file and
	// leaves it behind when the open fails, so each upload gets its own dir.
	tmpDir, err := os.MkdirTemp("", "xlsx-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	f, err := excelize.OpenReader(br, excelize.Options{
		UnzipSizeLimit:    xlsxUnzipSizeLimit,
		UnzipXMLSizeLimit: xlsxUnzipXMLSizeLimit,
		TmpDir:            tmpDir,
	})
	if f != nil {
		defer f.Close()
	}
	if err != nil {
		return nil, err
	}

	sheets := f.GetSheetList()
	if len(sheets) == 0 {
		return nil, errors.New("empty xlsx file")
	}

	// Search for the possible main sheet
	sheetIndex := 0
	for i, sheet := range sheets {
		if strings.Contains(strings.ToLower(sheet), "mtgban") {
			sheetIndex = i
			break
		}
	}

	// Rows are read one at a time, so a sheet longer than maxRows is never
	// held whole, as GetRows would.
	rows, err := f.Rows(sheets[sheetIndex])
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	// Next steps through every row number, blank ones included, so the
	// count is the row as the spreadsheet numbers it
	sheetRow := 0
	next := func() ([]string, bool, error) {
		if !rows.Next() {
			return nil, false, rows.Error()
		}
		sheetRow++
		row, err := rows.Columns()
		if err != nil {
			// GetRows stopped at the first row it could not read
			return nil, false, nil
		}
		if len(row) > maxUploadColumns {
			return nil, false, wideRowError(sheetRow, len(row))
		}
		return row, true, nil
	}

	return loadSheetRows(parser, next, maxRows)
}

// loadSheetRows parses a spreadsheet's header and the rows after it, up to
// maxRows. next returns the sheet's rows in order, blank ones included, and
// false once there are no more.
func loadSheetRows(parser *docparse.Parser, next func() ([]string, bool, error), maxRows int) ([]UploadEntry, error) {
	header, ok, err := next()
	if err != nil {
		return nil, err
	} else if !ok {
		return nil, errors.New("empty sheet")
	}

	var i int
	indexMap, err := parser.ParseHeader(header)
	if errors.Is(err, ErrUploadDecklist) || errors.Is(err, ErrReloadFirstRow) {
		i-- // Parse the first line again
	} else if err != nil {
		return nil, err
	}

	var uploadEntries []UploadEntry
	row := header
	for {
		i++
		if i > maxRows {
			break
		}
		if i > 0 {
			row, ok, err = next()
			if err != nil {
				return nil, err
			} else if !ok {
				break
			}
		}
		if len(row) > len(header) {
			var res UploadEntry
			res.MismatchError = errors.New("wrong number of fields")
			uploadEntries = append(uploadEntries, res)
			continue
		}

		res, err := parser.ParseRow(indexMap, row)
		if err != nil {
			continue
		}

		uploadEntries = append(uploadEntries, res)
	}

	return uploadEntries, nil
}

func loadCsv(parser *docparse.Parser, reader io.ReadSeeker, comma rune, maxRows int) ([]UploadEntry, error) {
	csvReader := csv.NewReader(reader)
	csvReader.ReuseRecord = true
	csvReader.Comma = comma

	// Enabled for maximum compatibility
	csvReader.LazyQuotes = true
	csvReader.FieldsPerRecord = -1 // allow variable number of fields per row

	// Load header
	first, err := csvReader.Read()
	if err == io.EOF {
		return nil, errors.New("empty input file")
	}
	// Support non-standard separator metadata IN the file
	if len(first) == 1 && strings.Contains(first[0], "sep") {
		fields := strings.Split(first[0], "=")
		if len(fields) > 1 && fields[1] != "" {
			csvReader.Comma = rune(fields[1][0])
		}
		// Re-read the header
		first, err = csvReader.Read()
	}
	if err != nil {
		LogPages["Upload"].Println("Error reading header:", err)
		return nil, errors.New("error reading file header")
	}
	LogPages["Upload"].Println("Found", len(first), "headers")

	// If there is a single element, parsing didn't work
	// try again with a different delimiter
	if len(first) == 1 && (comma == ',' || comma == '\t') {
		LogPages["Upload"].Println("Using a different delimiter for csv")
		_, err = reader.Seek(0, io.SeekStart)
		if err != nil {
			return nil, err
		}
		if comma == ',' {
			comma = '\t'
		} else if comma == '\t' {
			comma = ';'
		}
		return loadCsv(parser, reader, comma, maxRows)
	}

	indexMap, err := parser.ParseHeader(first)
	if errors.Is(err, ErrUploadDecklist) || errors.Is(err, ErrReloadFirstRow) {
		// Reload reader to catch the first name too
		_, suberr := reader.Seek(0, io.SeekStart)
		if suberr != nil {
			return nil, suberr
		}

		// Rebuild the reader as previously used
		csvReader = csv.NewReader(reader)
		csvReader.ReuseRecord = true
		csvReader.Comma = comma
		if comma != ',' {
			csvReader.LazyQuotes = true
		}

		if errors.Is(err, ErrUploadDecklist) {
			csvReader.Comma = '§' // fake comma to parse the whole line
			csvReader.LazyQuotes = true
			csvReader.FieldsPerRecord = 1
		}
	} else if err != nil {
		return nil, err
	}

	var i int
	var uploadEntries []UploadEntry
	for {
		i++
		if i > maxRows {
			break
		}

		record, err := csvReader.Read()
		if err == io.EOF {
			break
		} else if err != nil {
			// A parse error is about one line and the reader steps over it,
			// so the row is kept to say which line was dropped and the read
			// carries on. Anything else is the file itself failing - an
			// uploaded file over the memory limit is a temp file on disk,
			// and a temp file can stop being readable mid-read - and
			// csv.Reader answers with that same error for every row asked of
			// it afterwards. Carrying on there filled the list to maxRows
			// with one error repeated (15000 rows for an unlimited upload)
			// and handed it back as a successful upload, which the page then
			// blamed on the list being too long.
			var parseErr *csv.ParseError
			if !errors.As(err, &parseErr) {
				return nil, fmt.Errorf("could not read the file past line %d: %w", i, err)
			}
			var res UploadEntry
			res.MismatchError = err
			uploadEntries = append(uploadEntries, res)
			continue
		}

		res, err := parser.ParseRow(indexMap, record)
		if err != nil {
			continue
		}

		// Tweak the message to the format from csv errors
		if res.MismatchError != nil {
			res.MismatchError = fmt.Errorf("record on line %d: %s", i+1, res.MismatchError.Error())
		}

		uploadEntries = append(uploadEntries, res)
	}

	return uploadEntries, nil
}

// Redirect external URLs to the uploader (e.g. /https://store.tcgplayer.com/...)
// Go's ServeMux cleans // to / before the handler runs, so
// /https://host/path arrives as /https:/host/path
func UploadURLRedirect(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimPrefix(r.URL.RequestURI(), "/")
	log.Println(raw)
	// Restore the double slash that ServeMux cleaned
	raw = strings.Replace(raw, "https:/", "https://", 1)
	raw = strings.Replace(raw, "http:/", "http://", 1)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		http.Redirect(w, r, "/upload", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/upload?gdocURL="+url.QueryEscape(u.String()), http.StatusFound)
	observe(r, "upload.source", "url_prefix")
}
