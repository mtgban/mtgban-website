package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/auctionmatch"
	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/ebaylistings"
)

// ebaylistingsImport is the package of the eBay listings snapshot.
const ebaylistingsImport = "github.com/mtgban/mtgban-website/internal/ebaylistings"

// ebayStoreVar is the site's one store of eBay listings.
const ebayStoreVar = "ebayListingsStore"

// ebayUse is what one declaration does with the eBay listings, as counts by
// what it names: "import" for an import of the package, ebayStoreVar for the
// store variable, "ebaylistings.X" for each name the package exports, and
// "store.X" for each selector, a method or anything else, on an expression
// that holds a store.
type ebayUse map[string]int

// ebayUses are the only declarations outside internal/ebaylistings that touch
// the store or the package, with exactly those counts. The Graded page is the
// only page that reads the listings, through ebaylistings.For, and the job the
// only thing that loads and fills them.
var ebayUses = map[string]struct {
	use    ebayUse
	reason string
}{
	"ebaylistings_setting.go|<package>": {ebayUse{"import": 1, ebayStoreVar: 1, "ebaylistings.Store": 1},
		"declares the store"},
	"ebaylistings_setting.go|checkEbayMaxAge": {ebayUse{"ebaylistings.MaxMaxAge": 1}, "the editor's check of the age"},
	"ebaylistings_job.go|<package>": {ebayUse{"import": 1, "ebaylistings.Source": 1, "ebaylistings.Snapshot": 1},
		"the job's reader and what it publishes"},
	"ebaylistings_job.go|site.newEbayListingsJob": {ebayUse{"ebaylistings.Database": 1, "ebaylistings.MaxAge": 1, ebayStoreVar: 2,
		"store.Publish": 1, "store.DropIfStale": 1},
		"hands the job the newspaper reader and the store's Publish and DropIfStale"},
	"ebaylistings_job.go|ebayListingsJob.pass": {ebayUse{"ebaylistings.Load": 1},
		"the one load of the snapshot"},
	"search.go|<package>":         {ebayUse{"import": 1}, "the Graded page's maximum age"},
	"search.go|fillGradedResults": {ebayUse{ebayStoreVar: 1, "ebaylistings.MaxAge": 1}, "the Graded page hands the store to its eBay block"},
	"search_graded.go|<package>":  {ebayUse{"import": 1}, "the Graded page's eBay block"},
	"search_graded.go|ebayBlocks": {ebayUse{"ebaylistings.Store": 1, "store.For": 1},
		"the Graded page's one read of the store, through For"},
	"search_graded.go|ebayBlock": {ebayUse{"ebaylistings.Group": 1},
		"draws one slab's listings as its block"},
	"search_graded.go|ebayShipping": {ebayUse{"ebaylistings.Listing": 1}, "a row's shipping"},
}

// ebayUsesByFunc counts, per file and declaration as countByFunc keys them,
// what each non-test Go file of the module under dir outside the package
// itself does with the store and the package. It answers too each import of
// the package under a name of its own (renamed, dot or blank), which would
// hide its uses from the count.
func ebayUsesByFunc(t *testing.T, dir string) (found map[string]ebayUse, named []string) {
	t.Helper()
	found = map[string]ebayUse{}
	fset := token.NewFileSet()
	walkFiles(t, dir, func(file string) {
		if path.Dir(file) == "internal/ebaylistings" {
			return
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, file), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		pkg := path.Base(ebaylistingsImport)
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == ebaylistingsImport && imp.Name != nil {
				named = append(named, file+": imports the package as "+imp.Name.Name)
			}
		}
		// The struct fields of the file that hold a store, by name
		fields := map[string]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			if st, ok := n.(*ast.StructType); ok {
				for _, field := range st.Fields.List {
					if isEbayStoreType(field.Type, pkg) {
						for _, name := range field.Names {
							fields[name.Name] = true
						}
					}
				}
			}
			return true
		})
		for _, decl := range f.Decls {
			key := file + "|<package>"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				key = file + "|" + funcName(fn)
			}
			use := found[key]
			if use == nil {
				use = ebayUse{}
			}
			stores := storeNames(decl, pkg)
			holdsStore := func(e ast.Expr) bool {
				for {
					switch x := e.(type) {
					case *ast.ParenExpr:
						e = x.X
						continue
					case *ast.StarExpr:
						e = x.X
						continue
					case *ast.UnaryExpr:
						e = x.X
						continue
					case *ast.Ident:
						return x.Name == ebayStoreVar || stores[x.Name]
					case *ast.SelectorExpr:
						return fields[x.Sel.Name]
					case *ast.CompositeLit:
						return isEbayStoreType(x.Type, pkg)
					case *ast.CallExpr:
						// new(ebaylistings.Store)
						id, ok := x.Fun.(*ast.Ident)
						return ok && id.Name == "new" && len(x.Args) == 1 && isEbayStoreType(x.Args[0], pkg)
					}
					return false
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.ImportSpec:
					if p, _ := strconv.Unquote(x.Path.Value); p == ebaylistingsImport {
						use["import"]++
					}
				case *ast.Ident:
					if x.Name == ebayStoreVar {
						use[ebayStoreVar]++
					}
				case *ast.SelectorExpr:
					if id, ok := x.X.(*ast.Ident); ok && id.Name == pkg && !stores[id.Name] {
						use[pkg+"."+x.Sel.Name]++
					} else if holdsStore(x.X) {
						use["store."+x.Sel.Name]++
					}
				case *ast.AssignStmt:
					// A name given a store holds one
					for i, rhs := range x.Rhs {
						if i < len(x.Lhs) && holdsStore(rhs) {
							if id, ok := x.Lhs[i].(*ast.Ident); ok {
								stores[id.Name] = true
							}
						}
					}
				case *ast.ValueSpec:
					for i, v := range x.Values {
						if i < len(x.Names) && holdsStore(v) {
							stores[x.Names[i].Name] = true
						}
					}
				}
				return true
			})
			if len(use) > 0 {
				found[key] = use
			}
		}
	})
	return found, named
}

// isEbayStoreType is whether e is the type pkg.Store or a pointer to it.
func isEbayStoreType(e ast.Expr, pkg string) bool {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg && sel.Sel.Name == "Store"
}

// storeNames are the names decl declares of the type pkg.Store or a pointer
// to it: its parameters, its receiver and its variables.
func storeNames(decl ast.Decl, pkg string) map[string]bool {
	names := map[string]bool{}
	ast.Inspect(decl, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Field:
			if isEbayStoreType(x.Type, pkg) {
				for _, name := range x.Names {
					names[name.Name] = true
				}
			}
		case *ast.ValueSpec:
			if x.Type != nil && isEbayStoreType(x.Type, pkg) {
				for _, name := range x.Names {
					names[name.Name] = true
				}
			}
		}
		return true
	})
	return names
}

// Only the Graded page reads the eBay listings and only the job loads and
// fills them: every use of the store and every name of its package outside it
// is listed in ebayUses with its counts, and the package is imported under its
// own name only.
func TestOnlyTheGradedPageReadsEbayListings(t *testing.T) {
	found, named := ebayUsesByFunc(t, ".")
	for _, bad := range named {
		t.Errorf("%s: import it as ebaylistings, so every use of it is counted", bad)
	}
	for key, use := range found {
		allowed, listed := ebayUses[key]
		switch {
		case !listed:
			t.Errorf("%s uses the eBay listings (%v) and is not listed: only the Graded page reads them, through ebaylistings.For, and only the job loads and fills them", key, use)
		case !maps.Equal(use, allowed.use):
			t.Errorf("%s uses the eBay listings %v, ebayUses allows %v (%s): decide about the difference", key, use, allowed.use, allowed.reason)
		}
	}
	for key := range ebayUses {
		if _, ok := found[key]; !ok {
			t.Errorf("ebayUses lists %s, which no longer uses the eBay listings", key)
		}
	}
}

// What the leak fixture's snapshot holds that nothing else on the site does:
// a listing's item id, its picture and its price, in the forms a page or an
// answer could carry them.
const (
	leakItemID = "v1|999000111222|0"
	leakImage  = "https://i.ebayimg.com/images/g/leakfixture/s-l225.jpg"
	leakPrice  = "$7,313.37"
)

// leakMarks are the strings no answer but the Graded page's may hold: the
// item id whole and its number alone, the picture, and the price with and
// without its sign and thousands separator, as the site prints a price.
var leakMarks = []string{leakItemID, "999000111222", leakImage, leakPrice, "7313.37", "7,313.37"}

// ebayLeakFixture is a fixture site whose card FIXTUREG-1 a plain store sells
// and buys and the slab shop lists, whose game is live for the eBay block,
// and whose snapshot holds one PSA 10 listing of the card carrying leakMarks.
func ebayLeakFixture(t *testing.T, publish func(*testing.T, map[mtgban.Slab]int)) *site {
	t.Helper()
	quietSearchLog(t)
	quietArbitLogs(t)
	quietUploadLog(t)
	withConfigCopy(t)
	b := fixtureBackend("FIXTUREG", "Fixture Edition Graded", "2020-01-01", [][2]string{{"Fixture Card Slab", "1"}, {"Fixture Card Bare", "2"}})
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	psa10 := mtgban.Slab{Grader: "PSA", Score: 10}
	inv := mtgban.InventoryRecord{}
	inv.Add(ebayCard, &mtgban.InventoryEntry{Conditions: "NM", Price: 12.34, Quantity: 1, URL: "https://plain.example/1"})
	bl := mtgban.BuylistRecord{}
	bl.Add(ebayCard, &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 15.67, Quantity: 1, URL: "https://plain.example/b1"})
	probe := mtgban.InventoryRecord{}
	probe.Add(ebayCard, &mtgban.InventoryEntry{Conditions: "NM", Price: 123.45, Quantity: 1, URL: "https://probe.example/1"})
	s := fixtureSite(t, b, []mtgban.Seller{
		mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Name: "Plain Shop", Shorthand: "ZZPLAIN", InventoryTimestamp: &at}),
		mtgban.NewSellerFromInventory(probe, mtgban.ScraperInfo{Name: "Probe Shop", Shorthand: "ZZPROBE", InventoryTimestamp: &at}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{ebayCard: {
			{Conditions: "NM", Price: 900, Quantity: 1, URL: "https://slabs.example/1", Slab: &psa10},
		}}, mtgban.ScraperInfo{Name: "Slab Shop", Shorthand: "SLABSHOP", GradedMode: true, InventoryTimestamp: &at}),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{Name: "Plain Buyer", Shorthand: "ZZBUY", BuylistTimestamp: &at}),
	})
	game, found := auctionmatch.StoredName(datastoreGame())
	if !found {
		t.Fatalf("the site's game %q has no stored name", datastoreGame())
	}
	Config().Stores.GlobalAllowList = []string{"ZZPLAIN"}
	Config().Stores.GlobalProbeList = []string{"ZZPROBE"}
	Config().Stores.APIDemoStores = []string{"ZZPLAIN", "ZZPROBE", "ZZBUY", "SLABSHOP"}
	t.Cleanup(func() { ebayListingsStore.Publish(nil) })
	publishEbay(game, map[ebaylistings.Slab]*ebaylistings.Group{ebayPSA10: ebayGroup(1, ebaylistings.Listing{
		ItemID:        leakItemID,
		Price:         7313.37,
		ShippingKnown: true,
		ImageURL:      leakImage,
		URL:           "https://www.ebay.com/itm/999000111222?campid=fixture",
		SeenAt:        time.Now().Add(-time.Hour),
	})})
	publish(t, map[mtgban.Slab]int{psa10: 98765})
	return s
}

// popMark is the fixture's population count as a heading prints it, which is
// display-only like the listings (docs/adr/0019-graded-population.md).
const popMark = "98,765"

// eBay listings leave the site through the Graded page alone: no price API,
// search answer, export, prices, sales pane, history, arbitrage, upload or
// plain search carries one of the snapshot's listings, though each answers
// about its card; the Graded page does, to a reader with SearchEbayListings,
// and a reader without it gets neither its price nor its picture. Nor does any
// answer but the Graded page's carry a population count.
func TestEbayDataLeavesOnlyThroughTheGradedPage(t *testing.T) {
	for name, publish := range map[string]func(*testing.T, map[mtgban.Slab]int){
		"first source":  publishPop,
		"second source": publishPopFromGraders,
	} {
		t.Run(name, func(t *testing.T) { ebayDataLeavesOnlyThroughTheGradedPage(t, publish) })
	}
}

// ebayDataLeavesOnlyThroughTheGradedPage is that check with the population
// count published by publish.
func ebayDataLeavesOnlyThroughTheGradedPage(t *testing.T, publish func(*testing.T, map[mtgban.Slab]int)) {
	withSigMode(t, true, false)
	s := ebayLeakFixture(t, publish)
	// The unfurl previews only a page the ACL opens to everyone
	openSearch(t)
	historyFixture(t, historyRows, nil)
	historyBanID = func(co *matcher.CardObject) int64 {
		return map[string]int64{ebayCard: 100}[co.UUID]
	}

	upload := func() *http.Request {
		form := url.Values{"mode": {"true"}, "stores": {"ZZBUY"}, "rows": {ebayCard + "\t1\t\t0\t\n"}}
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		req     *http.Request
		// served is in the answer when it is about the card, so an answer
		// that refused or found nothing cannot pass for one without the
		// listings
		served string
	}{
		{"PriceAPI retail", s.PriceAPI, httptest.NewRequest(http.MethodGet, "/api/mtgban/retail.json", nil), "12.34"},
		{"PriceAPI all", s.PriceAPI, httptest.NewRequest(http.MethodGet, "/api/mtgban/all.json?id=ban", nil), "15.67"},
		{"PriceAPIv2 retail", s.PriceAPIv2, httptest.NewRequest(http.MethodGet, "/api/v2/retail.json", nil), "12.34"},
		{"PriceAPIv2 all", s.PriceAPIv2, httptest.NewRequest(http.MethodGet, "/api/v2/all.json?id=ban", nil), "15.67"},
		{"PriceAPIv2 graded", s.PriceAPIv2, httptest.NewRequest(http.MethodGet, "/api/v2/graded.json", nil), `"price":900`},
		{"PriceAPIv2 graded card", s.PriceAPIv2, httptest.NewRequest(http.MethodGet, "/api/v2/graded/"+ebayCard+".json", nil), `"price":900`},
		{"SearchAPI", s.SearchAPI, httptest.NewRequest(http.MethodGet, "/api/mtgban/search/retail/"+ebayCard+".csv", nil), "12.34"},
		{"SearchAPI graded", s.SearchAPI, httptest.NewRequest(http.MethodGet, "/api/v2/search/retail/graded/"+ebayCard+".json?id=ban", nil), `"price":900`},
		{"SearchExport", s.SearchExport, httptest.NewRequest(http.MethodGet, "/search/export/retail/"+ebayCard+".csv", nil), "900.00"},
		{"BatchPricesAPI", s.BatchPricesAPI, httptest.NewRequest(http.MethodGet, "/data/prices/"+ebayCard, nil), "12.34"},
		{"SalesPaneAPI", s.SalesPaneAPI, httptest.NewRequest(http.MethodGet, "/data/sales/"+ebayCard, nil), `"` + ebayCard + `":`},
		{"HistoryAPI", s.HistoryAPI, httptest.NewRequest(http.MethodGet, "/api/v2/history/"+ebayCard+".json?id=ban&sig="+url.QueryEscape(signedAs(t, historyFields("history", "365"), time.Now().Add(time.Hour))), nil), "8.49"},
		{"Arbit", s.Arbit, httptest.NewRequest(http.MethodGet, "/arbit?source=ZZPLAIN", nil), "12.34"},
		{"Reverse", s.Reverse, httptest.NewRequest(http.MethodGet, "/reverse?source=ZZBUY", nil), "15.67"},
		{"Global", s.Global, httptest.NewRequest(http.MethodGet, "/global?source=ZZPLAIN&f=1&legit=0", nil), "123.45"},
		{"Upload", s.Upload, upload(), "15.67"},
		{"Search", s.Search, httptest.NewRequest(http.MethodGet, "/search?q="+ebayCard, nil), "12.34"},
		{"RawCardAPI", s.RawCardAPI, httptest.NewRequest(http.MethodGet, "/search/raw/"+ebayCard, nil), `"` + ebayCard + `"`},
		{"SearchOEmbed graded", s.SearchOEmbed, httptest.NewRequest(http.MethodGet, "/search/oembed?format=json&url="+
			url.QueryEscape("https://mtgban.com/graded?q="+ebayCard), nil), "Fixture Card Slab"},
	} {
		rec := httptest.NewRecorder()
		tc.handler(rec, tc.req)
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, tc.served) {
			t.Errorf("%s: status %d, want 200 with %q: %.300s", tc.name, rec.Code, tc.served, body)
		}
		for _, mark := range leakMarks {
			if strings.Contains(body, mark) {
				t.Errorf("%s: the answer carries the eBay listing's %q", tc.name, mark)
			}
		}
		if strings.Contains(body, popMark) || strings.Contains(body, "98765") {
			t.Errorf("%s: the answer carries the population count", tc.name)
		}
	}

	// The Graded page draws the listing for a reader with the flag (dev mode here), desktop and
	// phone, as the site prints a price, and nowhere on the page but in its
	// eBay block
	for _, agent := range []string{"", iPhone} {
		body := renderGraded(t, s, agent)
		if !strings.Contains(body, popMark) {
			t.Errorf("%q: the Graded page lacks the population count %q", agent, popMark)
		}
		block := ebayCol(body)
		for _, want := range []string{"7313.37", leakImage} {
			if !strings.Contains(block, want) {
				t.Errorf("%q: the Graded page's eBay block lacks %q:\n%s", agent, want, block)
			}
		}
		for _, mark := range leakMarks {
			if in, all := strings.Count(block, mark), strings.Count(body, mark); in != all {
				t.Errorf("%q: the Graded page carries the eBay listing's %q %d times outside its eBay block", agent, mark, all-in)
			}
		}
	}

	// A reader without SearchEbayListings, signed or not, has no block and
	// neither the price nor the picture
	signingEnabled(t, true)
	for _, agent := range []string{"", iPhone} {
		for _, cookies := range [][]*http.Cookie{nil, {ebaySig(t, false)}} {
			body := renderGraded(t, s, agent, cookies...)
			if ebayCol(body) != "" {
				t.Errorf("%q, %d cookies: a reader without the flag is shown the block", agent, len(cookies))
			}
			for _, mark := range leakMarks {
				if strings.Contains(body, mark) {
					t.Errorf("%q, %d cookies: a reader without the flag has the eBay listing's %q", agent, len(cookies), mark)
				}
			}
		}
	}
}
