package main

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/observability"
)

// Card Trader's properties for the stubbed rows below, base64url as its ids
// carry them: mtg_foil=&mtg_language=en and mtg_foil=true&mtg_language=zh-CN
const (
	ctEnglish     = "bXRnX2ZvaWw9Jm10Z19sYW5ndWFnZT1lbg"
	ctChineseFoil = "bXRnX2ZvaWw9dHJ1ZSZtdGdfbGFuZ3VhZ2U9emgtQ04"
)

// stubCartStores stands in ABU's buylist and one of its store splits, with
// one item id per condition, CSI's buylist and sealed buylist, SCG's
// buylist, both sides of Mint, Strike Zone, Hareruya and Manaleak, Mana
// Pool's and TCGplayer's stores, and a store the bookmarklet does not fill.
func stubCartStores(t *testing.T) {
	t.Helper()
	buylist := mtgban.BuylistRecord{}
	buylist.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1, InstanceID: "101"})
	buylist.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.SP, BuyPrice: 1, InstanceID: "102"})
	buylist.Add("card-b", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1, InstanceID: "201"})
	// ABU prices this one's NM row at $0, which the scraper drops
	buylist.Add("card-e", &mtgban.BuylistEntry{Conditions: mtgban.SP, BuyPrice: 1, InstanceID: "501"})
	// An id the loader would not take
	buylist.Add("card-f", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1, InstanceID: "601,602"})
	mkm := mtgban.BuylistRecord{}
	mkm.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1, InstanceID: "999"})
	inventory := mtgban.InventoryRecord{}
	inventory.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 1, InstanceID: "301"})
	// ABU stocks this one only as SP, which a row with no condition was
	// priced at
	inventory.Add("card-d", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 1, InstanceID: "402"})
	// CSI buys NM only and derives the other grades, all on the one row
	csi := mtgban.BuylistRecord{}
	csi.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1, InstanceID: "601"})
	csi.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.SP, BuyPrice: 0.8, InstanceID: "601"})
	// SCG's ids are SKUs, one per condition
	scg := mtgban.BuylistRecord{}
	scg.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1, InstanceID: "SGL-A1"})
	scg.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.SP, BuyPrice: 0.8, InstanceID: "SGL-A2"})
	// Mint's grades are derived from its one row too
	mint := mtgban.BuylistRecord{}
	mint.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1, InstanceID: "8137"})
	mint.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.SP, BuyPrice: 0.5, InstanceID: "8137"})
	// and its store sells each condition as its own product
	mintStock := mtgban.InventoryRecord{}
	mintStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 1.79, InstanceID: "283193"})
	mintStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 1.29, InstanceID: "663174"})
	// Strike Zone lists each grade as its own row, under the id its cart's
	// import takes, one id for buying and selling
	sz := mtgban.BuylistRecord{}
	sz.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1, InstanceID: "USCIDU-637-F-978240-993-XAK-QHC"})
	sz.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.SP, BuyPrice: 0.8, InstanceID: "USCIDU-637-F-978240-995-XAK-YYY"})
	sz.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.MP, BuyPrice: 0.5, InstanceID: "USCIDU-637-F-978240-997-XAK-ZZZ"})
	// Hareruya sells each condition of a lot under its own class, and buys a
	// card under one class whatever its grade
	ha := mtgban.BuylistRecord{}
	ha.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 1, InstanceID: "356866"})
	ha.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.SP, BuyPrice: 0.8, InstanceID: "356866"})
	haStock := mtgban.InventoryRecord{}
	haStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 2, InstanceID: "27947"})
	haStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 1.5, InstanceID: "27948"})
	// Card Kingdom's cart takes its product id and its own grade names
	ckStock := mtgban.InventoryRecord{}
	ckStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 3.49, OriginalID: "10190", InstanceID: "4ED-123"})
	ckStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 2.79, OriginalID: "10190", InstanceID: "4ED-123"})
	ckSealed := mtgban.InventoryRecord{}
	ckSealed.Add("box-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 100})
	// A graded slab's listing has a product id, but its cart add was never
	// measured
	ckGraded := mtgban.InventoryRecord{}
	ckGraded.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 50, OriginalID: "555001"})
	szStock := mtgban.InventoryRecord{}
	szStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 2, InstanceID: "USCIDU-637-F-978240-993-XAK-QHC"})
	// Manaleak sells and buys a card under one product id, each grade an
	// option of it
	ml := mtgban.BuylistRecord{}
	ml.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 0.1, InstanceID: "7090"})
	mlStock := mtgban.InventoryRecord{}
	mlStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 0.2, Quantity: 1, InstanceID: "7090"})
	mlStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 0.15, Quantity: 2, InstanceID: "7090"})
	// Mana Pool's product ids name one condition and finish each
	mpStock := mtgban.InventoryRecord{}
	mpStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 0.5, InstanceID: "001229ab-da01-4346-91f9-23c145cd23c5"})
	mpStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 0.4, InstanceID: "088072ea-66c7-4ef2-86a2-fd90055698a8"})
	// StorePass buylists name a product and the variant it is bought in,
	// one per condition where the store prices each; Game Nerdz's store
	// takes the SKU
	gn := mtgban.BuylistRecord{}
	gn.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 16, OriginalID: "152060", InstanceID: "151169"})
	vs := mtgban.BuylistRecord{}
	vs.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 18, OriginalID: "9907513360690", InstanceID: "50196675264818"})
	vs.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.SP, BuyPrice: 15, OriginalID: "9907513360690", InstanceID: "50196675297586"})
	gnStock := mtgban.InventoryRecord{}
	gnStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 8, OriginalID: "94929", InstanceID: "MTG-3ED-155-KGVDX6L40M"})
	// and some SKUs hold a list's separators, or a ★
	gnStock.Add("card-d", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 480, InstanceID: "MTG-7ED-57★-F(LP)"})
	gnStock.Add("card-e", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 1, InstanceID: "MTG-SPE, MAR-026-MSIYMLJTCX"})
	// Card Trader's rows name the listing BAN priced, with its price as
	// Card Trader quotes it, in each of its storefronts
	ctFields := map[string]string{"PriceCents": "1450", "PriceCurrency": "EUR", "Properties": "mtg_foil=&mtg_language=en"}
	ctStock := mtgban.InventoryRecord{}
	ctStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 15.8, SellerName: "Card Trader", OriginalID: "16310", InstanceID: "1", CustomFields: ctFields})
	ctStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 12.1, SellerName: "Card Trader", OriginalID: "16310", InstanceID: "2", CustomFields: map[string]string{"PriceCents": "1111", "PriceCurrency": "EUR", "Properties": "mtg_foil=true&mtg_language=zh-CN"}})
	// One from before the price was kept
	ctStock.Add("card-b", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 1, SellerName: "Card Trader", OriginalID: "200", InstanceID: "3"})
	ctZero := mtgban.InventoryRecord{}
	ctZero.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 16, SellerName: "Card Trader Zero", OriginalID: "16310", InstanceID: "4", CustomFields: ctFields})
	ct1DR := mtgban.InventoryRecord{}
	ct1DR.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 16, SellerName: "Card Trader 1DR", OriginalID: "16310", InstanceID: "5", CustomFields: ctFields})
	ctSealed := mtgban.InventoryRecord{}
	ctSealed.Add("box-a", &mtgban.InventoryEntry{Price: 90, SellerName: "Card Trader", OriginalID: "777", InstanceID: "6", CustomFields: ctFields})
	csiSealed := mtgban.BuylistRecord{}
	csiSealed.Add("box-a", &mtgban.BuylistEntry{BuyPrice: 90, InstanceID: "701"})
	// CSI's store cart takes a product id and the row id of its condition
	csiStock := mtgban.InventoryRecord{}
	csiStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 4.49, OriginalID: "434190", InstanceID: "10753983"})
	csiStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 3.49, OriginalID: "434190", InstanceID: "10753984"})
	// TCGplayer's rows name the sku BAN priced, with its product and the
	// price BAN shows, every seller's and Direct's apart
	tcgStock := mtgban.InventoryRecord{}
	tcgStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 0.25, SellerName: "TCG Player", OriginalID: "1828", InstanceID: "15955"})
	tcgStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 0.2, SellerName: "TCG Player", OriginalID: "1828", InstanceID: "15956"})
	// A sku nobody lists, which the scraper keeps at $0
	tcgStock.Add("card-b", &mtgban.InventoryEntry{Conditions: mtgban.NM, SellerName: "TCG Player", OriginalID: "1829", InstanceID: "15960"})
	tcgDirect := mtgban.InventoryRecord{}
	tcgDirect.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 0.4, SellerName: "TCG Direct", OriginalID: "590519", InstanceID: "8313277"})
	// Face to Face Games names a row by its product's link, whose variants
	// are its grades, Played spanning SP and MP
	gk := "https://facetofacegames.com/products/goblin-king-155-revised-edition-non-foil/MTGBAN?dt_id=3825885"
	f2f := mtgban.BuylistRecord{}
	f2f.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 4, URL: gk})
	f2f.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.SP, BuyPrice: 2, URL: gk})
	f2fStock := mtgban.InventoryRecord{}
	f2fStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 9, URL: gk})
	f2fStock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 5, URL: gk})
	f2fStock.Add("card-b", &mtgban.InventoryEntry{Conditions: mtgban.MP, Price: 17, URL: "https://facetofacegames.com/products/sphinx-63s-foil/MTGBAN?dt_id=3825885"})
	// The other games' rows carry no link yet
	f2fStock.Add("card-d", &mtgban.InventoryEntry{Conditions: mtgban.HP, Price: 1})
	f2fSealed := mtgban.InventoryRecord{}
	f2fSealed.Add("box-a", &mtgban.InventoryEntry{Price: 90, URL: "https://facetofacegames.com/products/box-a"})
	// 401 Games' store rows name a product and sku, its sell rows a
	// product and grade
	g401 := mtgban.BuylistRecord{}
	g401.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 2.5, OriginalID: "6809245319355", InstanceID: "MTGN-000-WC97-js0a"})
	g401.Add("card-a", &mtgban.BuylistEntry{Conditions: mtgban.SP, BuyPrice: 2.1, OriginalID: "6809245319355", InstanceID: "MTGN-000-WC97-js0aSP"})
	g401Stock := mtgban.InventoryRecord{}
	g401Stock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 9, OriginalID: "6048505233595", InstanceID: "MTGN-CS_003-2ED-245"})
	g401Stock.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 5, OriginalID: "6048505233595", InstanceID: "MTGN-CS_003-2ED-245SP"})
	g401Sealed := mtgban.InventoryRecord{}
	g401Sealed.Add("box-a", &mtgban.InventoryEntry{Price: 90, OriginalID: "1", InstanceID: "BOX"})
	tcgTrends := mtgban.InventoryRecord{}
	tcgTrends.Add("card-a", &mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 0.3, SellerName: "TCGplayer Trends", OriginalID: "1828", InstanceID: "15955"})
	vendors := []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(buylist, mtgban.ScraperInfo{Shorthand: "ABUGames"}),
		mtgban.NewVendorFromBuylist(mkm, mtgban.ScraperInfo{Shorthand: "MKM"}),
		mtgban.NewVendorFromBuylist(scg, mtgban.ScraperInfo{Shorthand: "SCG"}),
		mtgban.NewVendorFromBuylist(csi, mtgban.ScraperInfo{Shorthand: "CSI"}),
		mtgban.NewVendorFromBuylist(csiSealed, mtgban.ScraperInfo{Shorthand: "CSISealed"}),
		mtgban.NewVendorFromBuylist(mint, mtgban.ScraperInfo{Shorthand: "MMC"}),
		mtgban.NewVendorFromBuylist(sz, mtgban.ScraperInfo{Shorthand: "SZ"}),
		mtgban.NewVendorFromBuylist(ha, mtgban.ScraperInfo{Shorthand: "HA"}),
		mtgban.NewVendorFromBuylist(gn, mtgban.ScraperInfo{Shorthand: "GN"}),
		mtgban.NewVendorFromBuylist(vs, mtgban.ScraperInfo{Shorthand: "VS"}),
		mtgban.NewVendorFromBuylist(ml, mtgban.ScraperInfo{Shorthand: "ML"}),
		mtgban.NewVendorFromBuylist(f2f, mtgban.ScraperInfo{Shorthand: "F2F"}),
		mtgban.NewVendorFromBuylist(g401, mtgban.ScraperInfo{Shorthand: "401"}),
	}
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(inventory, mtgban.ScraperInfo{Shorthand: "ABUScans"}),
		mtgban.NewSellerFromInventory(szStock, mtgban.ScraperInfo{Shorthand: "SZ"}),
		mtgban.NewSellerFromInventory(haStock, mtgban.ScraperInfo{Shorthand: "HA"}),
		mtgban.NewSellerFromInventory(ckStock, mtgban.ScraperInfo{Shorthand: "CK"}),
		mtgban.NewSellerFromInventory(ckSealed, mtgban.ScraperInfo{Shorthand: "CKSealed"}),
		mtgban.NewSellerFromInventory(ckGraded, mtgban.ScraperInfo{Shorthand: "CKGraded"}),
		mtgban.NewSellerFromInventory(csiStock, mtgban.ScraperInfo{Shorthand: "CSI"}),
		mtgban.NewSellerFromInventory(gnStock, mtgban.ScraperInfo{Shorthand: "GN"}),
		mtgban.NewSellerFromInventory(mintStock, mtgban.ScraperInfo{Shorthand: "MMC"}),
		mtgban.NewSellerFromInventory(mlStock, mtgban.ScraperInfo{Shorthand: "ML"}),
		mtgban.NewSellerFromInventory(mpStock, mtgban.ScraperInfo{Shorthand: "MP"}),
		mtgban.NewSellerFromInventory(mpStock, mtgban.ScraperInfo{Shorthand: "MPGraded", GradedMode: true}),
		mtgban.NewSellerFromInventory(ctStock, mtgban.ScraperInfo{Shorthand: "CT"}),
		mtgban.NewSellerFromInventory(ctZero, mtgban.ScraperInfo{Shorthand: "CT0"}),
		mtgban.NewSellerFromInventory(ct1DR, mtgban.ScraperInfo{Shorthand: "CT1DR"}),
		mtgban.NewSellerFromInventory(ctSealed, mtgban.ScraperInfo{Shorthand: "CTSealed"}),
		mtgban.NewSellerFromInventory(tcgStock, mtgban.ScraperInfo{Shorthand: "TCGPlayer"}),
		mtgban.NewSellerFromInventory(tcgDirect, mtgban.ScraperInfo{Shorthand: "TCGDirect"}),
		mtgban.NewSellerFromInventory(tcgTrends, mtgban.ScraperInfo{Shorthand: "TCGTrends"}),
		mtgban.NewSellerFromInventory(f2fStock, mtgban.ScraperInfo{Shorthand: "F2F"}),
		mtgban.NewSellerFromInventory(f2fSealed, mtgban.ScraperInfo{Shorthand: "F2FSealed"}),
		mtgban.NewSellerFromInventory(g401Stock, mtgban.ScraperInfo{Shorthand: "401"}),
		mtgban.NewSellerFromInventory(g401Sealed, mtgban.ScraperInfo{Shorthand: "401Sealed"}),
	}
	withPrices(t, sellers, vendors)
}

func TestCartRows(t *testing.T) {
	stubCartStores(t)

	entries := []OptimizedUploadEntry{
		{CardID: "card-a", Quantity: 2},
		{CardID: "card-a", Condition: mtgban.SP, Quantity: 1},
		{CardID: "card-b", Condition: mtgban.NM, Quantity: 3},
		{CardID: "card-a", Condition: mtgban.NM, Quantity: 1},
		{CardID: "card-c", Condition: mtgban.NM, Quantity: 1},
		{CardID: "card-b", Condition: mtgban.MP, Quantity: 1},
		{CardID: "card-d", Quantity: 1},
		{CardID: "card-e", Quantity: 1},
		{CardID: "box-a", Quantity: 1},
	}

	for _, tc := range []struct {
		key     string
		buylist bool
		want    string
	}{
		// Every buylist row goes in as NM, and a card with no NM id stays out
		{"ABUGames", true, "101:4,201:4"},
		// A store row keeps its condition, or the one it was priced at
		{"ABUScans", false, "301:3,402:1"},
		{"CSI", true, "601:4"},
		{"CSI", false, "434190-10753983:3,434190-10753984:1"},
		// Sealed product carries no grade
		{"CSISealed", true, "701:1"},
		{"SCG", true, "SGL-A1:4"},
		{"MMC", true, "8137:4"},
		// A buylist row goes in as NM, named by product and variant
		{"GN", true, "152060-151169:4"},
		{"VS", true, "9907513360690-50196675264818:4"},
		// Any SKU, escaped
		{"GN", false, "MTG-3ED-155-KGVDX6L40M:3,MTG-7ED-57%E2%98%85-F%28LP%29:1,MTG-SPE%2C%20MAR-026-MSIYMLJTCX:1"},
		{"MMC", false, "283193:3,663174:1"},
		{"ML", true, "7090:4"},
		{"ML", false, "7090-NM:3,7090-SP:1"},
		{"MP", false, "001229ab-da01-4346-91f9-23c145cd23c5:3,088072ea-66c7-4ef2-86a2-fd90055698a8:1"},
		// A slab has a product id too, which the optimizer does not take
		{"MPGraded", false, ""},
		// The properties go base64url, whatever their values, and a row with
		// no price as Card Trader quotes it stays out
		{"CT", false, "16310-NM-1450EUR-m-" + ctEnglish + ":3,16310-SP-1111EUR-m-" + ctChineseFoil + ":1"},
		{"CT0", false, "16310-NM-1450EUR-z-" + ctEnglish + ":3"},
		{"CT1DR", false, "16310-NM-1450EUR-d-" + ctEnglish + ":3"},
		{"CTSealed", false, ""},
		// The sku with BAN's price in cents, a $0 one staying out, and
		// Direct's apart; the market price is no listing to load
		{"TCGPlayer", false, "1828-15955-25-m:3,1828-15956-20-m:1"},
		{"TCGDirect", false, "590519-8313277-40-d:3"},
		{"TCGTrends", false, ""},
		// Each grade its own offer on Strike Zone's buylist, a row with no
		// grade going in as NM
		{"SZ", true, "USCIDU-637-F-978240-993-XAK-QHC:3,USCIDU-637-F-978240-995-XAK-YYY:1"},
		{"SZ", false, "USCIDU-637-F-978240-993-XAK-QHC:3"},
		// Each condition its own class in the store, one class on the buylist
		{"HA", false, "27947:3,27948:1"},
		{"HA", true, "356866:4"},
		{"CK", false, "10190-NM:3,10190-EX:1"},
		// Only CK's own split, not its sealed or graded ones
		{"CKSealed", false, ""},
		{"CKGraded", false, ""},
		// The product's handle and the variant of the row's grade, a row
		// with no link staying out, and sealed, whose cart was not measured
		{"F2F", false, "goblin-king-155-revised-edition-non-foil-NM:3,goblin-king-155-revised-edition-non-foil-PL:1,sphinx-63s-foil-PL:1"},
		{"F2F", true, "goblin-king-155-revised-edition-non-foil-NM:4"},
		{"F2FSealed", false, ""},
		// The product and sku of the row's grade, and sealed, whose cart
		// was not measured; a buylist row the product in NM
		{"401", false, "6048505233595-MTGN-CS_003-2ED-245:3,6048505233595-MTGN-CS_003-2ED-245SP:1"},
		{"401", true, "6809245319355-NM:4"},
		{"401Sealed", false, ""},
	} {
		got := cartRows(cartItems(currentPrices(), tc.key, tc.buylist, entries), entries)
		if got != tc.want {
			t.Errorf("%s rows = %q, want %q", tc.key, got, tc.want)
		}
	}

	// A grade Strike Zone's buylist has no offer for stays out, not at NM's
	hp := []OptimizedUploadEntry{{CardID: "card-a", Condition: mtgban.HP, Quantity: 1}}
	sz := cartItems(currentPrices(), "SZ", true, hp)
	if len(sz) != 1 || sz[0] != "" {
		t.Errorf("SZ HP items = %q, want one empty", sz)
	}
	ck := ckCartID(mtgban.InventoryEntry{Conditions: mtgban.SP, OriginalID: "10190"})
	if ck != "10190-EX" {
		t.Errorf("ckCartID = %q, want 10190-EX", ck)
	}
	f2fLink := f2fCartID("https://facetofacegames.com/collections/magic-the-gathering", mtgban.NM)
	if f2fLink != "" {
		t.Errorf("f2fCartID of a page that is no product = %q", f2fLink)
	}
	// The other games' scraper names its listings split TCGplayer
	tcg := tcgCartID(mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 3.1, SellerName: "TCGplayer", OriginalID: "500", InstanceID: "600"})
	if tcg != "500-600-310-m" {
		t.Errorf("tcgCartID = %q, want 500-600-310-m", tcg)
	}

	// The button carries each row's id in row order, for the page to rebuild
	// its list from the rows left ticked
	got := cartLoadFor(currentPrices(), "ABUScans", false, entries)
	if got.Items != "301,,,301,,,402,," {
		t.Errorf("ABUScans items = %q", got.Items)
	}

	// An id the loader would drop stays out, and the others keep their rows
	got = cartLoadFor(currentPrices(), "ABUGames", true, []OptimizedUploadEntry{{CardID: "card-f", Quantity: 1}, {CardID: "card-a", Quantity: 1}})
	if got.Items != ",101" || !strings.Contains(got.Link, "#ban=101:1&") || !strings.HasSuffix(got.Link, "&skip=1") {
		t.Errorf("ABUGames with a bad id = %+v", got)
	}

	got = cartLoadFor(currentPrices(), "MKM", true, entries)
	if got.Link != "" {
		t.Errorf("a store the bookmarklet does not fill got a button: %+v", got)
	}
	got = cartLoadFor(currentPrices(), "SCGRetail", false, entries)
	if got.Link != "" {
		t.Errorf("SCG's retail side, which has its own import, got a button: %+v", got)
	}
}

// A split's button opens the store cart it is for, with its rows in the
// fragment, through the panel holding the loader, whose link survives
// html/template.
func TestCartLoadButtons(t *testing.T) {
	stubCartStores(t)
	entries := []OptimizedUploadEntry{{CardID: "card-a", Quantity: 2}}

	for _, tc := range []struct {
		key     string
		buylist bool
		link    string
	}{
		{"ABUGames", true, `href="https://abugames.com/cartview/buylist#ban=101:2&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="ABU"`},
		{"ABUScans", false, `href="https://abugames.com/cartview/shop#ban=301:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="ABU"`},
		{"CSI", true, `href="https://www.coolstuffinc.com/buylist_cart.php#ban=601:2&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="CSI"`},
		{"CSI", false, `href="https://www.coolstuffinc.com/main_view_cart.php#ban=434190-10753983:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="CSI"`},
		{"SCG", true, `href="https://sellyourcards.starcitygames.com/mtg/uploads#ban=SGL-A1:2&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="SCG"`},
		{"MMC", true, `href="https://www.mtgmintcard.com/buylist-cart#ban=8137:2&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="MTG Mint Card"`},
		{"GN", true, `href="https://buylist.gamenerdz.com/retailer/buylist#ban=152060-151169:2&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="Game Nerdz"`},
		{"VS", true, `href="https://buylist.vegas.singles/retailer/buylist#ban=9907513360690-50196675264818:2&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="Vegas Singles"`},
		{"GN", false, `href="https://www.gamenerdz.com/cart.php#ban=MTG-3ED-155-KGVDX6L40M:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="Game Nerdz"`},
		{"MMC", false, `href="https://www.mtgmintcard.com/shopping-cart#ban=283193:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="MTG Mint Card"`},
		{"ML", true, `href="https://www.manaleak.com/index.php?route=buylist/cart#ban=7090:2&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="Manaleak"`},
		{"ML", false, `href="https://www.manaleak.com/index.php?route=checkout/cart#ban=7090-NM:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="Manaleak"`},
		{"MP", false, `href="https://manapool.com/cart#ban=001229ab-da01-4346-91f9-23c145cd23c5:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="Mana Pool"`},
		{"CT0", false, `href="https://www.cardtrader.com/cart/edit#ban=16310-NM-1450EUR-z-` + ctEnglish + `:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="Card Trader"`},
		{"SZ", true, `href="http://shop.strikezoneonline.com/TUser?MC=CUVC&amp;MF=B&amp;BUID=637#ban=USCIDU-637-F-978240-993-XAK-QHC:2&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="Strike Zone"`},
		{"SZ", false, `href="http://shop.strikezoneonline.com/TUser?MC=CUVC&amp;MF=B&amp;BUID=637#ban=USCIDU-637-F-978240-993-XAK-QHC:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="Strike Zone"`},
		{"HA", true, `href="https://www.hareruyamtg.com/ja/purchase/cart#ban=356866:2&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="Hareruya"`},
		{"HA", false, `href="https://www.hareruyamtg.com/en/cart#ban=27947:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="Hareruya"`},
		{"CK", false, `href="https://www.cardkingdom.com/cart#ban=10190-NM:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="Card Kingdom"`},
		{"TCGPlayer", false, `href="https://www.tcgplayer.com/cart#ban=1828-15955-25-m:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="TCGplayer"`},
		{"TCGDirect", false, `href="https://www.tcgplayer.com/cart#ban=590519-8313277-40-d:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="TCGplayer"`},
		{"F2F", true, `href="https://facetofacegames.com/pages/sell-cards#ban=goblin-king-155-revised-edition-non-foil-NM:2&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="Face to Face Games"`},
		{"F2F", false, `href="https://facetofacegames.com/cart#ban=goblin-king-155-revised-edition-non-foil-NM:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="Face to Face Games"`},
		{"401", true, `href="https://buylist.401games.ca/checkout#ban=6809245319355-NM:2&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="401 Games"`},
		{"401", false, `href="https://store.401games.ca/cart#ban=6048505233595-MTGN-CS_003-2ED-245:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="401 Games"`},
	} {
		out := renderUpload(t, PageVars{UploadVars: UploadVars{
			IsBuylist:       tc.buylist,
			Optimized:       map[string][]OptimizedUploadEntry{tc.key: entries},
			OptimizedKeys:   []string{tc.key},
			OptimizedTotals: map[string]float64{tc.key: 1},
		}})
		if !strings.Contains(out, tc.link) {
			t.Errorf("%s: no button with %s", tc.key, tc.link)
		}
		if !strings.Contains(out, `onclick="return window.openCartPrompt ? openCartPrompt(this) : true"`) {
			t.Errorf("%s: the button skips the panel", tc.key)
		}
		if !strings.Contains(out, `onclick="return window.showCartPrompt ? showCartPrompt(this.nextElementSibling) : false"`) {
			t.Errorf("%s: no way back to the panel", tc.key)
		}
		if !strings.Contains(out, `id="cart-overlay"`) || !strings.Contains(out, `href="javascript:void%20`) {
			t.Errorf("%s: no panel with the loader to drag", tc.key)
		}
		// A box the browser restored unticked would leave its row in the list
		if !strings.Contains(out, `checked autocomplete="off" class="opt-row-check"`) {
			t.Errorf("%s: the browser can restore a row's box", tc.key)
		}
		if tc.key == "MMC" {
			if !strings.Contains(out, `data-store="MTG Mint Card" data-cart="MMC"`) {
				t.Errorf("%s: the button does not carry its prefix", tc.key)
			}
			if !strings.Contains(out, `data-track="ui.cart" data-track-value="help" data-track-scope="MMC"`) {
				t.Errorf("%s: the ? beside it is not counted by its prefix", tc.key)
			}
		}
	}

	// CSI is bought from two ways, its deck builder and its cart: one button
	// each, told apart, the cart's keeping the name the loader's messages use
	csi := renderUpload(t, PageVars{UploadVars: UploadVars{
		Optimized:       map[string][]OptimizedUploadEntry{"CSI": entries},
		OptimizedKeys:   []string{"CSI"},
		OptimizedTotals: map[string]float64{"CSI": 1},
	}})
	if strings.Count(csi, ">Load at CSI<") != 1 || !strings.Contains(csi, `data-store="CSI" data-cart="CSI" data-buylist="false"`) {
		t.Errorf("want one Load at CSI, the cart's, got %d", strings.Count(csi, ">Load at CSI<"))
	}
	if !strings.Contains(csi, ">Deck builder at CSI<") || !strings.Contains(csi, `value="Deck builder at CSI"`) {
		t.Error("CSI's deck builder button is not told apart from its cart's")
	}

	ck := renderUpload(t, PageVars{UploadVars: UploadVars{
		Optimized:       map[string][]OptimizedUploadEntry{"CK": entries},
		OptimizedKeys:   []string{"CK"},
		OptimizedTotals: map[string]float64{"CK": 1},
	}})
	if strings.Count(ck, ">Load at Card Kingdom<") != 1 || strings.Contains(ck, ">Load at CK<") {
		t.Error("want one Load at Card Kingdom, the cart's, and no Load at CK")
	}
	if !strings.Contains(ck, ">Deck builder at CK<") || !strings.Contains(ck, `value="Deck builder at CK"`) {
		t.Error("CK's deck builder button is not told apart from its cart's")
	}

	// TCGplayer the same, by its mass entry
	tcg := renderUpload(t, PageVars{UploadVars: UploadVars{
		Optimized:       map[string][]OptimizedUploadEntry{"TCGPlayer": entries},
		OptimizedKeys:   []string{"TCGPlayer"},
		OptimizedTotals: map[string]float64{"TCGPlayer": 1},
	}})
	if strings.Count(tcg, ">Load at TCGplayer<") != 1 || strings.Contains(tcg, ">Load at TCG<") {
		t.Error("want one Load at TCGplayer, the cart's, and no Load at TCG")
	}
	if !strings.Contains(tcg, ">Mass entry at TCGplayer<") || !strings.Contains(tcg, `value="Mass entry at TCGplayer"`) {
		t.Error("TCGplayer's mass entry button is not told apart from its cart's")
	}

	for _, key := range []string{"MKM", "SCG", "CKGraded", "CKSealed", "TCGTrends"} {
		out := renderUpload(t, PageVars{UploadVars: UploadVars{
			Optimized:       map[string][]OptimizedUploadEntry{key: entries},
			OptimizedKeys:   []string{key},
			OptimizedTotals: map[string]float64{key: 1},
		}})
		if strings.Contains(out, `id="cart-overlay"`) {
			t.Errorf("a retail page with only a %s split carries the cart panel", key)
		}
	}
}

// An arbit section gets the buy side's store cart and the sell side's buylist
// cart, whichever way round the page reads, and one panel for both.
func TestCartLoadArbitButtons(t *testing.T) {
	stubCartStores(t)
	rows := []mtgban.ArbitEntry{{
		CardID:         "card-a",
		InventoryEntry: mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 1},
		Quantity:       2,
	}}
	buy := `href="https://abugames.com/cartview/shop#ban=301:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="ABU" data-cart="ABU" data-buylist="false"`
	sell := `href="https://www.coolstuffinc.com/buylist_cart.php#ban=601:2&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="CSI" data-cart="CSI" data-buylist="true"`

	for _, tc := range []struct {
		name    string
		short   string
		key     string
		reverse bool
	}{
		{"arbit", "ABUScans", "CSI", false},
		{"reverse", "CSI", "ABUScans", true},
	} {
		page := renderArbit(t, PageVars{
			ScraperShort: tc.short,
			ReverseMode:  tc.reverse,
			UserNav:      &NavElem{Short: "beta"},
			Arb:          []Arbitrage{{Name: "Store", Key: tc.key, Arbit: rows}},
		})
		if !strings.Contains(page, buy) {
			t.Errorf("%s: no store cart button with %s", tc.name, buy)
		}
		if !strings.Contains(page, sell) {
			t.Errorf("%s: no buylist cart button with %s", tc.name, sell)
		}
		if strings.Count(page, `id="cart-overlay"`) != 1 {
			t.Errorf("%s: want the panel once", tc.name)
		}
		if !strings.Contains(page, `checked autocomplete="off" class="arb-row-check"`) {
			t.Errorf("%s: the browser can restore a row's box", tc.name)
		}
		for _, prefix := range []string{"ABU", "CSI"} {
			if !strings.Contains(page, `data-track="ui.cart" data-track-value="help" data-track-scope="`+prefix+`"`) {
				t.Errorf("%s: the ? beside the %s cart is not counted by its prefix", tc.name, prefix)
			}
		}
	}

	// Buying comes first, then selling, CK's own buylist import included
	ck := renderArbit(t, PageVars{
		ScraperShort: "ABUScans",
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "CK", Arbit: rows}},
	})
	at, ckAt := strings.Index(ck, buy), strings.Index(ck, ">Load buylist at CK<")
	if at < 0 || ckAt < 0 || at > ckAt {
		t.Errorf("want Load at ABU before Load buylist at CK, at %d and %d", at, ckAt)
	}

	// CSI is bought from two ways, its deck builder and its cart: one button
	// each, told apart, the cart's keeping the name the loader's messages use
	csi := renderArbit(t, PageVars{
		ScraperShort: "CSI",
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "CK", Arbit: rows}},
	})
	if strings.Count(csi, ">Load at CSI<") != 1 || !strings.Contains(csi, `data-store="CSI" data-cart="CSI" data-buylist="false"`) {
		t.Errorf("want one Load at CSI, the cart's, got %d", strings.Count(csi, ">Load at CSI<"))
	}
	if !strings.Contains(csi, `class="arb-load-btn builder"`) || !strings.Contains(csi, ">Deck builder at CSI<") {
		t.Error("CSI's deck builder button is not told apart from its cart's")
	}

	// CK the same, its buylist import aside
	ckBuy := renderArbit(t, PageVars{
		ScraperShort: "CK",
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "CSI", Arbit: rows}},
	})
	if strings.Count(ckBuy, ">Load at Card Kingdom<") != 1 || strings.Contains(ckBuy, ">Load at CK<") {
		t.Error("want one Load at Card Kingdom, the cart's, and no Load at CK")
	}
	if !strings.Contains(ckBuy, ">Deck builder at CK<") {
		t.Error("CK's deck builder button is not told apart from its cart's")
	}

	// Mint's store cart asks for what the buylist takes, or as many as Mint
	// has where it names no amount; the buylist cart keeps the row's own
	mintRows := []mtgban.ArbitEntry{rows[0], {
		CardID:         "card-a",
		InventoryEntry: mtgban.InventoryEntry{Conditions: mtgban.SP, Price: 1},
		BuylistEntry:   mtgban.BuylistEntry{Conditions: mtgban.NM, BuyPrice: 2, Quantity: 20},
		Quantity:       8,
	}}
	mint := renderArbit(t, PageVars{
		ScraperShort: "MMC",
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "CSI", Arbit: mintRows}},
	})
	mintBuy := `href="https://www.mtgmintcard.com/shopping-cart#ban=283193:999,663174:20&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="MTG Mint Card" data-cart="MMC" data-buylist="false" data-load-list="cart" data-load-items="283193,663174" data-load-qtys="999,20"`
	if !strings.Contains(mint, mintBuy) {
		t.Errorf("buying at Mint: no store cart button with %s", mintBuy)
	}
	mintSell := `href="https://www.coolstuffinc.com/buylist_cart.php#ban=601:10&amp;v=` + cartVersion() + `" target="_blank" rel="noopener" data-store="CSI" data-cart="CSI" data-buylist="true" data-load-list="cart" data-load-items="601,601" onclick`
	if !strings.Contains(mint, mintSell) {
		t.Errorf("buying at Mint: no buylist cart button with %s", mintSell)
	}
	// Mana Pool's optimizer fills a line at rising prices, so its cart asks
	// for the rows' own quantities, beside its mass entry form, told apart
	// from it
	mp := renderArbit(t, PageVars{
		ScraperShort: "MP",
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "CSI", Arbit: mintRows}},
	})
	mpBuy := `href="https://manapool.com/cart#ban=001229ab-da01-4346-91f9-23c145cd23c5:2,088072ea-66c7-4ef2-86a2-fd90055698a8:8&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="Mana Pool" data-cart="MP" data-buylist="false" data-load-list="cart" data-load-items="001229ab-da01-4346-91f9-23c145cd23c5,088072ea-66c7-4ef2-86a2-fd90055698a8" onclick`
	if !strings.Contains(mp, mpBuy) {
		t.Errorf("buying at Mana Pool: no store cart button with %s", mpBuy)
	}
	// Mana Pool's feed gives no stock, so a live row's quantity is 0, and
	// its cart asks for one copy, the one the spread priced
	liveMP := slices.Clone(mintRows)
	for i := range liveMP {
		liveMP[i].Quantity = 0
	}
	mpLive := renderArbit(t, PageVars{
		ScraperShort: "MP",
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "CSI", Arbit: liveMP}},
	})
	if !strings.Contains(mpLive, `href="https://manapool.com/cart#ban=001229ab-da01-4346-91f9-23c145cd23c5:1,088072ea-66c7-4ef2-86a2-fd90055698a8:1&amp;`) {
		t.Error("buying at Mana Pool: a row with no quantity does not ask for one copy")
	}
	if strings.Count(mp, ">Load at Mana Pool<") != 1 || !strings.Contains(mp, `class="arb-load-btn builder"`) || !strings.Contains(mp, ">Mass entry at Mana Pool<") {
		t.Error("Mana Pool's mass entry button is not told apart from its cart's")
	}

	// Card Trader's listings are gone by load time, so its cart asks the
	// same way, filled from every listing at or under BAN's price; Zero
	// prices no SP copy here
	ct := renderArbit(t, PageVars{
		ScraperShort: "CT0",
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "CSI", Arbit: mintRows}},
	})
	ctBuy := `href="https://www.cardtrader.com/cart/edit#ban=16310-NM-1450EUR-z-` + ctEnglish + `:999&amp;v=` + cartVersion() + `&amp;side=retail&amp;skip=1" target="_blank" rel="noopener" data-store="Card Trader" data-cart="CT" data-buylist="false" data-load-list="cart" data-load-items="16310-NM-1450EUR-z-` + ctEnglish + `," data-load-qtys="999,20"`
	if !strings.Contains(ct, ctBuy) {
		t.Errorf("buying at Card Trader Zero: no store cart button with %s", ctBuy)
	}

	// TCGplayer Direct's listings are gone by load time too, and its cart
	// asks the same way; the other sellers each ship their own package, so
	// that cart asks for the rows' own, beside its mass entry form, told
	// apart from it
	direct := renderArbit(t, PageVars{
		ScraperShort: "TCGDirect",
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "CSI", Arbit: mintRows}},
	})
	directBuy := `href="https://www.tcgplayer.com/cart#ban=590519-8313277-40-d:999&amp;v=` + cartVersion() + `&amp;side=retail&amp;skip=1" target="_blank" rel="noopener" data-store="TCGplayer" data-cart="TCG" data-buylist="false" data-load-list="cart" data-load-items="590519-8313277-40-d," data-load-qtys="999,20"`
	if !strings.Contains(direct, directBuy) {
		t.Errorf("buying at TCGplayer Direct: no store cart button with %s", directBuy)
	}
	tcg := renderArbit(t, PageVars{
		ScraperShort: "TCGPlayer",
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "CSI", Arbit: mintRows}},
	})
	tcgBuy := `href="https://www.tcgplayer.com/cart#ban=1828-15955-25-m:2,1828-15956-20-m:8&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="TCGplayer" data-cart="TCG" data-buylist="false" data-load-list="cart" data-load-items="1828-15955-25-m,1828-15956-20-m" onclick`
	if !strings.Contains(tcg, tcgBuy) {
		t.Errorf("buying at TCGplayer: no store cart button with %s", tcgBuy)
	}
	if strings.Count(tcg, ">Load at TCGplayer<") != 1 || !strings.Contains(tcg, ">Mass entry at TCGplayer<") {
		t.Error("TCGplayer's mass entry button is not told apart from its cart's")
	}

	// Other stores' carts carry the page's quantities
	if strings.Contains(ck+csi+mp+tcg, "data-load-qtys") {
		t.Error("a cart other than Mint's store asks its own quantities")
	}

	page := renderArbit(t, reversePageVars())
	if strings.Contains(page, `id="cart-overlay"`) {
		t.Error("a page with no cart store carries the cart panel")
	}

	// Global buys at the page's own store, and every section is a store, so
	// no buylist cart is filled
	for _, tc := range []struct {
		name string
		key  string
	}{
		{"global", "CSI"},
		{"global CK", "CK"},
	} {
		page := renderArbit(t, PageVars{
			ScraperShort: "ABUScans",
			ArbitVars:    ArbitVars{GlobalMode: true},
			UserNav:      &NavElem{Short: "beta"},
			Arb:          []Arbitrage{{Name: "Store", Key: tc.key, Arbit: rows}},
		})
		if !strings.Contains(page, buy) {
			t.Errorf("%s: no store cart button with %s", tc.name, buy)
		}
		if strings.Contains(page, "Load buylist at") {
			t.Errorf("%s: a store section got a buylist button", tc.name)
		}
		if strings.Count(page, `data-load-list="cart"`) != 1 {
			t.Errorf("%s: want one cart button", tc.name)
		}
	}
	// Where no buylist names an amount, Mana Pool's cart asks for the row's
	globalMP := renderArbit(t, PageVars{
		ScraperShort: "MP",
		ArbitVars:    ArbitVars{GlobalMode: true},
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "CSI", Arbit: rows}},
	})
	if !strings.Contains(globalMP, `href="https://manapool.com/cart#ban=001229ab-da01-4346-91f9-23c145cd23c5:2&amp;`) || strings.Contains(globalMP, "data-load-qtys") {
		t.Error("global at Mana Pool: the cart does not ask for the row's quantity")
	}
	globalLive := renderArbit(t, PageVars{
		ScraperShort: "MP",
		ArbitVars:    ArbitVars{GlobalMode: true},
		UserNav:      &NavElem{Short: "beta"},
		Arb:          []Arbitrage{{Name: "Store", Key: "CSI", Arbit: liveMP[:1]}},
	})
	if !strings.Contains(globalLive, `href="https://manapool.com/cart#ban=001229ab-da01-4346-91f9-23c145cd23c5:1&amp;`) {
		t.Error("global at Mana Pool: a row with no quantity does not ask for one copy")
	}

	// On Global sealed the copies are the source's, as on singles, under
	// go-mtgban's sealed shorthands, each listing ids as its scraper does
	stock := func(entry mtgban.InventoryEntry) mtgban.InventoryRecord {
		inv := mtgban.InventoryRecord{}
		inv.Add("box-a", &entry)
		return inv
	}
	sealed := func(short string, entry mtgban.InventoryEntry) mtgban.Seller {
		return mtgban.NewSellerFromInventory(stock(entry), mtgban.ScraperInfo{Shorthand: short, SealedMode: true})
	}
	sellers := append(currentPrices().sellers,
		sealed("IndexSealed", mtgban.InventoryEntry{Price: 100}),
		sealed("TCGSealed", mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 100, OriginalID: "500001", InstanceID: "600001"}),
		sealed("CSISealed", mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 100, OriginalID: "434191", InstanceID: "10753985"}),
		sealed("SCGSealed", mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 100, OriginalID: "SLD-1", InstanceID: "SLD-1"}),
		sealed("MPSealed", mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 100}),
		sealed("HASealed", mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 100, OriginalID: "88001", InstanceID: "88002"}),
		sealed("ABUSealed", mtgban.InventoryEntry{Price: 100, OriginalID: "abu-1"}),
	)
	withPrices(t, sellers, currentPrices().vendors)
	sealedRows := []mtgban.ArbitEntry{{
		CardID:         "box-a",
		InventoryEntry: mtgban.InventoryEntry{Conditions: mtgban.NM, Price: 100},
		Quantity:       2,
	}}
	haCart := `href="https://www.hareruyamtg.com/en/cart#ban=88002:2&amp;v=` + cartVersion() + `&amp;side=retail" target="_blank" rel="noopener" data-store="Hareruya" data-cart="HA" data-buylist="false"`
	for _, tc := range []struct {
		short string
		key   string
		want  string
	}{
		{"TCGSealed", "IndexSealed", ">Mass entry at TCGplayer<"},
		{"HASealed", "IndexSealed", haCart},
		// CK's, CSI's and Manapool's deck builders and SCG's upload take
		// singles, and CSI's store cart was measured on singles only
		{"CKSealed", "IndexSealed", ""},
		{"CSISealed", "IndexSealed", ""},
		{"MPSealed", "IndexSealed", ""},
		{"SCGSealed", "IndexSealed", ""},
		// ABU lists sealed product with no item id its cart takes
		{"ABUSealed", "IndexSealed", ""},
		// Never the section's store's
		{"ABUSealed", "TCGSealed", ""},
	} {
		page := renderArbit(t, PageVars{
			ScraperShort: tc.short,
			ArbitVars:    ArbitVars{GlobalMode: true, SealedSource: true},
			UserNav:      &NavElem{Short: "beta"},
			Arb:          []Arbitrage{{Name: "Store", Key: tc.key, Arbit: sealedRows}},
		})
		buttons := strings.Count(page, `class="arb-load-btn buy"`)
		if tc.want == "" && buttons != 0 {
			t.Errorf("global sealed %s against %s: want no Load at button, got %d", tc.short, tc.key, buttons)
		}
		if tc.want != "" && (buttons != 1 || !strings.Contains(page, tc.want)) {
			t.Errorf("global sealed %s against %s: want only %s, got %d buttons", tc.short, tc.key, tc.want, buttons)
		}
		if strings.Contains(page, "Load buylist at") {
			t.Errorf("global sealed %s: a section got a buylist button", tc.short)
		}
	}
}

func TestCartBookmarklet(t *testing.T) {
	source, err := os.ReadFile("js/ban-to-cart.js")
	if err != nil {
		t.Fatal(err)
	}

	link := string(cartBookmarklet())
	code, found := strings.CutPrefix(link, "javascript:void%20")
	if !found {
		t.Fatalf("bookmarklet does not discard its result: %.40q", link)
	}
	decoded, err := url.PathUnescape(code)
	if err != nil {
		t.Fatal(err)
	}
	version := cartVersion()
	if len(version) != 8 {
		t.Fatalf("version %q is not a short hash", version)
	}
	minified, err := minifyLoader(string(source))
	if err != nil {
		t.Fatal(err)
	}
	// CI runs the bun suite on the minified code too, from this file
	out := os.Getenv("BAN_TO_CART_JS")
	if out != "" {
		err = os.WriteFile(out, []byte(minified), 0o644)
		if err != nil {
			t.Fatal(err)
		}
	}
	want := strings.Replace(minified, cartVersionMark, version, 1)
	if decoded != want {
		t.Error("bookmarklet does not decode back to js/ban-to-cart.js with its version stamped in")
	}
	if strings.Contains(decoded, cartVersionMark) {
		t.Error("the version mark survived into the bookmarklet")
	}
	// Firefox drops a bookmark whose URL runs past 65,536 characters, and
	// the loader only grows as stores are added
	if len(link) >= 65000 {
		t.Errorf("bookmarklet is %d characters, too close to Firefox's limit of 65,536 on a bookmark", len(link))
	}
}

// The loader loses its comments, so their wording reaches no version, and
// keeps its strings, the version mark among them
func TestMinifyLoader(t *testing.T) {
	source := "(function () {\n" +
		"    // A comment\n" +
		"    var url = \"https://api.abugames.com/\" + x; // kept\n" +
		"    var v = \"__BAN_VERSION__\";\n" +
		"})();\n"
	got, err := minifyLoader(source)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"https://api.abugames.com/"`, `"__BAN_VERSION__"`} {
		if !strings.Contains(got, want) {
			t.Errorf("minifyLoader dropped %s: %q", want, got)
		}
	}
	other, err := minifyLoader(strings.Replace(source, "A comment", "Another", 1))
	if err != nil {
		t.Fatal(err)
	}
	if other != got || strings.Contains(got, "comment") {
		t.Error("a comment's wording reaches the loader, and with it the version")
	}
}

// A cart page opened from here carries the affiliate query the store's own
// links do, where a code is configured
func TestCartLoadAffiliates(t *testing.T) {
	stubCartStores(t)
	saved := affiliatesPtr.Load()
	t.Cleanup(func() { affiliatesPtr.Store(saved) })
	affiliatesPtr.Store(&AffiliatesConfig{Codes: map[string]string{"CK": "ban", "MMC": "banmint", "CSI": "bancsi", "SCG": "123", "ABU": "unused", "MP": "banmp", "CT": "banct", "TCG": "4242", "F2F": "3825885"}})
	entries := []OptimizedUploadEntry{{CardID: "card-a", Quantity: 2}}

	for _, tc := range []struct {
		key     string
		buylist bool
		want    string
	}{
		{"CK", false, "https://www.cardkingdom.com/cart?partner=ban&utm_campaign=ban&utm_medium=affiliate&utm_source=ban#ban="},
		{"MMC", true, "https://www.mtgmintcard.com/buylist-cart?utm_campaign=banmint&utm_medium=referral&utm_source=banmint#ban="},
		{"MMC", false, "https://www.mtgmintcard.com/shopping-cart?utm_campaign=banmint&utm_medium=referral&utm_source=banmint#ban="},
		{"MP", false, "https://manapool.com/cart?ref=banmp#ban="},
		{"CT1DR", false, "https://www.cardtrader.com/cart/edit?share_code=banct#ban="},
		{"CSI", true, "https://www.coolstuffinc.com/buylist_cart.php?utm_referrer=bancsi#ban="},
		// The list rides inside u, where a tool that skips the redirect finds it
		{"SCG", true, "https://goto.starcitygames.com/c/123/3052179/37198?u=https%3A%2F%2Fsellyourcards.starcitygames.com%2Fmtg%2Fuploads%23ban%3DSGL-A1%3A2%26v%3D"},
		{"TCGPlayer", false, "https://partner.tcgplayer.com/c/4242/1830156/21018?u=https%3A%2F%2Fwww.tcgplayer.com%2Fcart%23ban%3D1828-15955-25-m%3A2%26v%3D"},
		{"F2F", false, "https://facetofacegames.com/cart?dt_id=3825885#ban="},
		{"F2F", true, "https://facetofacegames.com/pages/sell-cards?dt_id=3825885#ban="},
		// A store with no affiliate query keeps its plain page
		{"ABUGames", true, "https://abugames.com/cartview/buylist#ban="},
	} {
		got := cartLoadFor(currentPrices(), tc.key, tc.buylist, entries).Link
		if !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s link = %q, want it to start %q", tc.key, got, tc.want)
		}
		// The affiliate query keeps the whole fragment after it
		if !strings.HasSuffix(got, cartVersion()) && !strings.HasSuffix(got, "side=retail") && !strings.HasSuffix(got, "side%3Dretail") {
			t.Errorf("%s link = %q lost the end of its list", tc.key, got)
		}
	}

	// A list too long for SCG's redirector goes after it
	long := "https://sellyourcards.starcitygames.com/mtg/uploads#ban=" + strings.Repeat("SGL-MTG-PRM-PRE_OGW_063-ENF1:1,", 300) + "&v=abc"
	got := affiliated("SCG", long)
	want := "https://goto.starcitygames.com/c/123/3052179/37198?u=https%3A%2F%2Fsellyourcards.starcitygames.com%2Fmtg%2Fuploads#ban="
	if !strings.HasPrefix(got, want) || !strings.HasSuffix(got, "&v=abc") {
		t.Errorf("long SCG link = %.200q..., want it to start %q", got, want)
	}

	// TCGplayer's the same
	long = "https://www.tcgplayer.com/cart#ban=" + strings.Repeat("1828-15955-25-m:1,", 400) + "&v=abc"
	got = affiliated("TCG", long)
	want = "https://partner.tcgplayer.com/c/4242/1830156/21018?u=https%3A%2F%2Fwww.tcgplayer.com%2Fcart#ban=1828-15955-25-m:1,"
	if !strings.HasPrefix(got, want) || !strings.HasSuffix(got, "&v=abc") {
		t.Errorf("long TCG link = %.200q..., want it to start %q", got, want)
	}

	got = affiliated("CK", "https://www.cardkingdom.com/cart")
	if got != "https://www.cardkingdom.com/cart?partner=ban&utm_campaign=ban&utm_medium=affiliate&utm_source=ban" {
		t.Errorf("CK link = %q", got)
	}
}

// The optimizer and arbit tables carry Card Kingdom's buylist id for each
// card, on the row and in the partner_import form, from the buylist the
// page was built from.
func TestCartLoadersCarryCardKingdomIDs(t *testing.T) {
	withSigMode(t, true, false)
	quietUploadLog(t)
	if LogPages["Arbitrage"] == nil {
		LogPages["Arbitrage"] = log.New(io.Discard, "", 0)
		t.Cleanup(func() { delete(LogPages, "Arbitrage") })
	}
	b := fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Card Alpha", "1"}})
	bl := mtgban.BuylistRecord{}
	bl.Add("FIXTUREA-1", &mtgban.BuylistEntry{Conditions: "NM", BuyPrice: 5, Quantity: 1, URL: "u", OriginalID: "ck-777"})
	inv := mtgban.InventoryRecord{}
	inv.Add("FIXTUREA-1", &mtgban.InventoryEntry{Conditions: "NM", Price: 1, Quantity: 1, URL: "u"})
	s := fixtureSite(t, b,
		[]mtgban.Seller{mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Name: "Source Shop", Shorthand: "ZZSRC"})},
		[]mtgban.Vendor{mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{Name: "Card Kingdom", Shorthand: "CK"})})

	form := url.Values{}
	form.Set("mode", "true")
	form["stores"] = []string{"CK"}
	form.Set("minmargin", "true")
	form.Set("margin", "10")
	form.Set("lowval", "")
	form.Set("lowvalabs", "")
	form.Set("rows", "FIXTUREA-1\t1\t\t0\t\n")
	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	s.Upload(rec, req)
	pages := map[string]string{"upload": rec.Body.String()}

	rec = httptest.NewRecorder()
	s.Arbit(rec, httptest.NewRequest(http.MethodGet, "/arbit?source=ZZSRC", nil))
	pages["arbit"] = rec.Body.String()

	for name, page := range pages {
		if !strings.Contains(page, `data-load-ckid="ck-777"`) {
			t.Errorf("%s: the CK row carries no ck-777 id", name)
		}
		if !strings.Contains(page, `"id": ck-777,`) {
			t.Errorf("%s: the partner_import form carries no ck-777 id", name)
		}
	}
}

// Every cart store's prefix is a scope ui.cart accepts, and a load carries it.
func TestCartLoadsCarryTheirPrefix(t *testing.T) {
	stubCartStores(t)
	n, _ := observability.Lookup("ui.cart")
	for _, cs := range cartStores {
		if !slices.Contains(n.Scopes, cs.prefix) {
			t.Errorf("cart store %s is not a ui.cart scope", cs.prefix)
		}
	}
	if len(n.Scopes) != len(cartStores) {
		t.Errorf("ui.cart has %d scopes for %d cart stores", len(n.Scopes), len(cartStores))
	}
	load := cartLoadFor(currentPrices(), "ABUGames", true, []OptimizedUploadEntry{{CardID: "card-a", Quantity: 2}})
	if load.Prefix != "ABU" || load.Store != "ABU" {
		t.Errorf("load = %+v", load)
	}
	mint := cartLoadFor(currentPrices(), "MMC", true, []OptimizedUploadEntry{{CardID: "card-a", Quantity: 2}})
	if mint.Prefix != "MMC" || mint.Store != "MTG Mint Card" {
		t.Errorf("load = %+v", mint)
	}

	// The script counts a data-cart only when it is one of these, in this order.
	src, err := os.ReadFile("js/cart-prompt.js")
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`var CART_PREFIXES = \[([^\]]*)\]`).FindSubmatch(src)
	if line == nil {
		t.Fatal("js/cart-prompt.js has no CART_PREFIXES")
	}
	var script []string
	for _, m := range regexp.MustCompile(`"([^"]*)"`).FindAllSubmatch(line[1], -1) {
		script = append(script, string(m[1]))
	}
	if !slices.Equal(script, n.Scopes) {
		t.Errorf("CART_PREFIXES = %q, ui.cart's scopes %q", script, n.Scopes)
	}
}
