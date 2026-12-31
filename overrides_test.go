package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
)

func TestApplyOverridesByKind(t *testing.T) {
	ov := KeyOverrides{
		"CK": {
			overrideKindRetail:  {"wrongR": "rightR"},
			overrideKindBuylist: {"wrongB": "rightB"},
		},
	}
	keyOverridesStore.Set(ov)
	t.Cleanup(func() { keyOverridesStore.Set(KeyOverrides{}) })

	// Retail overrides apply to a seller's inventory.
	inv := mtgban.InventoryRecord{"wrongR": {{Price: 1}}, "wrongB": {{Price: 9}}}
	seller := applyInventoryOverrides(respelledBackend(), mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: "CK"}))
	got := seller.Inventory()
	if _, ok := got["wrongR"]; ok {
		t.Error("retail wrong key should have been remapped away")
	}
	if _, ok := got["rightR"]; !ok {
		t.Error("retail correct key missing after remap")
	}
	// The buylist override must not touch the inventory.
	if _, ok := got["wrongB"]; !ok {
		t.Error("buylist override leaked into retail apply")
	}

	// Buylist overrides apply to a vendor's buylist.
	bl := mtgban.BuylistRecord{"wrongB": {{}}, "wrongR": {{}}}
	vendor := applyBuylistOverrides(respelledBackend(), mtgban.NewVendorFromBuylist(bl, mtgban.ScraperInfo{Shorthand: "CK"}))
	gotbl := vendor.Buylist()
	if _, ok := gotbl["wrongB"]; ok {
		t.Error("buylist wrong key should have been remapped away")
	}
	if _, ok := gotbl["rightB"]; !ok {
		t.Error("buylist correct key missing after remap")
	}
	if _, ok := gotbl["wrongR"]; !ok {
		t.Error("retail override leaked into buylist apply")
	}
}

// An override written before the datastore respelled its ids still applies.
func TestOverridesAreRespelled(t *testing.T) {
	keyOverridesStore.Set(KeyOverrides{"CK": {overrideKindRetail: {"card_n": "foil_f"}}})
	t.Cleanup(func() { keyOverridesStore.Set(KeyOverrides{}) })
	inv := mtgban.InventoryRecord{"card": {{Price: 1}}}
	b := respelledBackend()
	got := applyInventoryOverrides(b, mtgban.NewSellerFromInventory(inv, mtgban.ScraperInfo{Shorthand: "CK"})).Inventory()
	if len(got) != 1 || len(got["foil"]) != 1 {
		t.Errorf("inventory = %v, want the entry under foil", got)
	}
	if bad := validateKeyOverrides(b, GetKeyOverrides()); len(bad) != 0 {
		t.Errorf("refused on save: %v", bad)
	}
}

// The reload after an override save has no caller to report to, so it posts
// its own refusal, once.
func TestOverrideReloadPostsARefusalOnce(t *testing.T) {
	withLocalDumpsBucket(t, "magic")
	posts := serverWebhook(t)

	now := time.Now()
	vendors := []mtgban.Vendor{buylistOf("CK", 300, now.Add(-time.Hour))}
	withPrices(t, currentPrices().sellers, vendors)
	writeVendorDump(t, filepath.Join("magic", "cardkingdom", "buylist", "CK.json.xz"), buylistOf("CK", 3, now))
	testSite.updateScraperIndexStore("cardkingdom", map[string][]string{"buylist": {"CK"}})

	testSite.reloadOverriddenScrapers(map[string]struct{}{"CK": {}})

	got := postsSent(t, posts)
	if len(got) != 1 || got[0] != "@here override reload cardkingdom/buylist/CK: new buylist is missing too many entries" {
		t.Errorf("posts = %q, want the one override notice naming the refusal", got)
	}
	if len(currentPrices().vendors[0].Buylist()) != 300 {
		t.Errorf("served buylist has %d entries, want the old 300", len(currentPrices().vendors[0].Buylist()))
	}
}
