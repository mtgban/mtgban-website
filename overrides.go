package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/simplecloud"

	"github.com/mtgban/mtgban-website/internal/bucketstore"
)

// keyOverridesFile is the name of the overrides object, stored as a sibling of
// the main config file in the same bucket.
const keyOverridesFile = "key_overrides.json"

// Override kinds: retail remaps apply to a seller's inventory, buylist remaps
// to a vendor's buylist. Keeping them separate means the same shorthand can be
// corrected independently on each side.
const (
	overrideKindRetail  = "retail"
	overrideKindBuylist = "buylist"
)

// KeyOverrides maps a seller/vendor shorthand and a kind (retail/buylist) to a
// set of UUID remappings applied when its inventory/buylist is (re)loaded. Each
// remapping is keyed by the wrongly-matched UUID and points at the correct one;
// a correct UUID of "" drops the entries entirely (the listing matches no card).
//
//	{ "CK": { "retail": { "wrong-uuid": "correct-uuid" }, "buylist": { ... } } }
type KeyOverrides map[string]map[string]map[string]string

// keyOverridesStore holds the overrides document, stored in the config bucket
// as a sibling of the main config file. Without one, no listing is remapped.
var keyOverridesStore = &bucketstore.Store[KeyOverrides]{
	Bucket: func(ctx context.Context) (simplecloud.ReadWriter, string, error) {
		return ConfigBucket, configSibling(keyOverridesFile), nil
	},
}

// GetKeyOverrides returns the currently loaded overrides, or nil when none are
// configured.
func GetKeyOverrides() KeyOverrides {
	return keyOverridesStore.Get()
}

// configSibling returns the path of the file named name beside the main
// config file, so it lives in the same place and bucket.
func configSibling(name string) string {
	p := Config().sourcePath
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[:i+1] + name
	}
	return name
}

// loadKeyOverrides (re)reads the overrides file from the config bucket.
func loadKeyOverrides() error {
	return keyOverridesStore.Load(context.Background())
}

// saveKeyOverrides writes the overrides to the config bucket and publishes them
// for subsequent loads. It does not itself re-apply them to already-loaded
// scrapers; callers reload the affected shorthands for that. With the config
// read from a local file it refuses, as there is no editor to save from.
func saveKeyOverrides(overrides KeyOverrides) error {
	if configBucketName() == "" {
		return errors.New("key overrides are edited only with the config on B2")
	}
	return keyOverridesStore.Save(context.Background(), overrides)
}

// validateKeyOverrides returns a list of human-readable problems with the
// overrides: any non-empty target UUID that does not resolve to a known card.
// Wrong-key UUIDs are not validated — a stale/typo'd key is a harmless no-op at
// load time, whereas a bogus target would silently create a dead inventory key.
func validateKeyOverrides(b *matcher.Backend, overrides KeyOverrides) []string {
	var bad []string
	for shorthand, byKind := range overrides {
		for kind, remap := range byKind {
			for wrong, correct := range remap {
				if correct == "" {
					continue // "" means drop the listing, always valid
				}
				if _, err := b.GetUUID(magic.CurrentID(b, correct)); err != nil {
					bad = append(bad, fmt.Sprintf("%s/%s: %s → %s (unknown card)", shorthand, kind, wrong, correct))
				}
			}
		}
	}
	return bad
}

// detectOverrideChains finds remaps whose target is itself remapped within the
// same store (A→B while B→C exists). Such chains are ambiguous when applied at
// load, since entry order is undefined. Returns human-readable descriptions.
func detectOverrideChains(overrides KeyOverrides) []string {
	var chains []string
	for shorthand, byKind := range overrides {
		for kind, remap := range byKind {
			for wrong, correct := range remap {
				if correct == "" {
					continue
				}
				if next, ok := remap[correct]; ok {
					chains = append(chains, fmt.Sprintf("%s/%s: %s → %s, but %s → %s also exists", shorthand, kind, wrong, correct, correct, next))
				}
			}
		}
	}
	return chains
}

// currentKeyOverridesJSON returns the loaded overrides as pretty JSON, for the
// admin editor. With no overrides loaded, or the config read from a local file,
// it returns "", which tells the page to offer no editor.
func currentKeyOverridesJSON() (string, error) {
	if configBucketName() == "" {
		return "", nil
	}
	return keyOverridesStore.JSON()
}

// reloadOverriddenScrapers re-reads from the data bucket every scraper whose
// shorthand is in the set, so freshly-saved overrides take effect immediately
// instead of waiting for the next scheduled load. It is a no-op without a data
// bucket (e.g. API mode), where scrapers pick up changes on their next load.
func (s *site) reloadOverriddenScrapers(shorthands map[string]struct{}) {
	if DataBucket == nil || len(shorthands) == 0 {
		return
	}
	for name, scrapersConfig := range s.prices().scrapers.byStore {
		for kind, list := range scrapersConfig {
			for _, shorthand := range list {
				if _, ok := shorthands[shorthand]; ok {
					go func(bucket simplecloud.Reader, game matcher.Game, name, kind, shorthand string) {
						defer recoverJob("override reload " + name + "/" + kind + "/" + shorthand)
						err := s.loadScraperWithRetry(bucket, game, name, kind, shorthand)
						if errors.Is(err, errDroppedDump) {
							log.Printf("override reload %s/%s/%s: %v", name, kind, shorthand, err)
							return
						}
						if err != nil {
							// No other caller reports this reload's refusal
							ServerNotify("refresh", fmt.Sprintf("override reload %s/%s/%s: %v", name, kind, shorthand, err), true)
							return
						}
						s.pokeAlerts(kind)
					}(DataBucket, Config().Game, name, kind, shorthand)
				}
			}
		}
	}
}

// remapRecord moves entries from each wrong UUID to its correct UUID in place,
// merging into any entries already there. A correct UUID of "" drops the wrong
// entries. The overrides may spell an id as an older datastore did. It is
// generic over the inventory and buylist record element types.
func remapRecord[E any](b *matcher.Backend, record map[string][]E, remap map[string]string) {
	for wrong, correct := range remap {
		wrong, correct = magic.CurrentID(b, wrong), magic.CurrentID(b, correct)
		entries, ok := record[wrong]
		if !ok {
			continue
		}
		delete(record, wrong)
		if correct == "" {
			continue
		}
		record[correct] = append(record[correct], entries...)
	}
}

// applyInventoryOverrides returns a seller whose inventory has had this seller's
// wrong->correct UUID remappings applied. The seller is returned untouched when
// it has no configured overrides.
func applyInventoryOverrides(b *matcher.Backend, seller mtgban.Seller) mtgban.Seller {
	remap := GetKeyOverrides()[seller.Info().Shorthand][overrideKindRetail]
	if len(remap) == 0 {
		return seller
	}
	inv := seller.Inventory()
	remapRecord(b, inv, remap)
	return mtgban.NewSellerFromInventory(inv, seller.Info())
}

// applyBuylistOverrides is the buylist counterpart of applyInventoryOverrides.
func applyBuylistOverrides(b *matcher.Backend, vendor mtgban.Vendor) mtgban.Vendor {
	remap := GetKeyOverrides()[vendor.Info().Shorthand][overrideKindBuylist]
	if len(remap) == 0 {
		return vendor
	}
	bl := vendor.Buylist()
	remapRecord(b, bl, remap)
	return mtgban.NewVendorFromBuylist(bl, vendor.Info())
}
