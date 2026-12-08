// Package apiproductlist is the API price list: what is sold, at what
// amount, and under which entitlement. The website renders the pricing page
// from it and the gateway seeds Stripe from it, so both read this one
// embedded file.
//
// The list carries structure (package keys, scopes, modes, the bundled store,
// intervals) and the amounts Stripe is seeded with. The selectable store
// families are not listed: each game site serves its own. Stripe holds the live
// Prices, keyed by LookupKey; the gateway looks them up by key and never
// parses a key. The gateway pins this module by commit, so an edit here
// reaches customers when the gateway bumps its dependency. The Patreon bundle
// is not listed: it is sold through Patreon and granted as a manual
// entitlement.
package apiproductlist

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

//go:embed products.json
var embedded []byte

// StoreScopeExplicit marks a package whose stores the customer picks.
const StoreScopeExplicit = "explicit"

// StoreScopeBase is the BASE_ACCESS preset: singles from the main region plus metadata-only indexes.
const StoreScopeBase = "BASE_ACCESS"

// StoreScopeAll is the ALL_ACCESS preset: every store; modes decide sealed.
const StoreScopeAll = "ALL_ACCESS"

// StoreScopes are the store_scope values a package may carry.
var StoreScopes = []string{StoreScopeExplicit, StoreScopeBase, StoreScopeAll}

// ModeNewspaper is the newspaper reports mode, which an add-on grants.
const ModeNewspaper = "newspaper"

// ModeHistory is the price-history mode; a package granting it grants nothing else.
const ModeHistory = "history"

// Modes are the API modes a package or add-on may grant, and the order a package must list them in.
var Modes = []string{"retail", "buylist", "sealed", "graded", ModeNewspaper, ModeHistory}

// Currencies are the currencies Stripe is seeded in.
var Currencies = []string{"usd"}

var (
	keyPattern     = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	familyPattern  = regexp.MustCompile(`^[A-Z0-9]+$`)
	validIntervals = []string{"month"}
)

// Package is one price-data tier.
type Package struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	// Monthly is the price per month in the smallest unit of the currency (cents for usd).
	Monthly    int64  `json:"monthly"`
	StoreScope string `json:"store_scope"`
	// IncludedStores is how many selectable stores the price includes beyond the bundled one.
	IncludedStores int `json:"included_stores"`
	// BundledStore is the Family code of the store an explicit package
	// always includes, as the scrapers spell it ("TCG"); set on an explicit
	// package only.
	BundledStore string   `json:"bundled_store,omitempty"`
	Modes        []string `json:"modes"`
	// LookbackDays is how far back a history package reads; 0 on a price package.
	LookbackDays int `json:"lookback_days,omitempty"`
	// Icon, Subtitle, and Bullets are the pricing page copy. Icon names one
	// of the page's tier icons.
	Icon     string   `json:"icon"`
	Subtitle string   `json:"subtitle"`
	Bullets  []string `json:"bullets"`
	// Caveats are what the package lacks, drawn as crosses; may be empty.
	Caveats []string `json:"caveats,omitempty"`
}

// IsHistory reports whether the package is the price-history one.
func (p Package) IsHistory() bool {
	return slices.Contains(p.Modes, ModeHistory)
}

// Addon is an extra a package can carry: counted per unit, or bought once to grant a mode.
type Addon struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	// Monthly is the price per unit per month in the smallest unit of the currency (cents for usd).
	Monthly int64 `json:"monthly"`
	// FirstMonthly is the first unit's price per month; 0 means every unit costs Monthly.
	FirstMonthly int64    `json:"first_monthly,omitempty"`
	AppliesTo    []string `json:"applies_to"`
	// GrantsMode is the mode a bought-once add-on grants; empty on a counted one.
	GrantsMode string `json:"grants_mode,omitempty"`
}

// Interval is a billing cadence. A non-public one needs an invite.
type Interval struct {
	Key      string `json:"key"`
	Interval string `json:"interval"`
	Count    int64  `json:"count"`
	Public   bool   `json:"public"`
}

// ProductList is the whole price list.
type ProductList struct {
	Currency  string     `json:"currency"`
	Packages  []Package  `json:"packages"`
	Addons    []Addon    `json:"addons"`
	Intervals []Interval `json:"intervals"`
	// IncludedGames is how many games the base price covers; the buyer picks which.
	IncludedGames int `json:"included_games"`
}

// Bundles reports whether an explicit package bundles the store family,
// whose Family code is compared without case.
func (c *ProductList) Bundles(family string) bool {
	return slices.ContainsFunc(c.Packages, func(p Package) bool {
		return p.BundledStore != "" && strings.EqualFold(p.BundledStore, family)
	})
}

// Load parses the embedded list.
func Load() (*ProductList, error) {
	return Parse(embedded)
}

// MustLoad is Load for package initializers; the embedded file is under test.
func MustLoad() *ProductList {
	c, err := Load()
	if err != nil {
		panic(err)
	}
	return c
}

// Parse decodes and validates a product list document.
func Parse(data []byte) (*ProductList, error) {
	var c ProductList
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("apiproductlist: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("apiproductlist: %w", err)
	}
	return &c, nil
}

// Validate reports the first thing wrong with the list.
func (c *ProductList) Validate() error {
	if !slices.Contains(Currencies, c.Currency) {
		return fmt.Errorf("currency must be one of %v", Currencies)
	}
	if len(c.Packages) == 0 {
		return errors.New("at least one package is required")
	}
	// Packages, add-ons, and intervals share one key space: all of them become Stripe lookup keys.
	seen := map[string]bool{}
	claim := func(key string) error {
		if !keyPattern.MatchString(key) {
			return fmt.Errorf("key %q must match %s", key, keyPattern)
		}
		if seen[key] {
			return fmt.Errorf("duplicate key %q", key)
		}
		seen[key] = true
		return nil
	}
	for _, p := range c.Packages {
		if err := claim(p.Key); err != nil {
			return err
		}
		if p.Name == "" {
			return fmt.Errorf("package %s: name is empty", p.Key)
		}
		if p.Icon == "" {
			return fmt.Errorf("package %s: icon is empty", p.Key)
		}
		if p.Subtitle == "" {
			return fmt.Errorf("package %s: subtitle is empty", p.Key)
		}
		if len(p.Bullets) == 0 {
			return fmt.Errorf("package %s: at least one bullet is required", p.Key)
		}
		for i, b := range p.Bullets {
			if strings.TrimSpace(b) == "" {
				return fmt.Errorf("package %s: bullet %d is empty", p.Key, i+1)
			}
		}
		for i, c := range p.Caveats {
			if strings.TrimSpace(c) == "" {
				return fmt.Errorf("package %s: caveat %d is empty", p.Key, i+1)
			}
		}
		if p.Monthly <= 0 {
			return fmt.Errorf("package %s: monthly must be positive", p.Key)
		}
		if err := validateModes(p.Key, p.Modes); err != nil {
			return err
		}
		if p.StoreScope != StoreScopeExplicit && p.BundledStore != "" {
			return fmt.Errorf("package %s: bundled_store applies to an explicit scope only", p.Key)
		}
		if p.IsHistory() {
			if len(p.Modes) != 1 {
				return fmt.Errorf("package %s: history is a package of its own, not a mode beside prices", p.Key)
			}
			if p.StoreScope != "" {
				return fmt.Errorf("package %s: a history package has no store_scope", p.Key)
			}
			if p.IncludedStores != 0 {
				return fmt.Errorf("package %s: included_stores applies to an explicit scope only", p.Key)
			}
			if p.LookbackDays < 1 {
				return fmt.Errorf("package %s: lookback_days must be at least 1", p.Key)
			}
			continue
		}
		if p.LookbackDays != 0 {
			return fmt.Errorf("package %s: lookback_days applies to a history package only", p.Key)
		}
		if !slices.Contains(StoreScopes, p.StoreScope) {
			return fmt.Errorf("package %s: store_scope must be one of %v", p.Key, StoreScopes)
		}
		if p.StoreScope == StoreScopeExplicit && p.IncludedStores < 1 {
			return fmt.Errorf("package %s: included_stores must be at least 1 for an explicit scope", p.Key)
		}
		if p.StoreScope != StoreScopeExplicit && p.IncludedStores != 0 {
			return fmt.Errorf("package %s: included_stores applies to an explicit scope only", p.Key)
		}
		if p.StoreScope == StoreScopeExplicit && !familyPattern.MatchString(p.BundledStore) {
			return fmt.Errorf("package %s: bundled_store %q must be a Family code, capital letters and digits", p.Key, p.BundledStore)
		}
	}
	for _, a := range c.Addons {
		if err := claim(a.Key); err != nil {
			return err
		}
		if a.Name == "" {
			return fmt.Errorf("addon %s: name is empty", a.Key)
		}
		if a.Monthly <= 0 {
			return fmt.Errorf("addon %s: monthly must be positive", a.Key)
		}
		if err := uniqueList("addon "+a.Key+" applies_to", a.AppliesTo, c.hasPackage, "a known package"); err != nil {
			return err
		}
		if a.GrantsMode != "" && !isMode(a.GrantsMode) {
			return fmt.Errorf("addon %s: grants_mode %q must be one of %v", a.Key, a.GrantsMode, Modes)
		}
		if a.FirstMonthly < 0 {
			return fmt.Errorf("addon %s: first_monthly must not be negative", a.Key)
		}
		if a.FirstMonthly > 0 && a.GrantsMode != "" {
			return fmt.Errorf("addon %s: first_monthly applies to a counted add-on only", a.Key)
		}
		if a.GrantsMode != "" {
			for _, key := range a.AppliesTo {
				if p, ok := c.Package(key); ok && slices.Contains(p.Modes, a.GrantsMode) {
					return fmt.Errorf("addon %s: applies to %s, which already grants %s", a.Key, key, a.GrantsMode)
				}
			}
		}
	}
	if len(c.Intervals) == 0 {
		return errors.New("at least one interval is required")
	}
	public := false
	for _, iv := range c.Intervals {
		if err := claim(iv.Key); err != nil {
			return err
		}
		if !slices.Contains(validIntervals, iv.Interval) {
			return fmt.Errorf("interval %s: interval must be one of %v", iv.Key, validIntervals)
		}
		if iv.Count < 1 {
			return fmt.Errorf("interval %s: count must be at least 1", iv.Key)
		}
		public = public || iv.Public
	}
	if !public {
		return errors.New("at least one interval must be public")
	}
	if c.IncludedGames < 1 {
		return errors.New("included_games must be at least 1")
	}
	return c.checkLookupKeyCollisions()
}

// checkLookupKeyCollisions reports when two items and intervals produce the same Stripe lookup key.
func (c *ProductList) checkLookupKeyCollisions() error {
	seen := map[string]bool{}
	items := make([]string, 0, len(c.Packages)+len(c.Addons))
	for _, p := range c.Packages {
		items = append(items, p.Key)
	}
	for _, a := range c.Addons {
		items = append(items, a.Key)
	}
	for _, item := range items {
		for _, iv := range c.Intervals {
			key := LookupKey(item, iv.Key)
			if seen[key] {
				return fmt.Errorf("lookup key %q is produced by more than one item and interval", key)
			}
			seen[key] = true
		}
	}
	return nil
}

// validateModes checks a package lists known modes once each, in canonical order.
func validateModes(key string, modes []string) error {
	field := "package " + key + " modes"
	if err := uniqueList(field, modes, isMode, "one of "+fmt.Sprint(Modes)); err != nil {
		return err
	}
	last := -1
	for _, m := range modes {
		i := slices.Index(Modes, m)
		if i < last {
			return fmt.Errorf("%s: must be listed in the order %v", field, Modes)
		}
		last = i
	}
	return nil
}

// uniqueList checks a list is non-empty, every entry passes ok, and none repeats.
func uniqueList(field string, items []string, ok func(string) bool, want string) error {
	if len(items) == 0 {
		return fmt.Errorf("%s is empty", field)
	}
	for i, s := range items {
		if !ok(s) {
			return fmt.Errorf("%s: %q must be %s", field, s, want)
		}
		if slices.Contains(items[:i], s) {
			return fmt.Errorf("%s: duplicate %q", field, s)
		}
	}
	return nil
}

func isMode(m string) bool {
	return slices.Contains(Modes, m)
}

func (c *ProductList) hasPackage(key string) bool {
	_, ok := c.Package(key)
	return ok
}

// Package returns the package with that key.
func (c *ProductList) Package(key string) (Package, bool) {
	for _, p := range c.Packages {
		if p.Key == key {
			return p, true
		}
	}
	return Package{}, false
}

// Addon returns the add-on with that key.
func (c *ProductList) Addon(key string) (Addon, bool) {
	for _, a := range c.Addons {
		if a.Key == key {
			return a, true
		}
	}
	return Addon{}, false
}

// Interval returns the interval with that key.
func (c *ProductList) Interval(key string) (Interval, bool) {
	for _, iv := range c.Intervals {
		if iv.Key == key {
			return iv, true
		}
	}
	return Interval{}, false
}

// PublicIntervals returns the intervals a customer may pick without an invite.
func (c *ProductList) PublicIntervals() []Interval {
	var out []Interval
	for _, iv := range c.Intervals {
		if iv.Public {
			out = append(out, iv)
		}
	}
	return out
}

// Applies reports whether the add-on can be attached to the package.
func (a Addon) Applies(packageKey string) bool {
	return slices.Contains(a.AppliesTo, packageKey)
}

// Amount is the charge per billing period for a monthly amount.
// Callers pass a Monthly from the embedded list, which Validate holds to
// Monthly > 0 and Count >= 1; the product is not checked for overflow.
func (iv Interval) Amount(monthly int64) (int64, error) {
	if iv.Interval == "month" {
		return monthly * iv.Count, nil
	}
	return 0, fmt.Errorf("apiproductlist: interval %s: unsupported unit %q", iv.Key, iv.Interval)
}

// Stepped reports whether the first unit costs differently from the rest.
func (a Addon) Stepped() bool {
	return a.FirstMonthly > 0
}

// Amount is what qty units of the add-on cost over one interval.
func (a Addon) Amount(iv Interval, qty int64) (int64, error) {
	if qty <= 0 {
		return 0, nil
	}
	rest, err := iv.Amount(a.Monthly)
	if err != nil {
		return 0, err
	}
	if !a.Stepped() {
		return rest * qty, nil
	}
	first, err := iv.Amount(a.FirstMonthly)
	if err != nil {
		return 0, err
	}
	return first + rest*(qty-1), nil
}

// LookupKey is the Stripe lookup_key for an item billed at an interval.
// Consumers look prices up by the whole key and never split it; Validate
// rejects any two item and interval pairs that would produce the same key.
func LookupKey(itemKey, intervalKey string) string {
	return itemKey + "_" + intervalKey
}
