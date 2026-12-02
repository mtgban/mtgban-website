package timeseries

import (
	"context"
	"errors"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// An empty id is refused before any query, so a nil-db client can ask.
func TestResolveMagicBanIDRefusesAnEmptyID(t *testing.T) {
	var c Client
	if _, err := c.ResolveMagicBanID(context.Background(), "", MagicVariant{MtgjsonUUID: "ffffffff-0000-0000-0000-000000000001"}); !errors.Is(err, ErrEmptyMagicID) {
		t.Errorf("err = %v, want ErrEmptyMagicID", err)
	}
}

func TestMagicVariantNormalized(t *testing.T) {
	cases := []struct {
		name string
		in   MagicVariant
		want MagicVariant
	}{
		{
			name: "strips matcher suffix and normalizes english",
			in:   MagicVariant{MtgjsonUUID: "abcdef01-2345-6789-abcd-ef0123456789_f", Language: "English"},
			want: MagicVariant{MtgjsonUUID: "abcdef01-2345-6789-abcd-ef0123456789", Language: ""},
		},
		{
			name: "keeps a clean uuid and a real language",
			in:   MagicVariant{MtgjsonUUID: "abcdef01-2345-6789-abcd-ef0123456789", IsFoil: true, Language: "Japanese"},
			want: MagicVariant{MtgjsonUUID: "abcdef01-2345-6789-abcd-ef0123456789", IsFoil: true, Language: "Japanese"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.in.normalized()
			if got != tc.want {
				t.Errorf("normalized() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestBuildWarmVariantQuery(t *testing.T) {
	cases := []struct {
		name      string
		scope     VariantScope
		wantWhere string
		wantArgs  []any
	}{
		{
			name:      "no scope reads the whole table",
			scope:     VariantScope{},
			wantWhere: "",
		},
		{
			name:      "magic only",
			scope:     VariantScope{Magic: true},
			wantWhere: "WHERE mtgjson_uuid IS NOT NULL",
		},
		{
			name:      "one category",
			scope:     VariantScope{TCGCategoryIDs: []int{71}},
			wantWhere: "WHERE tcgp_category_id IN ($1)",
			wantArgs:  []any{71},
		},
		{
			name:      "magic plus the categories it ingests",
			scope:     VariantScope{Magic: true, TCGCategoryIDs: []int{71, 89}},
			wantWhere: "WHERE mtgjson_uuid IS NOT NULL OR tcgp_category_id IN ($1,$2)",
			wantArgs:  []any{71, 89},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			query, args := buildWarmVariantQuery(tc.scope)
			if !strings.HasPrefix(query, "SELECT ban_id") {
				t.Fatalf("query does not select the variant columns: %s", query)
			}
			_, where, found := strings.Cut(query, "WHERE ")
			switch {
			case tc.wantWhere == "" && found:
				t.Errorf("unscoped warm got a WHERE clause: %s", query)
			case tc.wantWhere != "":
				if !found {
					t.Fatalf("scoped warm got no WHERE clause: %s", query)
				}
				if got := "WHERE " + strings.TrimSpace(where); got != tc.wantWhere {
					t.Errorf("where = %q, want %q", got, tc.wantWhere)
				}
			}
			if len(args) != len(tc.wantArgs) {
				t.Fatalf("args = %v, want %v", args, tc.wantArgs)
			}
			for i := range args {
				if args[i] != tc.wantArgs[i] {
					t.Errorf("args[%d] = %v, want %v", i, args[i], tc.wantArgs[i])
				}
			}
		})
	}
}

// A derived id is the variant's own numbers laid side by side, so it can be
// read off by eye and computed anywhere without asking the table.
func TestTCGBanIDLayout(t *testing.T) {
	got, ok := TCGBanID(TCGVariant{CategoryID: 71, ProductID: 492703, SubType: "Cold Foil"})
	if !ok {
		t.Fatal("TCGBanID refused a Lorcana cold foil")
	}
	if want := int64(71)<<40 | int64(492703)<<8 | 4; got != want {
		t.Errorf("TCGBanID = %d, want %d", got, want)
	}
}

// Every derived id has to sit above the identity sequence the existing rows
// were numbered from, or a new row could take an old row's id, and under 2^53
// so the browser reads the same number the server wrote.
func TestTCGBanIDRange(t *testing.T) {
	const identityCeiling = 1 << 32 // the sequence stood at ~2M when ids were first derived
	lo, _ := TCGBanID(TCGVariant{CategoryID: 1, ProductID: 1, SubType: ""})
	hi, _ := TCGBanID(TCGVariant{CategoryID: tcgBanIDMaxCategory, ProductID: tcgBanIDMaxProduct, SubType: "Unlimited Edition Rainbow Foil"})
	if lo <= identityCeiling {
		t.Errorf("lowest derived id %d is inside the identity range", lo)
	}
	if hi >= 1<<53 {
		t.Errorf("highest derived id %d is past 2^53", hi)
	}
}

// Two variants never share an id, since the id is the unique key.
func TestTCGBanIDDistinct(t *testing.T) {
	seen := map[int64]TCGVariant{}
	for _, cat := range []int{1, 2, 71, tcgBanIDMaxCategory} {
		for _, prod := range []int{1, 2, 492703, tcgBanIDMaxProduct} {
			for subType := range tcgSubTypeCodes {
				v := TCGVariant{CategoryID: cat, ProductID: prod, SubType: subType}
				id, ok := TCGBanID(v)
				if !ok {
					t.Fatalf("TCGBanID refused %+v", v)
				}
				if prev, dup := seen[id]; dup {
					t.Fatalf("%+v and %+v share id %d", prev, v, id)
				}
				seen[id] = v
			}
		}
	}
}

// Anything the layout cannot hold falls back to the sequence, rather than
// wrapping into another variant's id.
func TestTCGBanIDRefuses(t *testing.T) {
	for _, v := range []TCGVariant{
		{CategoryID: 71, ProductID: 1, SubType: "Etched Galaxy Foil"},
		{CategoryID: 0, ProductID: 1, SubType: "Normal"},
		{CategoryID: tcgBanIDMaxCategory + 1, ProductID: 1, SubType: "Normal"},
		{CategoryID: 71, ProductID: 0, SubType: "Normal"},
		{CategoryID: 71, ProductID: tcgBanIDMaxProduct + 1, SubType: "Normal"},
	} {
		if id, ok := TCGBanID(v); ok {
			t.Errorf("TCGBanID(%+v) = %d, want a refusal", v, id)
		}
	}
}

// The codes are baked into every id filed with them, so a code that changed
// or a name that left would re-key a printing.
func TestTCGSubTypeCodesStayPut(t *testing.T) {
	codes := map[int64]string{}
	for name, code := range tcgSubTypeCodes {
		if code >= 1<<tcgBanIDProductShift {
			t.Errorf("%q has code %d, past the sub-type field", name, code)
		}
		if prev, dup := codes[code]; dup {
			t.Errorf("%q and %q share code %d", prev, name, code)
		}
		codes[code] = name
	}
	if tcgSubTypeCodes["Normal"] != 1 || tcgSubTypeCodes["Cold Foil"] != 4 ||
		tcgSubTypeCodes["Unlimited Edition Rainbow Foil"] != 16 {
		t.Error("a sub-type code was renumbered")
	}
}

// A variant minted after the warm pass answers from the overlay; the next
// warm drops from the overlay what it read from the table and keeps what it
// did not, so a mint that landed mid-warm is not minted twice.
func TestVariantCacheMintsBetweenWarms(t *testing.T) {
	var vc variantCache
	warmed := "7c3ea479-e463-58e7-b1b0-b217c77dae79"
	minted := warmed + "_f"
	unread := warmed + "_e"

	if _, ok := vc.magicBanID(minted); ok {
		t.Fatal("an empty cache answered")
	}
	vc.setMagicBanID(minted, 2)
	if id, ok := vc.magicBanID(minted); !ok || id != 2 {
		t.Fatalf("minted before any warm = %d/%v, want 2", id, ok)
	}

	vc.publish(&variantIndex{magic: map[string]int64{warmed: 1}})
	if id, ok := vc.magicBanID(warmed); !ok || id != 1 {
		t.Fatalf("warmed = %d/%v, want 1", id, ok)
	}
	if id, ok := vc.magicBanID(minted); !ok || id != 2 {
		t.Fatalf("mint the warm did not read = %d/%v, want 2 kept", id, ok)
	}

	vc.setMagicBanID(minted, 2)
	if id, ok := vc.magicBanID(minted); !ok || id != 2 {
		t.Fatalf("minted after the warm = %d/%v, want 2", id, ok)
	}
	vc.setMagicBanID(unread, 3)
	vc.publish(&variantIndex{magic: map[string]int64{warmed: 1, minted: 2}})
	if id, ok := vc.magicBanID(minted); !ok || id != 2 {
		t.Fatalf("re-warmed mint = %d/%v, want 2", id, ok)
	}
	if id, ok := vc.magicBanID(unread); !ok || id != 3 {
		t.Fatalf("mint absent from the index = %d/%v, want 3 kept", id, ok)
	}
	if len(vc.mintedMagic) != 1 {
		t.Errorf("overlay holds %d entries after a warm, want only the unread mint", len(vc.mintedMagic))
	}
}

// ProviderIDs is providers.json's ids: every seeded id once, ascending, and
// a copy the caller may change.
func TestProviderIDs(t *testing.T) {
	ids := ProviderIDs()
	if want := []int16{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}; !slices.Equal(ids, want) {
		t.Errorf("ProviderIDs() = %v, want %v", ids, want)
	}
	ids[0] = 99
	if ProviderIDs()[0] != 1 {
		t.Error("ProviderIDs() handed out the seed itself")
	}
}

// providers.json, the SQL seed and the Provider constants name the same
// providers: the seed's rows are the file's, in order.
func TestProvidersMatchTheSeed(t *testing.T) {
	raw, err := os.ReadFile("../db_migration/02_seed_providers.sql")
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile(`\((\d+),\s*'([^']*)',\s*'([^']*)',\s*'([^']*)',\s*'([^']*)'\)`)
	var seed []Provider
	for _, m := range row.FindAllStringSubmatch(string(raw), -1) {
		id, _ := strconv.Atoi(m[1])
		seed = append(seed, Provider{ID: int16(id), Shorthand: m[2], PublicName: m[3], Kind: m[4], Currency: m[5]})
	}
	got := Providers()
	if len(seed) != len(got) || len(got) == 0 {
		t.Fatalf("seed has %d rows, providers.json %d, want the same, more than none", len(seed), len(got))
	}
	for i, want := range seed {
		p := got[i]
		p.HistoryKey = ""
		if p != want {
			t.Errorf("row %d: providers.json %+v, seed %+v", i, p, want)
		}
		if got[i].HistoryKey == "" {
			t.Errorf("provider %d has no history key", got[i].ID)
		}
	}
	got[0].ID = 99
	if Providers()[0].ID != 1 {
		t.Error("Providers() handed out the list itself")
	}
}

// Each Provider constant is the id of the file's entry with its shorthand.
func TestProviderConstantsMatchTheFile(t *testing.T) {
	ids := map[string]int16{}
	for _, p := range Providers() {
		ids[p.Shorthand] = p.ID
	}
	for _, tc := range []struct {
		constant  int16
		shorthand string
	}{
		{ProviderCKRetail, "CKRetail"},
		{ProviderCKBuylist, "CKBuylist"},
		{ProviderTCGLow, "TCGLow"},
		{ProviderTCGMarket, "TCGMarket"},
		{ProviderTCGMid, "TCGMid"},
		{ProviderTCGHigh, "TCGHigh"},
		{ProviderTCGDirectLow, "TCGDirectLow"},
		{ProviderMKMLow, "MKMLow"},
		{ProviderMKMTrend, "MKMTrend"},
		{ProviderSCGBuylist, "SCGBuylist"},
		{ProviderABUBuylist, "ABUBuylist"},
		{ProviderCSIBuylist, "CSIBuylist"},
		{ProviderSealedEV, "SealedEV"},
		{ProviderHABuylist, "HABuylist"},
	} {
		if id, ok := ids[tc.shorthand]; !ok || id != tc.constant {
			t.Errorf("%s: constant %d, providers.json %d (listed %t)", tc.shorthand, tc.constant, id, ok)
		}
	}
}

// A bare mtgjson uuid resolves to its base printing, whatever order the
// finishes were filed in, and a TCGplayer product to its Normal sub-type, or
// else its first; an id with no variant resolves to nothing.
func TestLookupBanIDsLive(t *testing.T) {
	c := scratchClient(t)
	ctx := context.Background()
	const uuid, product, noNormal = "ffffffff-0000-4000-8000-0000000000aa", 990002, 990003
	t.Cleanup(func() {
		_, _ = c.db.ExecContext(ctx, `DELETE FROM variants WHERE mtgjson_uuid=$1 OR tcgp_product_id IN ($2,$3)`, uuid, product, noNormal)
	})
	insert := func(q string, args ...any) int64 {
		t.Helper()
		var id int64
		if err := c.db.QueryRowContext(ctx, q, args...).Scan(&id); err != nil {
			t.Fatalf("insert variant: %v", err)
		}
		return id
	}
	magic := `INSERT INTO variants (mtgjson_uuid, is_foil) VALUES ($1,$2) RETURNING ban_id`
	tcg := `INSERT INTO variants (tcgp_category_id, tcgp_product_id, tcgp_sub_type) VALUES (71,$1,$2) RETURNING ban_id`
	insert(magic, uuid, true)
	base := insert(magic, uuid, false)
	insert(tcg, product, "Foil")
	normal := insert(tcg, product, "Normal")
	holo := insert(tcg, noNormal, "Holofoil")
	insert(tcg, noNormal, "Reverse Holofoil")

	for _, tc := range []struct {
		id   string
		want int64
		ok   bool
	}{
		{uuid, base, true},
		{uuid + "_f", base, true},
		{"ffffffff-0000-4000-8000-0000000000ab", 0, false},
	} {
		got, ok, err := c.LookupMagicBanIDByUUID(ctx, tc.id)
		if err != nil || got != tc.want || ok != tc.ok {
			t.Errorf("LookupMagicBanIDByUUID(%s) = %d %v %v; want %d %v", tc.id, got, ok, err, tc.want, tc.ok)
		}
	}
	for _, tc := range []struct {
		product int
		want    VariantInfo
		ok      bool
	}{
		{product, VariantInfo{BanID: normal, TCGCategoryID: 71, TCGProductID: product, TCGSubType: "Normal"}, true},
		{noNormal, VariantInfo{BanID: holo, TCGCategoryID: 71, TCGProductID: noNormal, TCGSubType: "Holofoil"}, true},
		{990004, VariantInfo{}, false},
	} {
		got, ok, err := c.LookupTCGBanID(ctx, tc.product)
		if err != nil || got != tc.want || ok != tc.ok {
			t.Errorf("LookupTCGBanID(%d) = %+v %v %v; want %+v %v", tc.product, got, ok, err, tc.want, tc.ok)
		}
	}
}
