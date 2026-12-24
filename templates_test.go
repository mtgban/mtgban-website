package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"html/template"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"text/template/parse"
	"time"

	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/alerts"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/palette"
	"github.com/mtgban/mtgban-website/internal/sessionstore"
)

// TestTemplatesParse parses every template the way production does (via the
// shared funcMap), catching syntax errors and references to unregistered
// template functions such as a mistyped buylist_badge.
func TestTemplatesParse(t *testing.T) {
	saved := DevMode
	DevMode = false
	defer func() { DevMode = saved }()

	if _, err := buildTemplateCache(); err != nil {
		t.Fatalf("templates failed to parse: %v", err)
	}
}

// The placeholder is written into src attributes. As a plain string,
// html/template judges a data: URL unsafe there and writes #ZgotmplZ, which
// the browser requests as the page's own address on every view.
func TestCardArtPlaceholderSurvivesSrc(t *testing.T) {
	tmpl := template.Must(template.New("t").Funcs(funcMap).Parse(`<img src="{{card_art_placeholder}}">`))
	var b strings.Builder
	err := tmpl.Execute(&b, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), cardArtPlaceholder) {
		t.Errorf("rendered %s, want the placeholder in src", b.String())
	}
}

// TestTemplatesResolveEveryReference checks that each {{template "x"}} a page
// can actually reach resolves in that page's own set.
//
// TestTemplatesParse cannot see this: html/template resolves a reference when
// it executes, not when it parses, so a block that no file in the set defines
// parses clean and fails on the first request. That is how the set symbol block
// came to be defined in base.html alone while the mobile pages, which are built
// from base-mobile.html, kept calling it -- every one of them 500'd.
//
// Reachability is the same rule the renderer follows, walking out from the base
// the page is built on. A block the base never invokes is never resolved, so a
// reference inside one is not a broken page.
func TestTemplatesResolveEveryReference(t *testing.T) {
	saved := DevMode
	DevMode = false
	defer func() { DevMode = saved }()

	cache, err := buildTemplateCache()
	if err != nil {
		t.Fatalf("templates failed to parse: %v", err)
	}

	for key, tmpl := range cache {
		// The root carries the base's name, which is where rendering starts.
		for _, missing := range unresolvedRefs(tmpl, tmpl.Name()) {
			t.Errorf("%s: {{template %q}} is reachable but not defined in its set", key, missing)
		}
	}
}

// unresolvedRefs walks out from the named template and returns every reference
// it can reach that nothing in the set defines.
func unresolvedRefs(tmpl *template.Template, root string) []string {
	var missing []string
	seen := map[string]bool{}

	var visit func(name string)
	visit = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true

		assoc := tmpl.Lookup(name)
		if assoc == nil {
			missing = append(missing, name)
			return
		}
		if assoc.Tree == nil {
			return
		}
		var refs []string
		collectTemplateRefs(assoc.Tree.Root, &refs)
		for _, ref := range refs {
			visit(ref)
		}
	}
	visit(root)

	return missing
}

// collectTemplateRefs walks the node types that can hold a template reference.
// {{block}} parses into a TemplateNode plus its own definition, so it is
// covered by the same case.
func collectTemplateRefs(node parse.Node, out *[]string) {
	switch n := node.(type) {
	case *parse.ListNode:
		if n == nil {
			return
		}
		for _, child := range n.Nodes {
			collectTemplateRefs(child, out)
		}
	case *parse.TemplateNode:
		*out = append(*out, n.Name)
	case *parse.IfNode:
		collectTemplateRefs(n.List, out)
		collectTemplateRefs(n.ElseList, out)
	case *parse.RangeNode:
		collectTemplateRefs(n.List, out)
		collectTemplateRefs(n.ElseList, out)
	case *parse.WithNode:
		collectTemplateRefs(n.List, out)
		collectTemplateRefs(n.ElseList, out)
	}
}

// TestBuylistCKHelpers pins the CK buylist helpers and executes them with the
// argument types the pages pass: html/template checks those only when it runs.
func TestBuylistCKHelpers(t *testing.T) {
	state, ok := funcMap["buylist_state"].(func(string, mtgban.Condition, bool, float64, float64, string, bool) string)
	if !ok {
		t.Fatal("buylist_state has another signature")
	}
	for _, tc := range []struct {
		name       string
		shorthand  string
		conditions mtgban.Condition
		isOffer    bool
		price      float64
		ckSignal   string
		pauseWait  bool
		want       string
	}{
		{"CK NM sell", "CK", "NM", true, 10, "sell", false, "best"},
		{"CK NM wait", "CK", "NM", true, 9, "wait", false, "wait"},
		{"CK NM neutral at P90", "CK", "NM", true, 9, "", false, ""},
		{"CK SP never", "CK", "SP", true, 12, "sell", false, ""},
		{"other store at P90", "SCG", "NM", true, 9, "wait", false, "best"},
		{"other store below P90", "SCG", "NM", true, 8, "", false, ""},
		{"not an offer", "SCG", "NM", false, 12, "", false, ""},
		// CK is not paying its last known price, even above its P90.
		{"CK paused above P90", "CKBLLast", "NM", true, 12, "", false, ""},
		{"CK paused, worth waiting", "CKBLLast", "NM", true, 12, "", true, "wait"},
		{"CK paused SP", "CKBLLast", "SP", true, 12, "", true, ""},
	} {
		got := state(tc.shorthand, tc.conditions, tc.isOffer, tc.price, 9, tc.ckSignal, tc.pauseWait)
		if got != tc.want {
			t.Errorf("buylist_state %s: got %q, want %q", tc.name, got, tc.want)
		}
	}

	title, ok := funcMap["buylist_title"].(func(currency.Display, string, mtgban.Condition, string, float64, float64, string, string) string)
	if !ok {
		t.Fatal("buylist_title has another signature")
	}
	for _, tc := range []struct {
		name      string
		shorthand string
		cond      mtgban.Condition
		state     string
		want      string
	}{
		// The verdict, the facts, CK's reference prices, then the odds.
		{"CK NM", "CK", "NM", "wait", "Wait: out\nCK stock 0\n|P90|$ 9.00\n|90d high|$ 12.00\nodds 1\nodds 2"},
		{"CK SP", "CK", "SP", "", ""},
		{"other store green", "SCG", "NM", "best", "**A good price**: at or above Card Kingdom's P90 ($ 9.00)"},
		{"other store below P90", "SCG", "NM", "", ""},
	} {
		got := title(currency.Display{}, tc.shorthand, tc.cond, tc.state, 9, 12, "CK stock 0", "Wait: out\nodds 1\nodds 2")
		if got != tc.want {
			t.Errorf("buylist_title %s: got %q, want %q", tc.name, got, tc.want)
		}
	}
	got := title(currency.Display{}, "CK", "NM", "", 9, 0, "CK stock 3", "")
	if got != "CK stock 3\n|P90|$ 9.00" {
		t.Errorf("buylist_title CK NM without a signal: got %q", got)
	}

	const page = `{{buylist_state .Shorthand .Cond .IsOffer .Price .Good .Signal false}}|` +
		`{{buylist_wait .Shorthand .Cond .Signal .Tip}}|{{buylist_ck .Signal}}|` +
		`<span title="{{buylist_title .Cur .Shorthand .Cond .Signal .Good .Highest .Facts .Tip}}"></span>`
	tmpl := template.Must(template.New("t").Funcs(funcMap).Parse(page))
	var b strings.Builder
	err := tmpl.Execute(&b, struct {
		Cur                  currency.Display
		Shorthand            string
		Cond                 mtgban.Condition
		IsOffer              bool
		Price, Good, Highest float64
		Signal, Tip, Facts   string
	}{currency.Display{}, "CK", "NM", true, 9, 9, 12, "wait", `CK "odds"`, "CK stock 0 · out 9 days"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"wait|",
		`<span class="ck-wait" title="CK &#34;odds&#34;">&#8593;</span>`,
		// The column's tooltip carries the facts; the line only its verdict.
		`<span class="bl-ck bl-ck-wait">&#8593; Wait</span>`,
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("rendered %s, want %s", b.String(), want)
		}
	}

	// Only the known states become a class.
	ck, ok := funcMap["buylist_ck"].(func(string) template.HTML)
	if !ok {
		t.Fatal("buylist_ck has another signature")
	}
	for _, signal := range []string{"", "best x"} {
		got = string(ck(signal))
		if got != "" {
			t.Errorf("buylist_ck %q: got %s, want nothing", signal, got)
		}
	}
}

// TestThousands checks the counts template helper groups digits by three.
func TestThousands(t *testing.T) {
	for n, want := range map[int]string{
		0: "0", 7: "7", 999: "999", 1000: "1,000", 106785: "106,785",
		1567510: "1,567,510", -1234: "-1,234",
	} {
		if got := thousands(n); got != want {
			t.Errorf("thousands(%d) = %q, want %q", n, got, want)
		}
	}
}

// TestTipHelpers checks a tooltip's ** marks become a data-tip beside a plain
// title, and bold where a page writes the tooltip out in full.
func TestTipHelpers(t *testing.T) {
	got := tipAttrs(`**Wait:** CK "odds" <5%>`)
	want := ` title="Wait: CK &#34;odds&#34; &lt;5%&gt;" data-tip="**Wait:** CK &#34;odds&#34; &lt;5%&gt;"`
	if got != want {
		t.Errorf("tipAttrs marked: got %s, want %s", got, want)
	}
	got = tipAttrs("90-day high")
	if got != ` title="90-day high"` {
		t.Errorf("tipAttrs plain: got %s", got)
	}

	html, ok := funcMap["tip_html"].(func(string) template.HTML)
	if !ok {
		t.Fatal("tip_html has another signature")
	}
	got = string(html("**Sell now:** <b>27%</b>"))
	if got != "<strong>Sell now:</strong> &lt;b&gt;27%&lt;/b&gt;" {
		t.Errorf("tip_html: got %s", got)
	}
}

// TestTipTables checks a tooltip's tables: as sentences in its title, as
// escaped tables where a page writes it out, a header starting a new table
// and the text after one its footnote.
func TestTipTables(t *testing.T) {
	tip := "**Sell now**: CK sells it at 2x <TCG> Market.\n" +
		"|CK stock|8, it was 8 a week ago\n" +
		"|P90|$ 12.50\n" +
		"|# CK pays less or nothing | This card | Typical\n" +
		"| In a week | **31%** | 24%\n" +
		"Measured on 1284 nonfoils"

	wantPlain := "Sell now: CK sells it at 2x <TCG> Market.\n" +
		"CK stock: 8, it was 8 a week ago\n" +
		"P90: $ 12.50\n" +
		"CK pays less or nothing\n" +
		"In a week: this card 31%, typical 24%\n" +
		"Measured on 1284 nonfoils"
	if got := plainTip(tip); got != wantPlain {
		t.Errorf("plainTip:\n%s\nwant:\n%s", got, wantPlain)
	}
	if got := tipAttrs("|CK stock|8"); got != ` title="CK stock: 8" data-tip="|CK stock|8"` {
		t.Errorf("tipAttrs of an unmarked table: got %s, want it a data-tip too", got)
	}

	wantHTML := `<div><strong>Sell now</strong>: CK sells it at 2x &lt;TCG&gt; Market.</div>` +
		`<table class="tip-table"><tr><td class="tip-label">CK stock</td><td>8, it was 8 a week ago</td></tr>` +
		`<tr><td class="tip-label">P90</td><td>$ 12.50</td></tr></table>` +
		`<table class="tip-table"><tr><th>CK pays less or nothing</th><th class="tip-num">This card</th><th class="tip-num">Typical</th></tr>` +
		`<tr><td>In a week</td><td class="tip-num"><strong>31%</strong></td><td class="tip-num">24%</td></tr></table>` +
		`<div class="tip-foot">Measured on 1284 nonfoils</div>`
	if got := string(tipHTML(tip)); got != wantHTML {
		t.Errorf("tipHTML:\n%s\nwant:\n%s", got, wantHTML)
	}
	if got := string(tipHTML("a | b\nnot a row")); got != "a | b\nnot a row" {
		t.Errorf("tipHTML of a | mid-line: got %s, want the text as it was", got)
	}
}

// TestTipPairs checks a header-less table's label and value pairs, and a
// blank line ending a table so the rows after it start another.
func TestTipPairs(t *testing.T) {
	tip := "|copies|458|days|30/30\n|orders|391\n\n|last sale|$36.66 LP"
	wantHTML := `<table class="tip-table"><tr><td class="tip-label">copies</td><td>458</td><td class="tip-label">days</td><td>30/30</td></tr>` +
		`<tr><td class="tip-label">orders</td><td>391</td></tr></table>` +
		`<table class="tip-table"><tr><td class="tip-label">last sale</td><td>$36.66 LP</td></tr></table>`
	if got := string(tipHTML(tip)); got != wantHTML {
		t.Errorf("tipHTML:\n%s\nwant:\n%s", got, wantHTML)
	}
	wantPlain := "copies: 458, days: 30/30\norders: 391\nlast sale: $36.66 LP"
	if got := plainTip(tip); got != wantPlain {
		t.Errorf("plainTip:\n%s\nwant:\n%s", got, wantPlain)
	}
	if got := string(tipHTML("one\n\ntwo\n|a|b")); got != "<div>one\n\ntwo</div>"+`<table class="tip-table"><tr><td class="tip-label">a</td><td>b</td></tr></table>` {
		t.Errorf("tipHTML of a blank line in text: got %s, want it kept", got)
	}
}

// TestBuylistPause executes the pause pill and its wait arrow the way search
// calls them: on CK's last known NM offer only, the arrow when waiting pays.
func TestBuylistPause(t *testing.T) {
	tmpl := template.Must(template.New("t").Funcs(funcMap).Parse(
		`{{buylist_pause .Shorthand .Cond .Label .Tip}}|{{buylist_pause_wait .Shorthand .Cond .Wait}}`))
	for _, tc := range []struct {
		name, shorthand string
		cond            mtgban.Condition
		label           string
		wait            bool
		want            string
	}{
		{"paused", "CKBLLast", "NM", "Paused 3d", false,
			` <span class="bl-pill bl-pill-paused" title="Paused: CK stopped" data-tip="**Paused**: CK stopped">Paused 3d</span>|`},
		{"wait", "CKBLLast", "NM", "Paused 3d", true,
			` <span class="bl-pill bl-pill-paused" title="Paused: CK stopped" data-tip="**Paused**: CK stopped">Paused 3d</span>|` +
				` <span class="ck-wait" title="Wait: don&#39;t undersell it elsewhere, CK&#39;s buylist may reopen soon." data-tip="**Wait**: don&#39;t undersell it elsewhere, CK&#39;s buylist may reopen soon.">&#8593;</span>`},
		{"not paused", "CKBLLast", "NM", "", false, "|"},
		{"another grade", "CKBLLast", "SP", "Paused 3d", true, "|"},
		{"another store", "CK", "NM", "Paused 3d", true, "|"},
	} {
		var b strings.Builder
		err := tmpl.Execute(&b, struct {
			Shorthand  string
			Cond       mtgban.Condition
			Label, Tip string
			Wait       bool
		}{tc.shorthand, tc.cond, tc.label, "**Paused**: CK stopped", tc.wait})
		if err != nil {
			t.Fatal(err)
		}
		if b.String() != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, b.String(), tc.want)
		}
	}
}

// TestBuylistBadgePills executes the hotlist pills the way the pages call them.
func TestBuylistBadgePills(t *testing.T) {
	tmpl := template.Must(template.New("t").Funcs(funcMap).Parse(`{{buylist_badge .Store .Hotlist .New .Tip}}`))
	for _, tc := range []struct {
		store, hotlist string
		isNew          bool
		want           string
	}{
		{"CK", "CK", true, `class="bl-pill bl-pill-new" title="New high: CK" data-tip="**New high**: CK"`},
		{"CK", "CK", false, `class="bl-pill bl-pill-high"`},
		{"SCG", "CK", true, ""},
		{"CK", "", false, ""},
	} {
		var b strings.Builder
		err := tmpl.Execute(&b, struct {
			Store, Hotlist, Tip string
			New                 bool
		}{tc.store, tc.hotlist, "**New high**: CK", tc.isNew})
		if err != nil {
			t.Fatal(err)
		}
		if (tc.want == "" && b.String() != "") || !strings.Contains(b.String(), tc.want) {
			t.Errorf("%s/%s/%v: rendered %q, want %q", tc.store, tc.hotlist, tc.isNew, b.String(), tc.want)
		}
	}
}

// TestBuylistDetailTint checks Good follows CK's signal, executed the way the
// arbit and upload pages call it.
func TestBuylistDetailTint(t *testing.T) {
	tmpl := template.Must(template.New("t").Funcs(funcMap).Parse(
		`{{buylist_detail .Cur .Store .Hotlist .Price .Good .Highest .Always .Signal}}`))
	for _, tc := range []struct {
		signal string
		always bool
		want   string
		not    string
	}{
		{"sell", true, `<span class="bl-good-sell">Good: $ 9.00</span>`, ""},
		{"wait", true, `<span class="bl-good-wait">Good: $ 9.00</span>`, ""},
		{"", true, `<span>Good: $ 9.00</span>`, "bl-good-"},
		{"sell", false, `<span>Good: $ 9.00</span>`, "bl-good-"},
		// Only the known states become a class.
		{"best x", true, `<span>Good: $ 9.00</span>`, "bl-good-"},
	} {
		var b strings.Builder
		err := tmpl.Execute(&b, struct {
			Cur                  currency.Display
			Store, Hotlist       string
			Price, Good, Highest float64
			Always               bool
			Signal               string
		}{currency.Display{}, "CK", "", 20, 9, 12, tc.always, tc.signal})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), tc.want) || (tc.not != "" && strings.Contains(b.String(), tc.not)) {
			t.Errorf("signal %q always %v: rendered %s", tc.signal, tc.always, b.String())
		}
	}
}

func TestStoreFactorOptions(t *testing.T) {
	got := storeFactorOptions(currentPrices(), []string{"TCG", "CK"}, []string{"CK", "ABU"})
	var list []struct {
		K string `json:"k"`
		N string `json:"n"`
		R bool   `json:"r"`
		B bool   `json:"b"`
	}
	if err := json.Unmarshal([]byte(got), &list); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, got)
	}
	if len(list) != 3 {
		t.Fatalf("got %d stores, want 3: %s", len(list), got)
	}
	byKey := map[string][2]bool{}
	for _, s := range list {
		byKey[s.K] = [2]bool{s.R, s.B}
		if s.N == "" {
			t.Errorf("%s has no name", s.K)
		}
	}
	if byKey["CK"] != [2]bool{true, true} || byKey["TCG"] != [2]bool{true, false} || byKey["ABU"] != [2]bool{false, true} {
		t.Errorf("sides wrong: %v", byKey)
	}
	// With no scrapers loaded the names fall back to shorthands
	if list[0].K != "ABU" || list[1].K != "CK" || list[2].K != "TCG" {
		t.Errorf("order %s, want ABU, CK, TCG", got)
	}
	if storeFactorOptions(currentPrices(), nil, nil) != "[]" {
		t.Errorf("empty is %q, want []", storeFactorOptions(currentPrices(), nil, nil))
	}
}

func TestStoreFactorOptionsSkipsIndexes(t *testing.T) {
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: "IDX", Name: "Index", MetadataOnly: true}),
	}
	withPrices(t, sellers, currentPrices().vendors)

	var list []struct {
		K string `json:"k"`
	}
	got := storeFactorOptions(currentPrices(), []string{"IDX", "CK"}, nil)
	if err := json.Unmarshal([]byte(got), &list); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, got)
	}
	if len(list) != 1 || list[0].K != "CK" {
		t.Errorf("got %s, want CK only", got)
	}
}

func TestStoreFactorOptionsSealedLast(t *testing.T) {
	sellers := []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: "CKSealed", Name: "Card Kingdom", SealedMode: true}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: "CK", Name: "Card Kingdom"}),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Shorthand: "TCG", Name: "TCGplayer"}),
	}
	withPrices(t, sellers, currentPrices().vendors)

	var list []struct {
		K string `json:"k"`
		S bool   `json:"s"`
	}
	got := storeFactorOptions(currentPrices(), []string{"CKSealed", "TCG", "CK"}, nil)
	if err := json.Unmarshal([]byte(got), &list); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, got)
	}
	if len(list) != 3 || list[0].K != "CK" || list[1].K != "TCG" || list[2].K != "CKSealed" {
		t.Fatalf("order %s, want CK, TCG, CKSealed", got)
	}
	if list[0].S || list[1].S || !list[2].S {
		t.Errorf("sealed flags wrong: %s", got)
	}
}

func TestCondRank(t *testing.T) {
	rank, ok := funcMap["cond_rank"].(func(mtgban.Condition) string)
	if !ok {
		t.Fatalf("cond_rank is %T, not func(mtgban.Condition) string", funcMap["cond_rank"])
	}
	for cond, want := range map[mtgban.Condition]string{"NM": "0", "SP": "1", "PO": "4", "": "", "Mint": ""} {
		if got := rank(cond); got != want {
			t.Errorf("cond_rank(%q) = %q, want %q", cond, got, want)
		}
	}
}

func TestCsvWithout(t *testing.T) {
	cases := []struct {
		name string
		csv  string
		drop string
		want string
	}{
		{"drop middle", "a,b,c", "b", "a,c"},
		{"drop first", "a,b,c", "a", "b,c"},
		{"drop last", "a,b,c", "c", "a,b"},
		{"drop only entry", "a", "a", ""},
		{"drop not present", "a,b,c", "z", "a,b,c"},
		{"empty input", "", "a", ""},
		{"skips empty parts", "a,,b,", "z", "a,b"},
		{"all entries dropped", "a,a,a", "a", ""},
		{"drop empty string is a no-op", "a,b", "", "a,b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := csvWithout(tc.csv, tc.drop); got != tc.want {
				t.Fatalf("csvWithout(%q, %q) = %q, want %q", tc.csv, tc.drop, got, tc.want)
			}
		})
	}
}

// TestPaletteArbitTargets pins the sorts the palette offers on the
// arbitrage pages to the ones those pages know: one they do not is a jump
// that lands unsorted.
func TestPaletteArbitTargets(t *testing.T) {
	build, ok := funcMap["palette_arbit_targets"].(func() template.JS)
	if !ok {
		t.Fatal("palette_arbit_targets is not a func() template.JS")
	}
	var targets palette.ArbitTargets
	err := json.Unmarshal([]byte(build()), &targets)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets.Sorts) == 0 {
		t.Fatal("the palette offers no sorts")
	}
	for _, sort := range targets.Sorts {
		if arbitLess(backend(), nil, sort.Value, false) == nil {
			t.Errorf("the palette offers %q, which the pages do not sort by", sort.Value)
		}
	}
}

// TestPaletteNewspaperTargets pins the newspaper pages the palette offers
// in each game to the ones the newspaper shows there: the three built on a
// buylist are Magic's alone. The SYP list is not among them: it is a nav
// entry, which the palette offers wherever the nav does.
func TestPaletteNewspaperTargets(t *testing.T) {
	prev := Config().Game
	t.Cleanup(func() { Config().Game = prev })

	magic := []string{"combined_spike_score", "spike_score",
		"greatest_increase_listings", "greatest_decrease_listings",
		"greatest_increase_buylist", "greatest_decrease_buylist"}
	others := []string{"spike_score", "greatest_increase_listings",
		"greatest_decrease_listings"}
	for _, game := range slices.Sorted(maps.Keys(gameMap)) {
		Config().Game = game
		var targets []palette.NavTarget
		err := json.Unmarshal([]byte(palette.NewspaperTargetsJSON(paletteNewspaperPages())), &targets)
		if err != nil {
			t.Fatalf("%s: %v", game, err)
		}
		var got []string
		for _, target := range targets {
			got = append(got, target.Value)
		}
		want := others
		if game == DefaultGame {
			want = magic
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s offers %v\nwant %v", game, got, want)
		}
	}
}

// The wordmark reads BAN on every deployment, so a non-Magic site names
// the game it serves under it - on the landing page and on the navbar that
// carries the search bar. Magic keeps the bare wordmark.
func TestBrandNamesTheGame(t *testing.T) {
	prev := Config().Game
	t.Cleanup(func() { Config().Game = prev })

	for _, page := range []struct {
		name   string
		mobile bool
		// badge is the class the game rides on for this page's brand.
		badge string
	}{
		{"home.html", false, "landing-brand-game"},
		{"search.html", false, "nav2-brand-game"},
		{"home.html", true, "m-home-brand-game"},
		{"search.html", true, "m-nav-logo-game"},
	} {
		Config().Game = "onepiece"
		pv := PageVars{UserNav: &NavElem{Short: "b"}, IsMobile: page.mobile}
		rendered := renderPage(t, page.name, page.mobile, pv)

		want := `class="` + page.badge + `">One Piece<`
		if !strings.Contains(rendered, want) {
			t.Errorf("%s (mobile=%v): brand does not carry %s", page.name, page.mobile, want)
		}

		Config().Game = DefaultGame
		rendered = renderPage(t, page.name, page.mobile, pv)
		if strings.Contains(rendered, page.badge) {
			t.Errorf("%s (mobile=%v): magic renders a %s badge, want the wordmark alone",
				page.name, page.mobile, page.badge)
		}
	}
}

// A game with no gameBadgeMap entry renders the wordmark with nothing under
// it, which reads as the Magic site to anyone who lands on it.
func TestEveryRegisteredGameHasABadge(t *testing.T) {
	prev := Config().Game
	t.Cleanup(func() { Config().Game = prev })

	badge, ok := funcMap["game_badge"].(func() string)
	if !ok {
		t.Fatalf("game_badge is %T, not func() string", funcMap["game_badge"])
	}
	for _, game := range registeredGames {
		Config().Game = game
		got := badge()
		if game == DefaultGame {
			if got != "" {
				t.Errorf("game %q is badged %q, want the bare wordmark", game, got)
			}
			continue
		}
		if got == "" {
			t.Errorf("game %q has no gameBadgeMap entry", game)
		}
	}
}

func TestStoreLabel(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sealed bool
		want   string
	}{
		{"Card Kingdom", false, "Card Kingdom"},
		{"Card Kingdom", true, "Card Kingdom (Sealed)"},
		{"ABU Games (credit)", true, "ABU Games (credit) (Sealed)"},
		{"", false, ""},
	} {
		got := storeLabel(tc.name, tc.sealed)
		if got != tc.want {
			t.Errorf("storeLabel(%q, %v) = %q, want %q", tc.name, tc.sealed, got, tc.want)
		}
	}
}

// selectOptions is the body of the select with this id, or "".
func selectOptions(body, id string) string {
	re := regexp.MustCompile(`(?s)<select[^>]*id="` + regexp.QuoteMeta(id) + `"[^>]*>(.*?)</select>`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

// wantSortStoreOptions checks a preferred sort picker names the sealed
// store apart from the singles store sharing its name.
func wantSortStoreOptions(t *testing.T, where, options string) {
	t.Helper()
	for _, want := range []string{
		`<option value="ZZSAME">Same Store</option>`,
		`<option value="ZZSAMESEALED">Same Store (Sealed)</option>`,
	} {
		if !strings.Contains(options, want) {
			t.Errorf("%s lacks %s:\n%s", where, want, options)
		}
	}
}

func TestSettingsModalNamesSealedSortStores(t *testing.T) {
	signingEnabled(t, true)
	store := func(shorthand string, sealed bool) mtgban.ScraperInfo {
		return mtgban.ScraperInfo{Name: "Same Store", Shorthand: shorthand, SealedMode: sealed}
	}
	withPrices(t, []mtgban.Seller{
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, store("ZZSAME", false)),
		mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, store("ZZSAMESEALED", true)),
	}, []mtgban.Vendor{
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, store("ZZSAME", false)),
		mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, store("ZZSAMESEALED", true)),
	})
	body := fetchSettingsModal(t, grantSig(t, "Search"))
	for _, id := range []string{"settings-sellers-priority", "settings-vendors-priority"} {
		wantSortStoreOptions(t, id, selectOptions(body, id))
	}
}

func TestMobileSearchNamesSealedSortStores(t *testing.T) {
	keys := []string{"ZZSAME", "ZZSAMESEALED"}
	pv := PageVars{
		UserNav:    &NavElem{Short: "b"},
		IsMobile:   true,
		SellerKeys: keys,
		VendorKeys: keys,
		StoreNames: map[string]string{"ZZSAME": "Same Store", "ZZSAMESEALED": "Same Store"},
		SearchVars: SearchVars{SearchRan: true, SealedStores: map[string]bool{"ZZSAME": false, "ZZSAMESEALED": true}},
	}
	out := renderPage(t, "search.html", true, pv)
	for _, id := range []string{"m-set-sellers-priority", "m-set-vendors-priority"} {
		wantSortStoreOptions(t, id, selectOptions(out, id))
	}
}

func TestOptimizerNamesSealedStores(t *testing.T) {
	entries := []OptimizedUploadEntry{{CardID: "a", Quantity: 1}}
	keys := []string{"ZZSAME", "ZZSAMESEALED"}
	out := renderUpload(t, PageVars{
		StoreNames: map[string]string{"ZZSAME": "Same Store", "ZZSAMESEALED": "Same Store"},
		UploadVars: UploadVars{
			AllScraperKeys:    keys,
			SealedScraperKeys: []string{"ZZSAMESEALED"},
			Optimized:         map[string][]OptimizedUploadEntry{"ZZSAME": entries, "ZZSAMESEALED": entries},
			OptimizedKeys:     keys,
			OptimizedTotals:   map[string]float64{"ZZSAME": 1, "ZZSAMESEALED": 1},
			FilteredOut: []LeftoverEntry{
				{CardID: "b", Quantity: 1, Store: "ZZSAME", Price: 1},
				{CardID: "c", Quantity: 1, Store: "ZZSAMESEALED", Price: 1},
			},
		},
	})
	for _, want := range []string{
		`<span class="toc-store">Same Store</span>`,
		`<span class="toc-store">Same Store (Sealed)</span>`,
		`<h3>Same Store</h3>`,
		`<h3>Same Store (Sealed)</h3>`,
		`<td>Same Store</td>`,
		`<td>Same Store (Sealed)</td>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the optimizer lacks %s", want)
		}
	}
}

// The custom buylist's reference picker lists a store once: a store-like
// index (TCGplayer Direct, Card Trader) under Index, not again under
// Retailers.
func TestCustomReferenceListsEachStoreOnce(t *testing.T) {
	signingEnabled(t, true)
	store := func(shorthand, name string) mtgban.Seller {
		return mtgban.NewSellerFromInventory(mtgban.InventoryRecord{}, mtgban.ScraperInfo{Name: name, Shorthand: shorthand})
	}
	withPrices(t, []mtgban.Seller{
		store("TCGDirect", "TCGplayer Direct"),
		store("CT", "Card Trader"),
		store("ZZRETAIL", "Some Retailer"),
	}, nil)
	options := selectOptions(fetchSettingsModal(t, grantSig(t, "Upload", "UploadCustom")), "opt-customseller")
	values := regexp.MustCompile(`<option value="([^"]+)"`).FindAllStringSubmatch(options, -1)
	seen := map[string]int{}
	for _, v := range values {
		seen[v[1]]++
	}
	for _, key := range []string{"TCGDirect", "CT", "ZZRETAIL"} {
		if seen[key] != 1 {
			t.Errorf("%s listed %d times:\n%s", key, seen[key], options)
		}
	}
}

// A seller of slabs named as its store is marked wherever stores are listed,
// sorts after it, and is never the one the store's name finds.
func TestGradedStoreSharingAName(t *testing.T) {
	store := func(name, shorthand string, graded bool, price float64) mtgban.Seller {
		return mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"card": {{Conditions: "NM", Price: price}}},
			mtgban.ScraperInfo{Name: name, Shorthand: shorthand, GradedMode: graded})
	}
	withPrices(t, []mtgban.Seller{
		store("Same Store", "ZZSLAB", true, 50),
		store("Same Store", "ZZSAME", false, 5),
	}, nil)
	p := currentPrices()

	for shorthand, want := range map[string]string{
		"ZZSAME": "Same Store",
		"ZZSLAB": "Same Store (Graded)",
	} {
		if got := p.storeNames()[shorthand]; got != want {
			t.Errorf("%s is listed as %q, want %q", shorthand, got, want)
		}
	}
	if got := sortKeysByScraperName(p, []string{"ZZSLAB", "ZZSAME"}); got[0] != "ZZSAME" {
		t.Errorf("sorted %v, want the raw store first", got)
	}
	if got := string(guideStoresJSON(p)); !strings.Contains(got, `"name":"Same Store (Graded)","code":"ZZSLAB"`) {
		t.Errorf("the guide lists %s, want the slab seller marked", got)
	}
	if got := storeFactorOptions(p, []string{"ZZSLAB"}, nil); !strings.Contains(got, "Same Store (Graded)") {
		t.Errorf("store factors offer %s, want the slab seller marked", got)
	}

	seller, err := findSellerByName(p, "same store", false)
	if err != nil || seller.Inventory()["card"][0].Price != 5 {
		t.Errorf("the name finds %v, %v; want the raw store", seller, err)
	}
}

// gradedTwins is a site of a store and the seller of slabs sharing its name,
// each with its price for one card.
func gradedTwins(t *testing.T) *site {
	t.Helper()
	store := func(name, shorthand string, graded bool, price float64) mtgban.Seller {
		return mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"FIXTUREA-1": {{Conditions: "NM", Price: price, Quantity: 1}}},
			mtgban.ScraperInfo{Name: name, Shorthand: shorthand, GradedMode: graded})
	}
	return fixtureSite(t, fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Card Alpha", "1"}}), []mtgban.Seller{
		store("Same Store", "ZZSLAB", true, 400),
		store("Same Store", "ZZSAME", false, 100),
	}, nil)
}

// Keyed by name, a store and the seller of slabs sharing its name each keep
// their own price.
func TestPricesByNameKeepAGradedStoreApart(t *testing.T) {
	s := gradedTwins(t)
	stores := []string{"ZZSAME", "ZZSLAB"}
	for where, hashes := range map[string][]string{"full dump": nil, "by hash": {"FIXTUREA-1"}} {
		got := getSellerPrices(s.backend(), s.prices(), "", "", stores, "", hashes, "", false, false, false, "names")["FIXTUREA-1"]
		for name, want := range map[string]float64{"Same Store": 100, "Same Store (Graded)": 400} {
			if got[name] == nil || got[name].Regular != want {
				t.Errorf("%s: %q holds %+v, want %v", where, name, got[name], want)
			}
		}
		if len(got) != 2 {
			t.Errorf("%s: %d stores, want 2: %v", where, len(got), got)
		}
	}
}

// Wherever stores are named side by side, the seller of slabs sharing its
// store's name is marked.
func TestGradedStoreIsMarkedWhereStoresAreNamed(t *testing.T) {
	signingEnabled(t, false)
	s := gradedTwins(t)
	p := s.prices()
	want := map[string]string{"ZZSAME": "Same Store", "ZZSLAB": "Same Store (Graded)"}

	for _, store := range alertStorePrices(p, "FIXTUREA-1", false, alerts.SideRetail, nil) {
		if store.Name != want[store.Shorthand] {
			t.Errorf("the alert lists %s as %q, want %q", store.Shorthand, store.Name, want[store.Shorthand])
		}
	}
	for shorthand, name := range want {
		got := alertStoreLabel(p, shorthand)
		if got != name {
			t.Errorf("an alert is sent about %s as %q, want %q", shorthand, got, name)
		}
		bar := newArbitBar(arbitState{}, arbitMode{Global: true}, arbitOffer{}, s.backend(), p, shorthand)
		if bar.Sell.Label != name {
			t.Errorf("the bar labels %s %q, want %q", shorthand, bar.Sell.Label, name)
		}
	}

	rec := httptest.NewRecorder()
	s.palette.Stores(rec, httptest.NewRequest(http.MethodGet, "/api/palette/stores.json", nil))
	var listed palette.StoresResponse
	err := json.Unmarshal(rec.Body.Bytes(), &listed)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Sellers) != len(want) {
		t.Errorf("the palette lists %v", listed.Sellers)
	}
	for _, store := range listed.Sellers {
		if store.Name != want[store.Shorthand] {
			t.Errorf("the palette lists %s as %q, want %q", store.Shorthand, store.Name, want[store.Shorthand])
		}
	}

	var pv PageVars
	adminScraperTable(p, sessionstore.Retail, time.Now(), &pv)
	for _, row := range pv.Tables[0] {
		if row[0] != want[row[1]] {
			t.Errorf("the admin table lists %s as %q, want %q", row[1], row[0], want[row[1]])
		}
	}

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	priced := map[string]map[string]*BanPrice{"FIXTUREA-1": {"ZZSAME": {Regular: 10}, "ZZSLAB": {Regular: 400}}}
	err = SimplePrice2CSV(s.backend(), p, w, priced, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	w.Flush()
	header, _, _ := strings.Cut(buf.String(), "\n")
	if !strings.HasSuffix(header, ",Same Store,Same Store (Graded)") {
		t.Errorf("the CSV's header is %q", header)
	}
}

// A favorite quoted at a slab seller says so.
func TestBatchPricesMarkAGradedStore(t *testing.T) {
	signingEnabled(t, false)
	slabs := mtgban.NewSellerFromInventory(mtgban.InventoryRecord{"FIXTUREA-1": {{Conditions: "NM", Price: 400}}},
		mtgban.ScraperInfo{Name: "Same Store", Shorthand: "ZZSLAB", GradedMode: true})
	buyer := mtgban.NewVendorFromBuylist(mtgban.BuylistRecord{}, mtgban.ScraperInfo{Name: "Buyer", Shorthand: "ZZBUY"})
	s := fixtureSite(t, fixtureBackend("FIXTUREA", "Fixture Edition Alpha", "2020-01-01", [][2]string{{"Fixture Card Alpha", "1"}}),
		[]mtgban.Seller{slabs}, []mtgban.Vendor{buyer})
	rec := httptest.NewRecorder()
	s.BatchPricesAPI(rec, httptest.NewRequest(http.MethodGet, "/data/prices/FIXTUREA-1", nil))
	var got map[string]PriceResult
	err := json.Unmarshal(rec.Body.Bytes(), &got)
	if err != nil {
		t.Fatal(err)
	}
	if got["FIXTUREA-1"].SellVendor != "Same Store (Graded)" {
		t.Errorf("quoted at %q, want the slab seller marked", got["FIXTUREA-1"].SellVendor)
	}
}

// The arbitrage pages' store menu and title mark the slab seller.
func TestArbitMarksAGradedStore(t *testing.T) {
	withSigMode(t, true, false)
	s := gradedTwins(t)
	allow := []string{"ZZSAME", "ZZSLAB"}
	render := func(path string, pageVars PageVars) string {
		rec := httptest.NewRecorder()
		pageVars.UserNav = &NavElem{Short: "beta"}
		s.scraperCompare(rec, httptest.NewRequest(http.MethodGet, path, nil), s.prices(), pageVars, allow, nil, scraperCompareOpts{AllResults: true, AnySpread: true})
		return rec.Body.String()
	}
	for _, page := range []string{
		render("/arbit?source=ZZSLAB", PageVars{}),
		render("/global?source=ZZSLAB", PageVars{ArbitVars: ArbitVars{GlobalMode: true}}),
	} {
		for _, want := range []string{">Same Store (Graded)</option>", ">Same Store</option>", " Same Store (Graded)</title>"} {
			if !strings.Contains(page, want) {
				t.Errorf("the page lacks %s", want)
			}
		}
	}
	page := render("/global?source=ZZSAME&legit=0", PageVars{ArbitVars: ArbitVars{GlobalMode: true}})
	if !strings.Contains(page, `id="Same Store (Graded)"`) {
		t.Error("the slab seller's table is not marked")
	}
}

// Each tool page links to the tutorial that uses it, and the guide has a
// tutorial by that id.
func TestTutorialLinks(t *testing.T) {
	guide, err := os.ReadFile("templates/partials/guide-tutorials.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		file   string
		mobile bool
		vars   PageVars
		want   string
	}{
		{"upload.html", false, PageVars{}, "tutorial-sell"},
		{"upload.html", true, PageVars{IsMobile: true}, "tutorial-sell"},
		{"arbit.html", false, PageVars{ArbitVars: ArbitVars{GlobalMode: true}}, "tutorial-flip"},
		{"arbit.html", false, PageVars{}, ""},
		{"sleep.html", false, PageVars{Subtitle: "Index"}, "tutorial-flip"},
		{"sleep.html", true, PageVars{Subtitle: "Index"}, "tutorial-flip"},
		{"screener.html", false, PageVars{Screener: &ScreenerVars{}}, "tutorial-spikes"},
		{"news.html", false, PageVars{}, "tutorial-spikes"},
		{"news.html", true, PageVars{}, "tutorial-spikes"},
	} {
		tt.vars.UserNav = &NavElem{}
		out := renderPage(t, tt.file, tt.mobile, tt.vars)
		_, link, found := strings.Cut(out, `class="tutorial-link" href="/guide#`)
		got, _, _ := strings.Cut(link, `"`)
		if got != tt.want {
			t.Errorf("%s, mobile %v: links to %q (found %v), want %q", tt.file, tt.mobile, got, found, tt.want)
		}
		if tt.want != "" && !strings.Contains(string(guide), `data-section="`+tt.want+`"`) {
			t.Errorf("the guide has no tutorial %q", tt.want)
		}
	}
}
