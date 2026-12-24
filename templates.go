package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/palette"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/observability"
)

// sourceLink is the offer a results row was read from, when its notes are
// an absolute http or https URL, else "". The extension handing a list over
// writes the offer's page there; any other note stays text. The URL is
// rebuilt rather than echoed so userinfo never reaches an href.
func sourceLink(note string) string {
	parsed, err := url.Parse(strings.TrimSpace(note))
	if err != nil || parsed.Host == "" {
		return ""
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return ""
	}
	clean := url.URL{
		Scheme:   parsed.Scheme,
		Host:     parsed.Host,
		Path:     parsed.Path,
		RawPath:  parsed.RawPath,
		RawQuery: parsed.RawQuery,
		Fragment: parsed.Fragment,
	}
	return clean.String()
}

// csvWithout returns csv with `drop` and any empty entries removed. Used by
// the templates to build "remove this card" URLs that strip one entry from the
// chart roster while keeping the rest in order.
// firstCSV joins the first n elements of keys into a comma-separated string,
// capping n at len(keys). Used to build the "chart the top results" link from
// the ordered result keys (AllKeys).
func firstCSV(keys []string, n int) string {
	if n > len(keys) {
		n = len(keys)
	}
	if n <= 0 {
		return ""
	}
	return strings.Join(keys[:n], ",")
}

// storeLabel is a store's name in a picker that lists sealed stores
// beside singles ones, which can share a name.
func storeLabel(name string, sealed bool) string {
	if sealed {
		return name + " (Sealed)"
	}
	return name
}

// storeSection is the section of a store picker a store is listed in:
// "sealed", "graded" or "singles".
func storeSection(key string, sealed map[string]bool, graded []string) string {
	switch {
	case sealed[key]:
		return "sealed"
	case slices.Contains(graded, key):
		return "graded"
	}
	return "singles"
}

func csvWithout(csv, drop string) string {
	parts := strings.Split(csv, ",")
	out := parts[:0]
	for _, p := range parts {
		if p != "" && p != drop {
			out = append(out, p)
		}
	}
	return strings.Join(out, ",")
}

// A tooltip's text (js/tooltips.js) marks what it sets in bold with **, and
// may hold tables: a line starting with | is a row of cells split on |, and
// one starting with |# is a header row, which starts a new table, as does a
// row after a blank line. A table with a header sets its other columns as
// numbers, one without sets every other column from its first as labels, a
// row holding label and value pairs, and the text after a table is its
// footnote.

// tipBlock is one of a tooltip's tables, or a run of its lines between them.
type tipBlock struct {
	table  bool
	lines  []string
	header []string
	rows   [][]string
}

// tipBlocks splits a tooltip into its tables and the lines around them.
func tipBlocks(tip string) []tipBlock {
	var blocks []tipBlock
	ended := false
	for _, line := range strings.Split(tip, "\n") {
		last := len(blocks) - 1
		switch {
		case line == "" && last >= 0 && blocks[last].table:
			ended = true
		case strings.HasPrefix(line, "|#"):
			blocks = append(blocks, tipBlock{table: true, header: tipCells(line[2:])})
			ended = false
		case strings.HasPrefix(line, "|"):
			if last < 0 || !blocks[last].table || ended {
				blocks = append(blocks, tipBlock{table: true})
				last++
			}
			blocks[last].rows = append(blocks[last].rows, tipCells(line[1:]))
			ended = false
		default:
			if last < 0 || blocks[last].table {
				blocks = append(blocks, tipBlock{})
				last++
			}
			blocks[last].lines = append(blocks[last].lines, line)
		}
	}
	return blocks
}

// tipCells are a row's cells, trimmed.
func tipCells(row string) []string {
	cells := strings.Split(row, "|")
	for i, cell := range cells {
		cells[i] = strings.TrimSpace(cell)
	}
	return cells
}

// velocityRate is a card's rate coloured by its pace, an arrow before it when
// it sells faster this week, the details as its tooltip.
func velocityRate(card GenericCard) template.HTML {
	pace := card.VelocityPace.String()
	if pace != "" {
		pace = " velocity-" + pace
	}
	rising := ""
	if card.VelocityRising {
		rising = `<span class="velocity-rising">&#8593;</span>`
	}
	heading := salesvelocity.Heading(card.VelocityMarket, card.VelocityDays)
	tip := heading + "\n" + card.VelocityDetail
	if card.VelocityNote != "" {
		tip = heading + "\n" + card.VelocityNote + "\n" + card.VelocityDetail
	}
	return template.HTML(fmt.Sprintf(`<span class="bl-velocity%s" title="%s" data-tip="%s">%s%s</span>`,
		pace, html.EscapeString(plainTip(tip)), html.EscapeString(tip), rising, html.EscapeString(card.Velocity)))
}

// thousands writes n with a comma between each group of three digits.
func thousands(n int) string {
	digits := strconv.Itoa(n)
	sign := ""
	if n < 0 {
		sign, digits = "-", digits[1:]
	}
	var b strings.Builder
	b.WriteString(sign)
	for i, d := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(d)
	}
	return b.String()
}

// hasTipTable tells whether a tooltip holds a table.
func hasTipTable(tip string) bool {
	return strings.HasPrefix(tip, "|") || strings.Contains(tip, "\n|")
}

// plainTip is a tooltip's text without the ** marks that set its parts in
// bold, and with its tables as sentences: a header's first cell on a line of
// its own, then each row as "Near Mint: sellers 12, copies 30".
func plainTip(tip string) string {
	if !hasTipTable(tip) {
		return strings.ReplaceAll(tip, "**", "")
	}
	var lines []string
	for _, block := range tipBlocks(tip) {
		if !block.table {
			lines = append(lines, block.lines...)
			continue
		}
		if len(block.header) > 0 && block.header[0] != "" {
			lines = append(lines, block.header[0])
		}
		for _, row := range block.rows {
			lines = append(lines, plainTipRow(row, block.header))
		}
	}
	return strings.ReplaceAll(strings.Join(lines, "\n"), "**", "")
}

// plainTipRow is a table row as a sentence, each cell after the first after
// its column's header, which needs no plural that way, or with no header its
// label and value pairs: "copies: 458, days: 30/30".
func plainTipRow(row, header []string) string {
	if len(row) < 2 {
		return strings.Join(row, "")
	}
	if header == nil {
		pairs := make([]string, 0, (len(row)+1)/2)
		for i := 0; i < len(row); i += 2 {
			pair := row[i]
			if i+1 < len(row) {
				pair += ": " + row[i+1]
			}
			pairs = append(pairs, pair)
		}
		return strings.Join(pairs, ", ")
	}
	rest := make([]string, 0, len(row)-1)
	for i, cell := range row[1:] {
		if i+1 < len(header) && header[i+1] != "" {
			cell = strings.ToLower(header[i+1]) + " " + cell
		}
		rest = append(rest, cell)
	}
	return row[0] + ": " + strings.Join(rest, ", ")
}

// tipHTML is a tooltip as escaped HTML, for the pages that show it in place
// rather than on hover: its tables as tables, as js/tooltips.js draws them.
func tipHTML(tip string) template.HTML {
	if !hasTipTable(tip) {
		return template.HTML(tipBoldHTML(tip))
	}
	var b strings.Builder
	afterTable := false
	for _, block := range tipBlocks(tip) {
		if !block.table {
			class := ""
			if afterTable {
				class = ` class="tip-foot"`
			}
			b.WriteString("<div" + class + ">" + tipBoldHTML(strings.Join(block.lines, "\n")) + "</div>")
			continue
		}
		afterTable = true
		b.WriteString(`<table class="tip-table">`)
		if block.header != nil {
			b.WriteString("<tr>")
			for i, cell := range block.header {
				b.WriteString("<th" + tipCellClass(i, true) + ">" + tipBoldHTML(cell) + "</th>")
			}
			b.WriteString("</tr>")
		}
		for _, row := range block.rows {
			b.WriteString("<tr>")
			for i, cell := range row {
				b.WriteString("<td" + tipCellClass(i, block.header != nil) + ">" + tipBoldHTML(cell) + "</td>")
			}
			b.WriteString("</tr>")
		}
		b.WriteString("</table>")
	}
	return template.HTML(b.String())
}

// tipCellClass is the class of a table's column: a number after a header's
// first column, a label as every other one of a header-less table's from its
// first.
func tipCellClass(column int, headed bool) string {
	switch {
	case headed && column > 0:
		return ` class="tip-num"`
	case !headed && column%2 == 0:
		return ` class="tip-label"`
	}
	return ""
}

// tipBoldHTML is text escaped, what sits between ** marks in <strong>.
func tipBoldHTML(text string) string {
	var b strings.Builder
	for i, part := range strings.Split(text, "**") {
		if i%2 == 1 {
			b.WriteString("<strong>" + template.HTMLEscapeString(part) + "</strong>")
			continue
		}
		b.WriteString(template.HTMLEscapeString(part))
	}
	return b.String()
}

// tipAttrs is the title, and the data-tip when it marks anything bold or
// holds a table, of an element whose tooltip is tip.
func tipAttrs(tip string) string {
	plain := plainTip(tip)
	attrs := ` title="` + template.HTMLEscapeString(plain) + `"`
	if plain != tip {
		attrs += ` data-tip="` + template.HTMLEscapeString(tip) + `"`
	}
	return attrs
}

const cardArtPlaceholder = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"

var funcMap = template.FuncMap{
	// A URL, or html/template rewrites the data: scheme in src to
	// #ZgotmplZ, which the browser fetches as the page's own address.
	"card_art_placeholder": func() template.URL {
		return template.URL(cardArtPlaceholder)
	},
	// What a page documenting the upload may say about its size, read off
	// the handler's own constants rather than written out beside them.
	"uploadLimit":    func() int { return MaxUploadEntries },
	"uploadProLimit": func() int { return MaxUploadProEntries },
	"uploadMaxMB":    func() int { return MaxUploadFileSize >> 20 },
	"trapPath":       func() string { return trapPath },
	"sourceLink":     sourceLink,
	"thousands":      thousands,
	"inc": func(i, j int) int {
		return i + j
	},
	// A query as one path segment, its "/" escaped, for the export links
	// that carry it in the path
	"path_escape": url.PathEscape,
	"csv_without": csvWithout,
	"first_csv":   firstCSV,
	// Which of the three readings a sealed product's link opens, given what
	// the product holds and what the reader asked for in the settings
	"sealed_contents_filter": sealedContentsFilter,
	"dec": func(i, j int) int {
		return i - j
	},
	"mulf": func(i, j float64) float64 {
		return i * j
	},
	"print_perc": func(s string) string {
		n, _ := strconv.ParseFloat(s, 64)
		return fmt.Sprintf("%0.2f %%", n*100)
	},
	"perc_class": func(s string) string {
		n, _ := strconv.ParseFloat(s, 64)
		if n > 0 {
			return "news-perc-up"
		}
		if n < 0 {
			return "news-perc-down"
		}
		return "news-perc-zero"
	},
	"print_price": func(d currency.Display, s string) string {
		n, _ := strconv.ParseFloat(s, 64)
		return d.Format(n)
	},
	// A USD amount in the reader's display currency: "€ 12.34", or its
	// sign and amount apart for the .cur/.amt markup.
	"money": func(d currency.Display, usd float64) string {
		return d.Format(usd)
	},
	"cur": func(d currency.Display) string {
		return d.Symbol()
	},
	"amt": func(d currency.Display, usd float64) string {
		return d.Amount(usd)
	},
	// A USD amount in cents, as the price a followed store link is counted with.
	"cents":      priceCents,
	"currencies": currencyOptions,
	// A click report's cells: a sum of cents as "$1,234.50", and a count, each "" for none.
	"click_usd":   metricsClickUSD,
	"click_count": metricsClickCount,
	// mana_pool_velocity says whether readers may put Mana Pool's rate first.
	"mana_pool_velocity": func() bool { return manaPoolVelocityStore.Snapshot() != nil },
	"strip_edition": func(name, edition string, sealed bool) string {
		if !sealed || edition == "" {
			return name
		}
		if strings.HasPrefix(name, edition) {
			shortened := strings.TrimPrefix(name, edition)
			shortened = strings.TrimLeft(shortened, " :-–—")
			if shortened != "" {
				return shortened
			}
		}
		return name
	},
	"slug": func(s string) string {
		s = strings.ToLower(s)
		s = strings.ReplaceAll(s, " ", "-")
		var b strings.Builder
		for _, r := range s {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				b.WriteRune(r)
			}
		}
		return b.String()
	},
	"storeLabel": storeLabel,
	"slab_name":  slabName,
	// The section of a store picker a store is listed in
	"store_section": storeSection,
	// The Graded page landing's sold slabs, newest first
	"sold_slabs": soldSlabs,
	"slice_has": func(s []string, p string) bool {
		return slices.Contains(s, p)
	},
	"has_prefix": func(s, p string) bool {
		return strings.HasPrefix(s, p)
	},
	"set_mark":     palette.SetMark,
	"symbol_marks": palette.SymbolMarks,
	"contains": func(s, p string) bool {
		return strings.Contains(s, p)
	},
	"load_partner": func(s string) string {
		return Affiliates().Codes[s]
	},
	"game_title": func() string {
		return gameMap[Config().Game]
	},
	// game_badge names the game a deployment serves for the brand lockup,
	// whose wordmark reads MTGBAN on every site. Empty on Magic, which the
	// wordmark names already.
	"game_badge": func() string {
		if Config().Game == DefaultGame {
			return ""
		}
		return gameBadgeMap[Config().Game]
	},
	// game is the slug the deployment serves, for the places that style or
	// address a game rather than name it.
	"game": func() string {
		return string(Config().Game)
	},
	// bantool_run_name is the GitHub Actions run name a store's bantool
	// workflow gets, which the admin dashboard's running-workflow poll
	// matches a row against (see newBantoolWorkflow).
	"bantool_run_name": func(store string) string {
		return newBantoolWorkflow(Config().Game, store).RunName
	},
	// datasets_text is the chart datasets as the admin editor shows them.
	"datasets_text": func() string {
		datasets := Datasets()
		if datasets == nil {
			datasets = []DatasetConfig{}
		}
		text, err := json.MarshalIndent(datasets, "", "    ")
		if err != nil {
			return ""
		}
		return string(text)
	},
	// datasets_path is the file the chart datasets are read from and saved
	// to, empty when the config names none.
	"datasets_path": func() string {
		return Config().DatasetsPath
	},
	// infrastructure_text is the infrastructure_path file as the admin editor
	// shows it: the file alone, without the keys this deployment's config
	// overrides.
	"infrastructure_text": func() string {
		text, err := json.MarshalIndent(infrastructureFile(), "", "    ")
		if err != nil {
			return ""
		}
		return string(text)
	},
	// infrastructure_path is the file the infrastructure settings are read
	// from and saved to, empty when the config names none.
	"infrastructure_path": func() string {
		return Config().InfrastructurePath
	},
	// stale_count counts the rows of an admin scraper table whose stale
	// badge, column 8, is set.
	"stale_count": func(rows [][]string) int {
		count := 0
		for _, row := range rows {
			if len(row) > 8 && row[8] != "" {
				count++
			}
		}
		return count
	},
	// stale_stores lists the store, column 2, of every stale row in the admin
	// tables, sorted and deduplicated, leaving out "UNKNOWN" and "session".
	"stale_stores": func(tables [][][]string) []string {
		var stores []string
		for _, rows := range tables {
			for _, row := range rows {
				// Only the scraper tables reach column 8.
				if len(row) < 9 || row[8] == "" || row[2] == "UNKNOWN" || row[2] == "session" {
					continue
				}
				stores = append(stores, row[2])
			}
		}
		slices.Sort(stores)
		return slices.Compact(stores)
	},
	"card_back": func() string {
		return "/img/backs/" + string(Config().Game) + ".webp"
	},
	// rarity_badge hands the set-symbol block the drawing for one rarity,
	// already sized for the code it has to hold.
	"rarity_badge": func(rarity, code string) rarityBadge {
		badge, found := rarityBadges[matcher.RarityName(rarity)]
		if !found {
			badge = rarityBadges[""]
		}
		return fitCode(badge, code)
	},
	"cart_stores_in":   cartStoresIn,
	"cart_bookmarklet": cartBookmarklet,
	"isSussy": func(m map[string]float64, s string) bool {
		_, found := m[s]
		return found
	},
	"invalid_direct": invalidDirect,
	// price_warning_tip is the tooltip of a price invalid_direct flags.
	"price_warning_tip": directPriceWarning,
	"color2hex": func(s string) string {
		color, found := colorValues[s]
		if !found {
			return "#111111"
		}
		return color
	},
	// buylist_badge renders a pill next to the store name when the store is the
	// card's hotlist store: "New high" when Card Kingdom's price beats every
	// price of the last 90 days, "90d high" when it ties the highest.
	"buylist_badge": func(shorthand, hotlistStore string, newHigh bool, newHighTip string) template.HTML {
		switch {
		case shorthand != hotlistStore:
			return ""
		case newHigh:
			return template.HTML(` <span class="bl-pill bl-pill-new"` + tipAttrs(newHighTip) + `>New high</span>`)
		}
		return template.HTML(` <span class="bl-pill bl-pill-high"` + tipAttrs(ckAtHighTip) + `>90d high</span>`)
	},
	// buylist_detail renders a card's precomputed Card Kingdom "Good" (P90) and
	// "Highest" (90-day) buylist prices (passed in) as small, labeled prices for a
	// dedicated column — the pills live next to the card name (see
	// buylist_badge). With always=false it returns "" unless the store is the
	// hotlist store or the offer meets good; with always=true it shows the
	// prices whenever they exist.
	"buylist_detail": func(d currency.Display, shorthand, hotlistStore string, price, good, highest float64, always bool, ckSignal string) template.HTML {
		hasBadge := shorthand == hotlistStore || (good > 0 && price >= good)
		if !hasBadge && !always {
			return ""
		}
		prices := ""
		if good > 0 {
			// In always-show (optimizer) mode, tint Good by CK's signal: green
			// when its offer is worth taking now, amber while CK is likely to
			// pay more soon (ckbuylist.go).
			goodClass := ""
			switch {
			case !always:
			case ckSignal == "sell":
				goodClass = ` class="bl-good-sell"`
			case ckSignal == "wait":
				goodClass = ` class="bl-good-wait"`
			}
			prices += fmt.Sprintf(`<span%s>Good: %s</span>`, goodClass, template.HTMLEscapeString(d.Format(good)))
		}
		if highest > 0 {
			prices += `<span>Highest: ` + template.HTMLEscapeString(d.Format(highest)) + `</span>`
		}
		if prices == "" {
			return ""
		}
		return template.HTML(fmt.Sprintf(`<span class="bl-prices">%s</span>`, prices))
	},
	// edge_offer is the price a Cards slide shows at its edge (search_cards.go).
	"edge_offer": edgeOffer,
	// grade spells a grade for indexing the condition-keyed maps, which
	// take a typed key where a template literal is a plain string.
	"grade": func(s string) mtgban.Condition {
		return mtgban.Condition(s)
	},
	// cond_rank is a grade's place among the conditions, best first, which
	// the upload table's Cond column sorts by; empty for one it does not know.
	"cond_rank": func(cond mtgban.Condition) string {
		i := slices.Index(mtgban.FullGradeTags, cond)
		if i < 0 {
			return ""
		}
		return strconv.Itoa(i)
	},
	// buylist_state is how a buylist price is highlighted. Card Kingdom's NM
	// offer follows CK's signal ("best" to take it, "wait" when CK is likely
	// to pay more soon; ckbuylist.go), any other store's offer is "best" at or
	// above CK's P90.
	"buylist_state": func(shorthand string, conditions mtgban.Condition, isOffer bool, price, good float64, ckSignal string, ckPauseWait bool) string {
		switch {
		case !isOffer:
			return ""
		case shorthand == "CK" && conditions != "NM":
			return ""
		case shorthand == "CK" && ckSignal == "sell":
			return "best"
		case shorthand == "CK":
			return ckSignal
		// CK is not paying its last known price: never one to take, at most
		// one to wait for.
		case shorthand == "CKBLLast" && conditions == "NM" && ckPauseWait:
			return "wait"
		case shorthand == "CKBLLast":
			return ""
		case good > 0 && price >= good:
			return "best"
		}
		return ""
	},
	// buylist_title is the tooltip of a buylist price, on the offers that
	// have something to say: on CK's NM offer the signal's verdict, CK's
	// stock facts, its P90 and 90-day high, and the odds behind the verdict;
	// on another store's green offer, the P90 it reaches.
	"buylist_title": func(d currency.Display, shorthand string, conditions mtgban.Condition, state string, good, highest float64, facts, tip string) string {
		if shorthand != "CK" {
			if state != "best" || good <= 0 {
				return ""
			}
			return "**A good price**: at or above Card Kingdom's P90 (" + d.Format(good) + ")"
		}
		if conditions != "NM" {
			return ""
		}
		// A tip is its verdict, then the odds behind it.
		verdict, odds, _ := strings.Cut(tip, "\n")
		return joinLines(verdict, facts, ckReferencePrices(d, good, highest), odds)
	},
	// buylist_wait marks Card Kingdom's NM offer while CK is likely to pay
	// more soon.
	"buylist_wait": func(shorthand string, conditions mtgban.Condition, ckSignal, tip string) template.HTML {
		if shorthand != "CK" || conditions != "NM" || ckSignal != "wait" {
			return ""
		}
		return template.HTML(` <span class="ck-wait"` + tipAttrs(tip) + `>&#8593;</span>`)
	},
	// buylist_pause marks Card Kingdom's last known NM offer on a card CK has
	// paused with a pill saying for how long, the chances as its tooltip.
	"buylist_pause": func(shorthand string, conditions mtgban.Condition, label, tip string) template.HTML {
		if shorthand != "CKBLLast" || conditions != "NM" || label == "" {
			return ""
		}
		return template.HTML(` <span class="bl-pill bl-pill-paused"` + tipAttrs(tip) + `>` + template.HTMLEscapeString(label) + `</span>`)
	},
	// buylist_pause_wait is the wait arrow on that offer, when waiting for CK
	// beats every other cash offer.
	"buylist_pause_wait": func(shorthand string, conditions mtgban.Condition, wait bool) template.HTML {
		if shorthand != "CKBLLast" || conditions != "NM" || !wait {
			return ""
		}
		return template.HTML(` <span class="ck-wait"` + tipAttrs(ckPauseWaitTip) + `>&#8593;</span>`)
	},
	// buylist_ck is a card's CK signal on the pages with a column of card
	// details: "Sell now" or "Wait". The column's tooltip explains it.
	"buylist_ck": func(ckSignal string) template.HTML {
		switch ckSignal {
		case "wait":
			return `<span class="bl-ck bl-ck-wait">&#8593; Wait</span>`
		case "sell":
			return `<span class="bl-ck bl-ck-sell">Sell now</span>`
		}
		return ""
	},
	// velocity_rate is the rate a card sells at, beside arbitrage's card name and
	// in upload's INFO, where it is worth showing.
	"velocity_rate": func(card GenericCard) template.HTML {
		if !card.VelocityNotable {
			return ""
		}
		return velocityRate(card)
	},
	// velocity_cell is that rate in a column of its own, however slow.
	"velocity_cell": func(card GenericCard) template.HTML {
		if card.Velocity == "" {
			return ""
		}
		return velocityRate(card)
	},
	// direct_stock is TCGplayer Direct's stock of a card in a grade, 0 where
	// the last scrape did not see it.
	"direct_stock": func(cardID string, grade mtgban.Condition) int {
		stock, _ := tcgDirectStock(cardID, grade)
		return stock
	},
	// plain_tip is a tooltip without its ** bold marks and with its tables
	// as sentences, for a title.
	"plain_tip": plainTip,
	// tip_html writes a tooltip as HTML, its marked parts in bold and its
	// tables as tables, where a page shows it in full rather than on hover.
	"tip_html": tipHTML,
	"base64enc": func(s string) string {
		return base64.StdEncoding.EncodeToString([]byte(s))
	},
	// Every desktop page embeds these, and their lists never change: build
	// each one once.
	"palette_newspaper_targets": sync.OnceValue(func() template.JS { return palette.NewspaperTargetsJSON(paletteNewspaperPages()) }),
	"palette_sleepers_targets":  sync.OnceValue(palette.SleepersTargetsJSON),
	"palette_arbit_targets":     sync.OnceValue(palette.ArbitTargetsJSON),
	"usd":                       formatUSD,
	"shown":                     asShown,
	"plural":                    plural,
	"api_plans_json":            apiPlansJSON,
	"plan_icon":                 planIcon,
	"usage_path_url":            observability.PathURL,
	"dict": func(values ...any) (map[string]any, error) {
		if len(values)%2 != 0 {
			return nil, errors.New("dict requires even number of args")
		}
		m := make(map[string]any, len(values)/2)
		for i := 0; i < len(values); i += 2 {
			k, ok := values[i].(string)
			if !ok {
				return nil, errors.New("dict keys must be strings")
			}
			m[k] = values[i+1]
		}
		return m, nil
	},
	"hover_args": func(values ...any) (string, error) {
		b, err := json.Marshal(values)
		if err != nil {
			return "", err
		}
		return string(b), nil
	},
	// trusted_html marks a string as markup rather than text. Only for
	// strings this server built from card data (genCardPrintings,
	// GenericCard.Products) - never for anything carrying reader input.
	"trusted_html": func(s string) template.HTML {
		return template.HTML(s)
	},
}
