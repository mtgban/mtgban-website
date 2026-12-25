// Package collectr reads product listings off Collectr showcase pages.
package collectr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"

	"github.com/hashicorp/go-retryablehttp"
)

// client gives up on a stalled page rather than holding the upload, and
// retries nothing, since the walk already moves on to the next page.
var client = mtgban.NewHTTPClient(
	mtgban.WithHTTPTimeout(30*time.Second),
	mtgban.WithHTTPRetries(0),
	// Hand back a 5xx as it came, for the status check to report
	mtgban.WithHTTPErrorHandler(retryablehttp.PassthroughErrorHandler),
)

// maxBody is the cap the other importers read a vendor's answer under.
const maxBody = 32 << 20

// loadTimeout bounds a whole showcase walk: up to 24 pages, two modes by
// two product types by six sort orders, each through the proxy.
var loadTimeout = 2 * time.Minute

// CategoryID maps game names to Collectr category IDs.
var CategoryID = map[matcher.Game]string{
	matcher.GameMagic:   "1",
	matcher.GameLorcana: "71",
}

// CategoryFilter maps game names to the catalog_category_name used by the API.
var CategoryFilter = map[matcher.Game]string{
	matcher.GameMagic:   "Magic: The Gathering",
	matcher.GameLorcana: "Lorcana",
}

// Item is one product listing read off a showcase page.
type Item struct {
	ProductID string
	Name      string
	SetName   string
	Number    string
	Rarity    string
	Quantity  int
	Condition mtgban.Condition
	IsFoil    bool
	IsSealed  bool
	Price     float64
}

type showcaseProduct struct {
	ProductID      string `json:"product_id"`
	ProductName    string `json:"product_name"`
	CatalogGroup   string `json:"catalog_group"`
	CardNumber     string `json:"card_number"`
	Rarity         string `json:"rarity"`
	Quantity       string `json:"quantity"`
	MarketPrice    string `json:"market_price"`
	CardCondition  string `json:"card_condition"`
	ProductSubType string `json:"product_sub_type"`
	IsCard         bool   `json:"is_card"`
	CategoryName   string `json:"catalog_category_name"`
}

// ParseShowcaseURL extracts the handle from a Collectr showcase URL.
// Accepted formats:
//
//	https://app.getcollectr.com/showcase/profile/@handle
//	https://app.getcollectr.com/showcase/profile/@handle?category=1&cardType=cards
func ParseShowcaseURL(link string) (handle string, err error) {
	u, err := url.Parse(link)
	if err != nil {
		return "", err
	}

	if u.Host != "app.getcollectr.com" {
		return "", fmt.Errorf("unsupported host: %s", u.Host)
	}

	// Path: /showcase/profile/@handle
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) < 3 || parts[0] != "showcase" || parts[1] != "profile" {
		return "", fmt.Errorf("invalid showcase URL path: %s", u.Path)
	}

	handle = parts[2]
	if !strings.HasPrefix(handle, "@") {
		return "", fmt.Errorf("invalid handle: %s", handle)
	}

	return handle, nil
}

// productsMarkers describes the two encodings of the products array we know how to handle:
//
//   - HTML payload: the RSC chunks are embedded as JS-escaped strings, so we
//     see literal backslash-quote sequences ( \"products\":[{ ).
//   - RSC payload: requesting the same URL in rsc mode returns the streamed
//     React Server Components body directly. There's no JS-string wrapping,
//     so it's plain JSON ( "products":[{ ).
//
// Hitting the page over an IP that Cloudflare considers low-reputation
// (e.g. a datacenter address) sometimes causes the HTML form to be served
// without the RSC chunks embedded. The plain RSC fetch is the reliable
// path; we keep the escaped form as a fallback.
var productsMarkers = []struct {
	marker   string
	unescape bool
}{
	{marker: `"products":[{`, unescape: false},
	{marker: `\"products\":[{`, unescape: true},
}

// sortVariants are URL suffixes appended to maximize product coverage.
// Each sort order causes the server to pre-render a different slice of
// the collection, so fetching multiple variants and deduplicating gives
// broader coverage than a single page load.
var sortVariants = []string{
	"",
	"&sortType=price&sortOrder=ASC",
	"&sortType=price&sortOrder=DESC",
	"&sortType=product_name&sortOrder=ASC",
	"&sortType=product_name&sortOrder=DESC",
	"&sortType=date_added&sortOrder=ASC",
}

// Load fetches cards from a public Collectr showcase for the given game and
// extracts the pre-rendered product data embedded by Next.js. Requests go
// through the configured proxy (proxyBase), which carries a browser TLS
// fingerprint: direct fetches from datacenter IPs get served empty shells
// or 403s by Cloudflare. Multiple page fetches with different sort orders
// are combined to maximize coverage of the full collection.
func Load(ctx context.Context, proxyBase, link string, game matcher.Game, maxRows int) ([]Item, error) {
	handle, err := ParseShowcaseURL(link)
	if err != nil {
		return nil, err
	}

	catID, ok := CategoryID[game]
	if !ok {
		return nil, fmt.Errorf("unsupported game: %s", game)
	}
	catName := CategoryFilter[game]

	// One deadline for every page; what was read before it is kept
	ctx, cancel := context.WithTimeout(ctx, loadTimeout)
	defer cancel()

	// Fetch both cards and sealed products
	cardTypes := []string{"cards", "sealed"}

	seen := map[string]bool{}
	var allItems []Item
	var lastErr error

	// Two request modes, translated by the proxy into upstream headers:
	//
	//   - "html": plain GET. Carries the products as JS-escaped chunks inside
	//     <script> tags. This is the path the page itself uses on first paint.
	//   - "rsc":  same URL with the RSC: 1 header, which makes Next.js return
	//     the React Server Components stream directly. The products are plain
	//     unescaped JSON. This is the fallback when html scrapes return 200
	//     with no embedded chunks (which we see from some datacenter IPs).
	//
	// Cloudflare on Collectr is sensitive to the RSC headers from low-reputation
	// IPs — sometimes serving 403 — so we always prefer html first and only
	// switch to rsc when the html parse turned up nothing.
	modes := []string{"html", "rsc"}

	// Track the last response body we saw without any parseable products so
	// the eventual error can carry a useful hint about what we got.
	var lastBodyHint string

	for _, mode := range modes {
		modeFoundAny := false

		for _, cardType := range cardTypes {
			baseURL := proxyBase + "/showcase/profile/" + url.PathEscape(handle) +
				"?category=" + catID + "&cardType=" + cardType + "&mode=" + mode

			for _, variant := range sortVariants {
				if ctx.Err() != nil {
					break
				}

				pageURL := baseURL + variant
				body, err := fetchPage(ctx, pageURL)
				if err != nil {
					lastErr = fmt.Errorf("fetch %s/%s: %w", mode, cardType, err)
					continue
				}

				items, err := parseProducts(body, catName, 0)
				if err != nil {
					lastErr = fmt.Errorf("parse %s/%s: %w", mode, cardType, err)
					lastBodyHint = bodyHint(body)
					continue
				}

				newFound := false
				for _, item := range items {
					// As parseProducts tells them apart: the product id may
					// name no finish
					key := item.Name + "|" + item.SetName + "|" + item.Number + "|" + fmt.Sprintf("%v|%v", item.IsFoil, item.IsSealed)
					if seen[key] {
						continue
					}
					seen[key] = true
					newFound = true
					modeFoundAny = true
					allItems = append(allItems, item)

					if maxRows > 0 && len(allItems) >= maxRows {
						return allItems, nil
					}
				}

				// Skip remaining sort variants if this one found nothing new
				if !newFound {
					break
				}
			}
		}

		// If html mode produced anything, don't risk the rsc fallback (which
		// is more likely to trip Cloudflare on a marginal IP).
		if modeFoundAny {
			break
		}
	}

	if len(allItems) == 0 {
		switch {
		case lastErr != nil && lastBodyHint != "":
			return nil, fmt.Errorf("no products found in showcase: %w (response: %s)", lastErr, lastBodyHint)
		case lastErr != nil:
			return nil, fmt.Errorf("no products found in showcase: %w", lastErr)
		case lastBodyHint != "":
			return nil, fmt.Errorf("no products found in showcase (response: %s)", lastBodyHint)
		default:
			return nil, errors.New("no products found in showcase")
		}
	}

	return allItems, nil
}

func fetchPage(ctx context.Context, pageURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, http.NoBody)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxBody {
		return "", fmt.Errorf("page larger than %d bytes", maxBody)
	}
	return string(body), nil
}

// bodyHint distills a response body down to a short, log-safe excerpt: the
// first 240 bytes with newlines and runs of whitespace collapsed. Used so a
// "no products found" error can carry a clue about what we actually received
// (e.g. a Cloudflare interstitial, an empty shell, or a login page).
func bodyHint(body string) string {
	const maxLen = 240
	cleaned := strings.Join(strings.Fields(body), " ")
	if len(cleaned) > maxLen {
		cleaned = cleaned[:maxLen] + "…"
	}
	return cleaned
}

// parseProducts extracts product data from a Collectr showcase response.
// The same products array can appear in either of two encodings depending on
// whether the response is the SSR HTML or the RSC stream (see productsMarkers).
// Multiple product arrays may exist (e.g. unfiltered + filtered views).
func parseProducts(body string, categoryName string, maxRows int) ([]Item, error) {
	seen := map[string]bool{}
	var items []Item

	for _, m := range productsMarkers {
		extractWithMarker(body, m.marker, m.unescape, categoryName, seen, &items, maxRows)
		if maxRows > 0 && len(items) >= maxRows {
			break
		}
	}

	if len(items) == 0 {
		return nil, errors.New("no product data found in page")
	}

	return items, nil
}

// extractWithMarker scans body for arrays preceded by marker (e.g. `"products":[{`
// or its JS-escaped form) and appends every new product matching categoryName
// to items. Each unique entry (keyed by name+set+number+subtype) is added once.
func extractWithMarker(body, marker string, unescape bool, categoryName string, seen map[string]bool, items *[]Item, maxRows int) {
	searchStart := 0
	for {
		idx := strings.Index(body[searchStart:], marker)
		if idx < 0 {
			return
		}
		idx += searchStart

		// The marker ends just past `[`, so locate the array start exactly.
		arrayStart := idx + strings.Index(marker, "[")

		arrayEnd := findArrayEnd(body, arrayStart)
		if arrayEnd < 0 {
			searchStart = idx + len(marker)
			continue
		}

		raw := body[arrayStart:arrayEnd]
		if unescape {
			// JS-escaped form: \" -> "  and  \\ -> \
			raw = strings.ReplaceAll(raw, `\"`, `"`)
			raw = strings.ReplaceAll(raw, `\\`, `\`)
		}

		var products []showcaseProduct
		if err := json.Unmarshal([]byte(raw), &products); err != nil {
			searchStart = arrayEnd
			continue
		}

		for _, p := range products {
			if p.CategoryName != categoryName {
				continue
			}

			key := p.ProductName + "|" + p.CatalogGroup + "|" + p.CardNumber + "|" + p.ProductSubType
			if seen[key] {
				continue
			}
			seen[key] = true

			qty, _ := strconv.Atoi(p.Quantity)
			if qty < 1 {
				qty = 1
			}

			price, _ := strconv.ParseFloat(p.MarketPrice, 64)

			*items = append(*items, Item{
				ProductID: p.ProductID,
				Name:      strings.TrimSpace(p.ProductName),
				SetName:   p.CatalogGroup,
				Number:    p.CardNumber,
				Rarity:    p.Rarity,
				Quantity:  qty,
				Condition: mapCondition(p.CardCondition),
				IsFoil:    p.ProductSubType != "Normal",
				IsSealed:  !p.IsCard,
				Price:     price,
			})

			if maxRows > 0 && len(*items) >= maxRows {
				return
			}
		}

		searchStart = arrayEnd
	}
}

// findArrayEnd returns the index just past the closing `]` of the JSON array
// whose opening `[` is at start. Returns -1 if no balanced match is found.
func findArrayEnd(body string, start int) int {
	if start >= len(body) || body[start] != '[' {
		return -1
	}
	depth := 0
	for i := start; i < len(body); i++ {
		switch body[i] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// mapCondition reads a showcase grade, and an empty or unknown one as NM.
func mapCondition(cond string) mtgban.Condition {
	grade, err := mtgban.ParseCondition(cond)
	if err != nil {
		return mtgban.NM
	}
	return grade
}
