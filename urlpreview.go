package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/internal/embed"
	"github.com/mtgban/mtgban-website/internal/siteorigin"
)

// URLPreviewVars are the PageVars fields a link unfurler reads off the page
// refusing it: an unfurler carries no signature, so that is the page it
// gets for any section behind a login.
type URLPreviewVars struct {
	RefusedPreview *RefusedPreview
}

// RefusedPreview is the link preview of a section the reader may not open.
type RefusedPreview struct {
	Title       string
	Description string
}

// refusedPreview is the preview of the registry's page at path, or nil.
func refusedPreview(path string) *RefusedPreview {
	for _, nav := range ExtraNavs {
		page, found := nav.pageAt(path)
		if !found {
			continue
		}
		preview := RefusedPreview{Title: "BAN " + page.Name, Description: page.Description}
		if Config().Game != DefaultGame {
			preview.Title += " - " + matcher.Title(string(Config().Game))
		}
		return &preview
	}
	return nil
}

// SearchOEmbed answers an oEmbed consumer unfurling a search page with the
// preview of that page's search, in json.
func (s *site) SearchOEmbed(w http.ResponseWriter, r *http.Request) {
	ds := s.datastore()
	p := s.prices()
	b := ds.backend

	// A consumer that cannot read what we would send is told so rather
	// than handed json it did not ask for.
	switch r.FormValue("format") {
	case "", "json":
	default:
		observe(r, "search.oembed", "unsupported")
		oembedError(w, http.StatusNotImplemented)
		return
	}

	// An oEmbed provider answers for its own pages only. Any other host
	// is a url we cannot speak for, so it gets the same answer as a page
	// that carries no search at all.
	u, err := url.Parse(r.FormValue("url"))
	if err != nil || !siteorigin.Trusted(u.Host) {
		observe(r, "search.oembed", "not_found")
		oembedError(w, http.StatusNotFound)
		return
	}

	// An unfurl is shown to readers with no signature, so it previews only
	// a page this handler draws for them: Search's own, that this site shows
	// and the ACL opens to everyone. Any other page is not previewed, so a
	// link to one says no more than the page would.
	nav, found := ExtraNavs["Search"].pageAt(u.Path)
	_, open := ACL()["Any"]["Search"]
	if !found || nav.hiddenOn(s) || !open {
		observe(r, "search.oembed", "not_found")
		oembedError(w, http.StatusNotFound)
		return
	}

	// The search runs on the request a reader with the consumer's cookies
	// would send for the page, so it reads the page's own query, sort,
	// order, page of results and pinned bar as the page does.
	page := r.Clone(r.Context())
	page.URL = u
	page.Form = u.Query()

	query := strings.TrimSpace(page.FormValue("q"))
	if query == "" || len(query) > MaxSearchQueryLen {
		observe(r, "search.oembed", "not_found")
		oembedError(w, http.StatusNotFound)
		return
	}

	// An unfurl is shown to everyone who sees the link, and noSigning
	// checked no signature: quote the stores any reader is shown.
	blocklistRetail, blocklistBuylist := getDefaultBlocklists("")

	miscSearchOpts := append(readSearchMiscOpts(page), "oembed")

	sealed := page.URL.Path == "/sealed"
	config := parseSearchPage(ds, p, query, sealed, false, blocklistRetail, blocklistBuylist, miscSearchOpts)
	applySearchScope(&config, scopeConfig(ds, p, strings.TrimSpace(page.FormValue("scope")), sealed, false))
	stores := pageStores(p, page.URL.Path, blocklistRetail, blocklistBuylist, SigCheck)
	applySearchScope(&config, storeConfig(ds, p, pickedStore(stores, page.FormValue("store"))))
	if sealed {
		config.SearchMode = "sealed"
	}
	if page.URL.Path == "/graded" {
		gradedSearch(&config)
		// The cards the page lists for a reader with no signature, a card with
		// only a lot among them; the preview reads the stores' offers alone,
		// so it names such a card and never quotes its bid
		config.GradedLots = !SigCheck || !Config().SearchHideNonAffiliates
	}

	result := runSearch(page, ds, p, config)
	if len(result.keys) == 0 {
		observe(r, "search.oembed", "not_found")
		oembedError(w, http.StatusNotFound)
		return
	}
	keys := orderSearchKeys(page, ds, p, result, config.Sales, readSearchSort(page, config), readSearchReverse(page, config)).keys
	result.sellers, result.vendors = collectOffers(b, p, page, config, keys)
	sortOfferRows(page, keys, result)

	payload, err := json.Marshal(searchPreview(page, b, p, keys, result))
	if err != nil {
		oembedError(w, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(payload)
	observe(r, "search.oembed", "json")
}

// searchPreview is the preview of a search's first cards, with their
// cheapest offers.
func searchPreview(r *http.Request, b *matcher.Backend, p *prices, allKeys []string, result searchResults) *embed.OEmbed {
	// Every card is quoted with its own index prices: one shared list would
	// print the first card's numbers under every other card's heading.
	return embed.Generate(b, externalURL(r), allKeys, func(cardID string) string {
		return editionTitle(b, cardID)
	}, func(cardID string) []embed.Entry {
		return EmbedSellerEntries(p, result.sellers, cardID, true)
	})
}

// fillEmbed fills the page's link preview: the title the oEmbed answer
// carries, and the first card's image, description and a retail and a
// buylist reference price.
func fillEmbed(pageVars *SearchVars, metadata cardMetadata, b *matcher.Backend, p *prices, preview *embed.OEmbed, allKeys []string) {
	pageVars.Embed.Title = preview.Title
	if len(allKeys) > 0 {
		pageVars.Embed.ImageURL = metadata[allKeys[0]].FullImageURL
		pageVars.Embed.ImageCropURL = pageVars.Embed.ImageURL

		co, err := b.GetUUID(allKeys[0])
		if err == nil {
			// A sealed product has no printings line, so it says what it is
			// instead. Either way this is prose: the preview panel reads as
			// bold-styled unicode, which is Discord's alphabet and nobody
			// else's.
			if len(co.Printings) > 0 {
				pageVars.Embed.Description = fmt.Sprintf("Printed in %s.", embed.PrintingsLine(co.Printings))
			} else {
				pageVars.Embed.Description = fmt.Sprintf("%s - %s", co.Name, editionTitle(b, allKeys[0]))
			}
			imgCrop := co.Images["crop"]
			if imgCrop != "" {
				pageVars.Embed.ImageCropURL = imgCrop
			}
		}

		// Name the store each price came from rather than assuming which
		// ones this site carries: an instance without them would otherwise
		// print "N/A" under the name of a marketplace it never loaded.
		pageVars.Embed.RetailLabel, pageVars.Embed.RetailPrice = sellerReference(p, allKeys[0], "TCGMarket")
		pageVars.Embed.BuylistLabel, pageVars.Embed.BuylistPrice = vendorReference(p, allKeys[0], "CK")
	}
}

// oembedError answers an oEmbed request with a status and nothing else. The
// consumer asked for json and cannot read a rendered search page, which is
// what the regular no-results paths would hand it.
func oembedError(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write([]byte(`{}`))
}
