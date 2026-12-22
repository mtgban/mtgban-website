package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/go-mtgban/tcgplayer"

	"github.com/mtgban/mtgban-website/internal/salesvelocity"
)

// salesPaneMaxIDs is the most cards one /data/sales/ request draws: a
// search page's worth.
const salesPaneMaxIDs = 100

// SalesPaneAPI draws the Sales pane (third column, or the Buyers column's
// switch where there is no room) for each card id in the path,
// comma-separated, from the recent orders in memory: the page fetches them in
// one request. The answer maps each id to its pane's markup, the same table on
// a phone's Cards as on desktop.
func (s *site) SalesPaneAPI(w http.ResponseWriter, r *http.Request) {
	if !canSeeSales(verifiedSignature(r)) {
		errorResponse(w, http.StatusForbidden, "no access to recent sales")
		return
	}
	idsParam := strings.TrimPrefix(r.URL.Path, "/data/sales/")
	if idsParam == "" {
		errorResponse(w, http.StatusBadRequest, "missing ids")
		return
	}

	t, err := salesPaneTemplate()
	if err != nil {
		errorResponse(w, http.StatusInternalServerError, "cannot draw the sales")
		return
	}
	b := s.backend()
	p := s.prices()
	recent := recentMarkets()
	d := s.displayCurrency(r)
	now := time.Now()
	panes := map[string]string{}
	for _, cardID := range strings.Split(idsParam, ",") {
		cardID = strings.TrimSpace(cardID)
		_, found := panes[cardID]
		if cardID == "" || found {
			continue
		}
		if len(panes) == salesPaneMaxIDs {
			break
		}
		orders := recent.For(cardID)
		groups := orders.Groups(d, now, func(market salesvelocity.Market, grade string) string {
			if market == salesvelocity.ManaPool {
				return manaPoolSalesLink(b, cardID, orders.Page, grade)
			}
			return salesLink(b, p, cardID, mtgban.Condition(grade))
		})
		var buf bytes.Buffer
		err := t.ExecuteTemplate(&buf, "sales-pane", groups)
		if err != nil {
			errorResponse(w, http.StatusInternalServerError, "cannot draw the sales")
			return
		}
		panes[cardID] = buf.String()
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	json.NewEncoder(w).Encode(panes)
}

// salesLink is TCGplayer's page for the card in its printing and the given
// condition, "" for a card with no product id. The orders are English only, and
// a sealed product is listed in no condition.
func salesLink(b *matcher.Backend, p *prices, cardID string, condition mtgban.Condition) string {
	co, err := b.GetUUID(cardID)
	if err != nil {
		return ""
	}
	productID, err := strconv.Atoi(findTCGproductID(b, p, cardID))
	if err != nil {
		return ""
	}
	if co.Sealed {
		condition = ""
	}
	return tcgplayer.GenerateProductURL(productID, salesPrinting(co), Affiliates().Codes["TCG"], condition, "English", false)
}

// manaPoolSalesLink is page, the card's on Mana Pool, narrowed to its finish
// and grade and carrying our ref, "" with no page or for a card the datastore
// does not hold.
func manaPoolSalesLink(b *matcher.Backend, cardID, page, grade string) string {
	co, err := b.GetUUID(cardID)
	if err != nil || page == "" {
		return ""
	}
	query := url.Values{}
	ref := Affiliates().Codes["MP"]
	if ref != "" {
		query.Set("ref", ref)
	}
	if !co.Sealed {
		query.Set("conditions", salesvelocity.ManaPoolCondition(grade))
		finish := "nonfoil"
		if co.Etched {
			finish = "etched"
		} else if co.Foil {
			finish = "foil"
		}
		query.Set("finish", finish)
	}
	return withQuery(page, query)
}

// salesPrinting is the printing TCGplayer lists a card under, "" for a sealed
// product. Magic's finishes past the plain two are all its "Foil".
func salesPrinting(co *matcher.CardObject) string {
	if co.Sealed {
		return ""
	}
	for _, finish := range matcher.Finishes {
		if finish.Slug == co.Finish {
			return finish.TCGplayer
		}
	}
	if co.Foil || co.Etched {
		return "Foil"
	}
	return ""
}
