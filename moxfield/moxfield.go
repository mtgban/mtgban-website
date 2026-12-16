// Package moxfield reads decks and collections off Moxfield's API.
package moxfield

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/mtgban/go-mtgban/mtgban"
)

// Item is one card pulled out of a deck or collection.
type Item struct {
	// ScryfallID identifies the printing when the source carries one;
	// deck per-copy printings carry Name+SetCode+Number instead
	ScryfallID string
	Name       string
	SetCode    string
	Number     string

	Quantity  int
	IsFoil    bool
	IsEtched  bool
	Condition mtgban.Condition
	Price     float64
	Notes     string
}

// sortKey gives map-sourced items a stable ordering regardless of which
// identifier shape they carry.
func (i Item) sortKey() string {
	return i.ScryfallID + i.Name + i.SetCode + i.Number + fmt.Sprint(i.IsFoil, i.IsEtched)
}

// Deck is Moxfield's deck payload: boards of cards by name.
type Deck struct {
	Name   string `json:"name"`
	Boards map[string]struct {
		Count int `json:"count"`
		Cards map[string]struct {
			Quantity int    `json:"quantity"`
			Finish   string `json:"finish"`
			Card     struct {
				ScryfallID string `json:"scryfall_id"`
				Name       string `json:"name"`
			} `json:"card"`
			// A deck entry aggregates every copy of one card under a
			// single representative printing and finish; the per-copy
			// breakdown (set, collector number, finish, quantity) lives
			// here, and is absent when all copies share the default
			PrintingData []struct {
				Quantity int    `json:"quantity"`
				Finish   string `json:"finish"`
				Set      string `json:"set"`
				Number   string `json:"cn"`
			} `json:"printingData"`
		} `json:"cards"`
	} `json:"boards"`
}

// client gives up on a stalled Moxfield rather than holding the upload, and
// retries nothing, so one that is down fails at once.
var client = mtgban.NewHTTPClient(
	mtgban.WithHTTPTimeout(30*time.Second),
	mtgban.WithHTTPRetries(0),
	// Hand back a 5xx as it came, for the status check to report
	mtgban.WithHTTPErrorHandler(retryablehttp.PassthroughErrorHandler),
)

// maxBody is the cap the ManaBox, Archidekt and CubeCobra importers use.
const maxBody = 32 << 20

func getMoxDeck(ctx context.Context, deckURL string) (*Deck, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, deckURL, http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status code: %d", resp.StatusCode)
	}

	var deck Deck
	err = json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&deck)
	if err != nil {
		return nil, err
	}

	return &deck, nil
}

// Prepare upload entries in the expected format
func prepareDecklist(deck *Deck, maxRows int) []Item {
	var items []Item
	for _, board := range deck.Boards {
		for _, card := range board.Cards {
			// Expand the per-copy printing breakdown when present, so a
			// deck mixing printings and finishes of one card uploads one
			// item per printing instead of collapsing into the entry's
			// representative one
			if len(card.PrintingData) > 0 {
				for _, printing := range card.PrintingData {
					items = append(items, Item{
						Name:     card.Card.Name,
						SetCode:  printing.Set,
						Number:   printing.Number,
						IsFoil:   printing.Finish == "foil",
						IsEtched: printing.Finish == "etched",
						Quantity: printing.Quantity,
					})
				}
			} else {
				items = append(items, Item{
					ScryfallID: card.Card.ScryfallID,
					Name:       card.Card.Name,
					IsFoil:     card.Finish == "foil",
					IsEtched:   card.Finish == "etched",
					Quantity:   card.Quantity,
				})
			}
		}
	}
	// Preserve some sort of ordering since boards are maps, and cap the
	// items after it, so the same deck keeps the same ones
	sort.Slice(items, func(i, j int) bool {
		if items[i].sortKey() != items[j].sortKey() {
			return items[i].sortKey() < items[j].sortKey()
		}
		return items[i].Quantity < items[j].Quantity
	})
	if len(items) > maxRows {
		items = items[:maxRows]
	}

	return items
}

// Collection is one page of a user's collection. Status is set only on
// the problem body Moxfield answers in place of a page.
type Collection struct {
	Status       int `json:"status"`
	PageNumber   int `json:"pageNumber"`
	PageSize     int `json:"pageSize"`
	TotalResults int `json:"totalResults"`
	TotalPages   int `json:"totalPages"`
	Data         []struct {
		ID            string  `json:"id"`
		Quantity      int     `json:"quantity"`
		Condition     string  `json:"condition"`
		Game          string  `json:"game"`
		Finish        string  `json:"finish"`
		PurchasePrice float64 `json:"purchasePrice"`
		Notes         string  `json:"notes"`
		Card          struct {
			ScryfallID string `json:"scryfall_id"`
			Name       string `json:"name"`
			Lang       string `json:"lang"`
			IsToken    bool   `json:"isToken"`
		} `json:"card,omitempty"`
	} `json:"data"`
}

func getMoxCollectionPage(ctx context.Context, collectionURL string, page int) (*Collection, error) {
	link := collectionURL + "?pageSize=100&pageNumber=" + fmt.Sprint(page) + "&sortColumn=cardName&sortType=cardName&sortDirection=ascending"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status code: %d", resp.StatusCode)
	}

	var collection Collection
	err = json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&collection)
	if err != nil {
		return nil, err
	}
	// The proxy relays Moxfield's own error status as a 200
	if collection.Status != 0 {
		return nil, fmt.Errorf("status code: %d", collection.Status)
	}
	// and its refusal of a request as a body with no page in it
	if collection.Data == nil {
		return nil, fmt.Errorf("no page %d in the answer", page)
	}

	return &collection, nil
}

var conditionMap = map[string]mtgban.Condition{
	"nearMint":         mtgban.NM,
	"slightlyPlayed":   mtgban.SP,
	"moderatelyPlayed": mtgban.MP,
	"heavilyPlayed":    mtgban.HP,
	"damaged":          mtgban.PO,
}

// collectionTimeout bounds a whole collection walk, one fetch per page of
// 100: a 15,000-row collection is 150 pages, about 75 s at the half second
// a deck or cube takes to arrive.
var collectionTimeout = 2 * time.Minute

func getMoxCollection(ctx context.Context, collectionURL string, maxRows int) ([]Item, error) {
	// One deadline for every page, since Moxfield says how many there are
	ctx, cancel := context.WithTimeout(ctx, collectionTimeout)
	defer cancel()

	var items []Item
	var count, seen int
	for page := 1; ; page++ {
		collection, err := getMoxCollectionPage(ctx, collectionURL, page)
		if err != nil {
			return nil, err
		}

		for _, card := range collection.Data {
			if count >= maxRows {
				break
			}

			if card.Game != "paper" {
				continue
			}

			items = append(items, Item{
				ScryfallID: card.Card.ScryfallID,
				Name:       card.Card.Name,
				IsFoil:     card.Finish == "foil",
				IsEtched:   card.Finish == "etched",
				Quantity:   card.Quantity,
				Condition:  conditionMap[card.Condition],
				Price:      card.PurchasePrice,
				Notes:      card.Notes,
			})

			count++
		}

		// Pages start at 1, and every page carries the collection's size
		seen += len(collection.Data)
		if count >= maxRows || len(collection.Data) == 0 || seen >= collection.TotalResults {
			break
		}
	}

	return items, nil
}

// Load fetches a Moxfield deck or collection and returns its items plus the
// source's display name when one is available (deck name; collections carry
// none).
func Load(ctx context.Context, link string, maxRows int) ([]Item, string, error) {
	if !strings.Contains(link, "/decks/") {
		items, err := getMoxCollection(ctx, link, maxRows)
		return items, "", err
	}

	deck, err := getMoxDeck(ctx, link)
	if err != nil {
		return nil, "", err
	}

	return prepareDecklist(deck, maxRows), deck.Name, nil
}
