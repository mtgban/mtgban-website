package offlineapi

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"hash/fnv"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/mtgban-website/internal/palette"
)

type catalogCard struct {
	Name     string   `json:"n"`
	Number   string   `json:"num,omitempty"`
	Rarity   string   `json:"r,omitempty"`
	SetCode  string   `json:"set"`
	Foil     bool     `json:"f,omitempty"`
	Etched   bool     `json:"e,omitempty"`
	Sealed   bool     `json:"s,omitempty"`
	Products []string `json:"p,omitempty"`
	Image    string   `json:"i,omitempty"`
	Finishes []string `json:"fin,omitempty"`
	// PlainNumber is the number cn: reads, where the printed one reads
	// differently: "2" of "ST01-002", or an empty one, which reads as none.
	PlainNumber *string `json:"pn,omitempty"`
	// TokenPair marks a pairing of two token faces, suggested after the cards.
	TokenPair bool `json:"tp,omitempty"`
	// Spellings are the other names the datastore files this printing under,
	// which online search finds it by too: Pokemon's "Ditto (Pikachu)".
	Spellings []string `json:"a,omitempty"`
	// Date is the printing's own release date, empty where its set's stands.
	Date string `json:"d,omitempty"`
}

// otherSpellings maps each printing to the card names the datastore files
// it under besides its own.
func otherSpellings(b *matcher.Backend) map[string][]string {
	out := map[string][]string{}
	for _, name := range b.Names(matcher.NameFormCanonical, false) {
		key := matcher.Normalize(name)
		for _, uuid := range b.Hashes[key] {
			co, err := b.GetUUID(uuid)
			if err != nil || matcher.Normalize(co.Name) == key || slices.Contains(out[uuid], name) {
				continue
			}
			out[uuid] = append(out[uuid], name)
		}
	}
	return out
}

// imageKey is the key the mirror filed this card's image under, and so what
// the client looks for in a downloaded bundle.
//
// Every game keys on an identifier the card carries, never on anything about
// the url its artwork happens to live at. Which identifier differs: Magic is
// mirrored from MTGJSON crossed with Scryfall's bulk data and keyed on the
// scryfall id, while every other game is mirrored out of mtgban's own
// datastore and keyed on the product the card is a printing of.
func imageKey(co *matcher.CardObject, magic bool) string {
	if co.Images["full"] == "" {
		return ""
	}
	if !magic {
		if co.Sealed {
			return "p-" + co.UUID
		}
		return datastoreImageKey(co)
	}
	if co.Sealed {
		// TCGplayer names a product image for its own product id, so this
		// reads the identifier rather than that url for the same reason the
		// single below does, not because they ever disagree.
		id := co.Identifiers["tcgplayerProductId"]
		if id == "" {
			return ""
		}
		return "p-" + co.SetCode + "-" + id
	}
	return co.Identifiers["scryfallId"]
}

// datastoreImageKey names the one image all finishes of a product share: its
// TCGplayer product id or, where the card names no product, the key its
// finishes share (matcher.PrintingKey). img-downloader's datastore
// provider files images under the same expression; change both together.
//
// It reads fields because a datastore id is opaque (go-mtgban's
// matcher/datastore.go says why). Cutting the uuid at its last underscore
// gave 14,780 products more than one key and 12,857 a key another had too.
func datastoreImageKey(co *matcher.CardObject) string {
	return matcher.ProductKeyOf(co.Identifiers, matcher.PrintingKey(co.Card))
}

// newCatalogCard builds a catalog entry from a card object and its store list.
func newCatalogCard(co *matcher.CardObject, products []string, magic bool) catalogCard {
	card := catalogCard{
		Name:     co.Name,
		Number:   co.Number,
		Rarity:   co.Rarity,
		SetCode:  co.SetCode,
		Foil:     co.Foil,
		Etched:   co.Etched,
		Sealed:   co.Sealed,
		Products: products,
		Image:    imageKey(co, magic),

		TokenPair: co.Identifiers["derivedTokenPair"] == "true",
		Date:      co.OriginalReleaseDate,
	}
	if co.PlainNumber != co.Number {
		plain := co.PlainNumber
		card.PlainNumber = &plain
	}
	return card
}

type catalogSet struct {
	Name    string `json:"n"`
	Keyrune string `json:"k,omitempty"`
	Date    string `json:"d,omitempty"`
	Mark    string `json:"m,omitempty"`
}

type catalogStore struct {
	Name    string `json:"n"`
	Country string `json:"c,omitempty"`
	Sealed  bool   `json:"s,omitempty"`
	Index   bool   `json:"i,omitempty"`
	Buylist bool   `json:"b,omitempty"`
}

type catalogCache struct {
	version string
	gz      []byte
}

// catalogFragments holds the catalog's datastore half, already marshalled.
// Cards and sets are derived from the datastore alone, so they only change
// when it is replaced, while the store list changes with every scraper
// reload - and a reload is what asks for a refresh.
type catalogFragments struct {
	source   time.Time
	cards    []byte
	finishes []byte
	rarities []byte
	sets     []byte
	nCards   int
	nSets    int
}

// buildCatalogFragments marshals the cards and sets of backend, keyed on
// source. Returns nil when the datastore holds no cards.
func (s *Service) buildCatalogFragments(backend *matcher.Backend, source time.Time) (*catalogFragments, error) {
	cards := map[string]catalogCard{}
	magic := s.magicImageKeys()
	spellings := otherSpellings(backend)
	addCard := func(uuid string) {
		co, err := backend.GetUUID(uuid)
		if err != nil {
			return
		}
		card := newCatalogCard(co, s.deps.CardObjectSources(co), magic)
		card.Spellings = spellings[uuid]
		if s.deps.FinishNames != nil {
			for _, name := range s.deps.FinishNames(co) {
				// The Foil and Etched flags answer the names every game shares
				switch name {
				case matcher.FinishNonfoil, matcher.FinishFoil, matcher.FinishEtched:
					continue
				}
				card.Finishes = append(card.Finishes, name)
			}
		}
		cards[uuid] = card
	}
	for _, uuid := range backend.GetUUIDs() {
		addCard(uuid)
	}
	for _, uuid := range backend.GetSealedUUIDs() {
		addCard(uuid)
	}

	// The store list is allowed to be empty - the scrapers land after the
	// datastore - but a catalog with no cards is not a catalog. Storing one
	// would answer sync requests with an empty world instead of saying the
	// server is not ready yet.
	if len(cards) == 0 {
		return nil, nil
	}

	sets := map[string]catalogSet{}
	for _, code := range backend.GetAllSets() {
		set, err := backend.GetSet(code)
		if err != nil {
			continue
		}
		sets[code] = catalogSet{
			Name:    set.Name,
			Keyrune: strings.ToLower(set.KeyruneCode),
			Date:    set.ReleaseDate,
			Mark:    palette.SetMark(code, set.Name),
		}
	}

	finishes := []palette.Finish{}
	if s.deps.Finishes != nil {
		finishes = s.deps.Finishes(backend)
	}

	rawCards, err := json.Marshal(cards)
	if err != nil {
		return nil, err
	}
	rawFinishes, err := json.Marshal(finishes)
	if err != nil {
		return nil, err
	}
	rawRarities, err := json.Marshal(palette.RarityList(backend))
	if err != nil {
		return nil, err
	}
	rawSets, err := json.Marshal(sets)
	if err != nil {
		return nil, err
	}

	return &catalogFragments{
		source:   source,
		cards:    rawCards,
		finishes: rawFinishes,
		rarities: rawRarities,
		sets:     rawSets,
		nCards:   len(cards),
		nSets:    len(sets),
	}, nil
}

// refreshCatalog rebuilds the gzipped catalog document from backend and
// scraper list. Only the store list is rebuilt per call: the cards and sets
// are reused until source no longer matches the cached fragments.
func (s *Service) refreshCatalog(backend *matcher.Backend, source time.Time) {
	frags := s.fragments
	if frags == nil || !frags.source.Equal(source) {
		next, err := s.buildCatalogFragments(backend, source)
		if err != nil {
			log.Println("offline: catalog marshal failed:", err)
			return
		}
		if next == nil {
			log.Println("offline: no cards loaded, catalog not rebuilt")
			return
		}
		s.fragments = next
		frags = next
	}

	retailBlock := s.deps.RetailBlockList()
	buylistBlock := s.deps.BuylistBlockList()

	stores := map[string]catalogStore{}
	for _, seller := range s.deps.Sellers() {
		info := seller.Info()
		if slices.Contains(retailBlock, info.Shorthand) {
			continue
		}
		stores[info.Shorthand] = catalogStore{
			Name:    s.deps.ScraperName(info.Shorthand),
			Country: info.CountryFlag,
			Sealed:  info.SealedMode,
			Index:   info.MetadataOnly,
		}
	}
	for _, vendor := range s.deps.Vendors() {
		info := vendor.Info()
		if slices.Contains(buylistBlock, info.Shorthand) {
			continue
		}
		entry, found := stores[info.Shorthand]
		if !found {
			entry = catalogStore{
				Name:    s.deps.ScraperName(info.Shorthand),
				Country: info.CountryFlag,
				Sealed:  info.SealedMode,
				Index:   info.MetadataOnly,
			}
		}
		entry.Buylist = true
		stores[info.Shorthand] = entry
	}

	rawStores, err := json.Marshal(stores)
	if err != nil {
		log.Println("offline: catalog marshal failed:", err)
		return
	}

	// The document these pieces make is what used to be marshalled whole,
	// key order included: encoding/json sorts a map's keys, so cards,
	// finishes, rarities, sets and stores come out in the order written here. Hashing the pieces
	// rather than a joined copy keeps the version the same as before for
	// the same content, without building the whole 37MB again.
	parts := [][]byte{
		[]byte(`{"cards":`), frags.cards,
		[]byte(`,"finishes":`), frags.finishes,
		[]byte(`,"rarities":`), frags.rarities,
		[]byte(`,"sets":`), frags.sets,
		[]byte(`,"stores":`), rawStores,
		[]byte(`}`),
	}

	h := fnv.New64a()
	for _, part := range parts {
		h.Write(part)
	}
	version := strconv.FormatUint(h.Sum64(), 16)

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write([]byte(`{"version":"` + version + `",`))
	// Everything but the opening brace the version now stands in for
	parts[0] = parts[0][1:]
	for _, part := range parts {
		gz.Write(part)
	}
	if err := gz.Close(); err != nil {
		log.Println("offline: catalog gzip failed:", err)
		return
	}

	s.catalog.Store(&catalogCache{version: version, gz: buf.Bytes()})
	log.Printf("offline: catalog rebuilt, %d cards, %d sets, %d stores, %d KiB gz", frags.nCards, frags.nSets, len(stores), buf.Len()/1024)
}

func (s *Service) catalogVersion() string {
	c := s.catalog.Load()
	if c == nil {
		return ""
	}
	return c.version
}

// serveCatalog serves the cached gzipped catalog with ETag support.
func (s *Service) serveCatalog(w http.ResponseWriter, r *http.Request) {
	c := s.catalog.Load()
	if c == nil {
		http.Error(w, "catalog not ready", http.StatusServiceUnavailable)
		return
	}
	etag := `"` + c.version + `"`
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.Write(c.gz)
}
