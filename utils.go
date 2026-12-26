package main

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"html/template"
	"log"
	"math"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/matcher/sealed"
	"github.com/mtgban/go-mtgban/mtgban"
	"github.com/mtgban/mtgban-website/internal/currency"
	"github.com/mtgban/mtgban-website/internal/notify"
	"github.com/mtgban/mtgban-website/internal/phyrexian"
	"github.com/mtgban/mtgban-website/internal/salesvelocity"
	"github.com/mtgban/mtgban-website/internal/siteorigin"
)

// externalUUID resolves an outside identifier without knowing which id space
// it lives in, the way matcher.ExternalUUID used to: the spaces in their
// historical order, first hit wins.
func externalUUID(b *matcher.Backend, id string) string {
	for _, space := range []matcher.IDSpace{
		matcher.IDSpaceMTGJSON,
		matcher.IDSpaceScryfall,
		matcher.IDSpaceTCGplayer,
	} {
		uuid := b.ConvertID(space, id)
		if uuid != "" {
			return uuid
		}
	}
	return ""
}

var Country2flag = map[string]string{
	"EU": "🇪🇺",
	"JP": "🇯🇵",
	"GB": "🇬🇧",
	"CA": "🇨🇦",
}

func cookiePath(r *http.Request, cookieName string) string {
	// The signature and session cookies must remain available to every
	// route. A root cookie is also one SettingsValues never hands back to a script,
	// which is what keeps these HttpOnly cookies out of it. The custom
	// buylist is set up on /upload and priced into /search; the display
	// currency applies to every page, and the marketplace of the sales
	// velocity to every page that shows one.
	if cookieName == signatureCookie || cookieName == sessionCookie || strings.HasPrefix(cookieName, "Search") || strings.HasPrefix(cookieName, "UploadCustom") || strings.HasPrefix(cookieName, "Display") || strings.HasPrefix(cookieName, "Admin") || cookieName == velocityMarketCookie {
		return "/"
	}
	if r == nil || r.URL == nil {
		return "/"
	}

	path := strings.TrimPrefix(r.URL.Path, "/")
	if i := strings.IndexByte(path, '/'); i >= 0 {
		path = path[:i]
	}
	if path == "" {
		return "/"
	}
	return "/" + path
}

// colorRarityMap paints the rarity badge, and the top border of the mobile
// search card. That border is set in a style attribute, where html/template
// would refuse var(--normal) from a plain string and write ZgotmplZ. The
// values are template.CSS instead, which it trusts as written, so each has
// to stay a literal.
//
// The Lorcana entries are sampled from the rarity symbols the cards actually
// carry: a grey ink drop, a copper triangle, a silver diamond, a gold
// pentagon.
//
// The three tiers above those share one prismatic symbol, differing in shape
// rather than color, so each takes a different arc of that one wheel: its
// crimson, its cyan, its violet. Enchanted keeps the cyan it has always had.
//
// Uncommon is the one tier not taken from its symbol. That symbol is white,
// and the set code inside the badge is drawn in the page color, so a white
// badge on a light page is a blank shape holding an invisible number. It
// keeps the slate it always had, which reads against either page and is the
// value Riftbound gives the tier too.
//
// Special, promo and Illumineer's Quest cards carry the gold Lorcana emblem
// rather than a rarity gem. The emblem's gold is legendary's, so the three
// share an invented purple.
var colorRarityMap = map[matcher.Game]map[string]template.CSS{
	matcher.GameLorcana: {
		"common":    "var(--normal)",
		"uncommon":  "#707883",
		"rare":      "#B06435",
		"superrare": "#919495",
		"legendary": "#CDB55E",
		"epic":      "#C63A4D",
		"enchanted": "#1FA7C9",
		"iconic":    "#B45A96",
		"special":   "#652978",
		"promo":     "#652978",
		"quest":     "#652978",
	},
	// Riftbound prints its rarity as a gem under the text box, and these are
	// sampled from those gems: a teal pyramid, a magenta octahedron, an amber
	// gem, a gold cube. Common's sphere is white, and a white badge on a light
	// page holds an invisible set code, so it takes the theme's neutral the
	// same way Lorcana's does.
	//
	// A promo carries a banner over whatever gem the card already had rather
	// than one of its own, so its purple stays invented. The "none" rarity,
	// held by twelve tokens, is left out so those cards render no badge.
	matcher.GameRiftbound: {
		"common":   "var(--normal)",
		"uncommon": "#187870",
		"rare":     "#BF287F",
		"epic":     "#B66204",
		"showcase": "#BA9900",
		"promo":    "#652978",
	},
	// One Piece prints no gem: every rarity is the same lettered box beside
	// the card number, so there is nothing to sample and nothing to shape.
	// The badge climbs the same ladder the other games do, and only Secret
	// Rare is taken from the card, whose box is a brass plate rather than the
	// white every other tier carries.
	//
	// Treasure Rare and Promo are treatments rather than tiers, since a
	// Treasure Rare card's own box still reads C, so they sit off the end in
	// the colors the other games give their treatments. DON!! cards are a
	// resource rather than a tier, and take the grey darker than common's
	// that Pokemon's code cards do.
	matcher.GameOnePiece: {
		"common":       "var(--normal)",
		"uncommon":     "#707883",
		"rare":         "#B06435",
		"superrare":    "#919495",
		"leader":       "#C63A4D",
		"secretrare":   "#A88A3C",
		"treasurerare": "#1FA7C9",
		"promo":        "#652978",
		"don!!":        "#4B5158",
	},
	// Flesh and Blood prints its rarity as a letter in a colored glyph at the
	// bottom left, and these are sampled from those glyphs: a blue R, a
	// crimson M, a bronze L, a green P, an amber diamond for fabled, gold for
	// the treasures. Gold and Marvel sit on artwork rather than the black
	// bar, so those two are read by eye rather than measured.
	//
	// Basic, common and token all carry the same grey, and super rare carries
	// no glyph at all on the frame that has it, so those four are placed
	// rather than sampled: common takes the theme's neutral like every other
	// game, and the rest take neighbouring tiers' colors. The 139 cards with
	// no rarity are left out and draw no badge.
	matcher.GameFleshAndBlood: {
		"common":      "var(--normal)",
		"basic":       "#707883",
		"token":       "#919495",
		"rare":        "#156FA6",
		"superrare":   "#1FA7C9",
		"majestic":    "#821A1E",
		"legendary":   "#937131",
		"fabled":      "#8F6330",
		"marvel":      "#7B5BC0",
		"gold":        "#E0B84A",
		"piratebooty": "#D4B055",
		"promo":       "#298233",
	},
	// Yu-Gi-Oh marks no rarity on the card at all: it is a finish, the name
	// foiled silver or gold and the art holographic, so there is nothing to
	// sample and no shape to cut. What it does have is 36 rarities, most of
	// them a treatment of another one, which no palette could tell apart by
	// hue. They group by the tier their name claims — a Prismatic Secret Rare
	// is a secret rare, a Duel Terminal Normal Parallel Rare is a rare — and
	// each group climbs the ladder the other games already use. Grand Master
	// Rare claims no tier, and sits with the ghost and starlight rares it is
	// ordered beside.
	matcher.GameYuGiOh: {
		"common":                       "var(--normal)",
		"duelterminaltechnologycommon": "var(--normal)",

		"duelterminalnormalparallelrare": "#707883",
		"duelterminalrareparallelrare":   "#707883",
		"mosaicrare":                     "#707883",
		"parallelrare":                   "#707883",
		"rare":                           "#707883",
		"shatterfoilrare":                "#707883",
		"starfoilrare":                   "#707883",

		"duelterminalsuperparallelrare": "#919495",
		"platinumrare":                  "#919495",
		"superrare":                     "#919495",

		"duelterminaltechnologyultrarare": "#B06435",
		"duelterminalultraparallelrare":   "#B06435",
		"emblazonedultrarare":             "#B06435",
		"ultrapharaoh'srare":              "#B06435",
		"ultrarare":                       "#B06435",

		"prismaticultimaterare": "#C63A4D",
		"ultimaterare":          "#C63A4D",

		"10000secretrare":          "#1FA7C9",
		"emblazonedsecretrare":     "#1FA7C9",
		"goldsecretrare":           "#1FA7C9",
		"platinumsecretrare":       "#1FA7C9",
		"prismaticsecretrare":      "#1FA7C9",
		"quartercenturysecretrare": "#1FA7C9",
		"secretpharaoh'srare":      "#1FA7C9",
		"secretrare":               "#1FA7C9",

		"collector'srare":          "#B45A96",
		"prismaticcollector'srare": "#B45A96",

		"ghostrare":       "#6F75AA",
		"ghost/goldrare":  "#6F75AA",
		"grandmasterrare": "#6F75AA",
		"starlightrare":   "#6F75AA",

		"goldrare":        "#BA9900",
		"premiumgoldrare": "#BA9900",

		"promo": "#652978",
	},
	// Pokemon marks rarity with a symbol after the collector number, and it
	// is the clearest shape language of any of these games: a filled circle
	// for common, a diamond for uncommon, a star for rare, two for the double
	// and ultra tiers, three for hyper. Colour, though, it mostly withholds —
	// those symbols are black — and only the top tiers tint theirs: gold for
	// the illustration and hyper stars, pink for ACE SPEC, red for radiant.
	//
	// So the four that are coloured are taken from the card and the rest are
	// placed on the ladder the other games use, grouped the way Yu-Gi-Oh's
	// are: a shiny holo rare is a shiny rare, a mega hyper rare is a hyper
	// rare. RGB Rare sits with the other novelty rares, Black White and
	// Futuristic, and Pikachu Rare with the Holo Rare it is ordered just
	// above. The cards marked None or Unconfirmed are left out and draw no
	// badge; code cards, which are filler rather than a tier, take a grey
	// darker than common's.
	matcher.GamePokemon: {
		"common": "var(--normal)",

		"uncommon": "#707883",

		"codecard": "#4B5158",

		"classiccollection": "#919495",
		"rare":              "#919495",

		"amazingrare": "#B06435",
		"holorare":    "#B06435",
		"pikachurare": "#B06435",
		"rareace":     "#B06435",
		"rarebreak":   "#B06435",

		"doublerare":     "#C63A4D",
		"megaattackrare": "#C63A4D",
		"radiantrare":    "#C63A4D",

		"prismrare":      "#B45A96",
		"shinyultrarare": "#B45A96",
		"ultrarare":      "#B45A96",

		"shinyholorare": "#1FA7C9",
		"shinyrare":     "#1FA7C9",

		"illustrationrare":        "#CDB55E",
		"specialillustrationrare": "#CDB55E",

		"hyperrare":     "#E0B84A",
		"megahyperrare": "#E0B84A",
		"rainbowrare":   "#E0B84A",

		"blackwhiterare": "#6F75AA",
		"futuristicrare": "#6F75AA",
		"rgbrare":        "#6F75AA",
		"secretrare":     "#6F75AA",

		"acespecrare": "#B65B92",

		"promo": "#652978",
	},
	// Gundam prints its rarity as a two-or-three-letter code in a banner
	// beside the card number, and the banner itself carries a signal: a
	// plain rarity's banner is black, its "+" parallel run's is silver, and
	// its "++" run's is gold. But that same black, that same silver and that
	// same gold sit under Common and under Legend Rare alike, so there is
	// nothing there to sample that would tell the twelve rarities apart -
	// only that some are the same treatment as others.
	//
	// So this climbs the placed ladder the other games use, in the order
	// the datastore ranks them. P +, the promo's own parallel run, takes the
	// promo's purple.
	matcher.GameGundam: {
		"common":     "var(--normal)",
		"c+":         "#919495",
		"c++":        "#A88A3C",
		"uncommon":   "#187870",
		"u+":         "#1FA7C9",
		"rare":       "#156FA6",
		"r+":         "#6F75AA",
		"legendrare": "#CDB55E",
		"lr+":        "#B66204",
		"lr++":       "#E0B84A",
		"promo":      "#652978",
		"p+":         "#652978",
	},
	// Palworld prints its rarity the same way: a code in angle brackets
	// beside the number ("<C>", "<SR>"), plain text with no colour of its
	// own. The one mark on the card that does carry colour, a hexagonal holo
	// stamp, is the same green-to-gold sparkle on every parallel print
	// regardless of which of the fourteen rarities it is - a foil watermark,
	// not a rarity signal.
	//
	// So this climbs the placed ladder too, in the order the datastore
	// ranks them: the trial-deck rarities run beside their booster
	// counterparts rather than under them, so each lands its own adjacent
	// step rather than sharing its counterpart's colour.
	matcher.GamePalworld: {
		"trialdeck":              "var(--normal)",
		"common":                 "#707883",
		"uncommon":               "#919495",
		"trialdeckrare":          "#187870",
		"rare":                   "#1FA7C9",
		"doublerare":             "#156FA6",
		"superrare":              "#6F75AA",
		"trialdecksuperrare":     "#B45A96",
		"oversuperrare":          "#BF287F",
		"superparallel":          "#B06435",
		"trialdecksuperparallel": "#B66204",
		"superspecialparallel":   "#CDB55E",
		"superspecialsoul":       "#E0B84A",
		"promo":                  "#652978",
	},
}

// badgeFont is the size the shapes are cut at, and the ceiling a set code is
// ever drawn at however short it is.
const badgeFont = 10

// rarityBadge is the badge one rarity draws. Path is the outline, and Font
// and TextY place the set code inside it: a triangle only has room low down
// and a fan only high up, and both need a smaller code than a circle does.
// Chars is how long a code that size was cut for, so fitCode can shrink it
// for a longer one.
type rarityBadge struct {
	Path  string
	Font  float64
	TextY float64
	Chars int
}

// fitCode sizes the set code to the badge it has to sit inside. Past three
// characters a shape's room runs out almost exactly in proportion to the
// length — the largest size times the count holds steady within a few percent
// across a circle's four-to-nine character fits — so scaling by the ratio
// lands where measuring would.
func fitCode(badge rarityBadge, code string) rarityBadge {
	if badge.Chars > 0 && len(code) > 0 {
		badge.Font = badge.Font * float64(badge.Chars) / float64(len(code))
	}
	if badge.Font > badgeFont {
		badge.Font = badgeFont
	}
	// one decimal is all the drawings carry, and all that reaches the markup
	badge.Font = math.Round(badge.Font*10) / 10

	return badge
}

// badgeFile is an img/setsymbol drawing: one path, plus the fitting the shape
// needs recorded on the root element.
type badgeFile struct {
	Font  float64 `xml:"data-code-size,attr"`
	TextY float64 `xml:"data-code-y,attr"`
	Chars int     `xml:"data-code-chars,attr"`
	Path  struct {
		D string `xml:"d,attr"`
	} `xml:"path"`
}

func readBadge(path string) (rarityBadge, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return rarityBadge{}, err
	}

	var file badgeFile
	err = xml.Unmarshal(blob, &file)
	if err != nil {
		return rarityBadge{}, err
	}
	if file.Path.D == "" || file.Font == 0 || file.TextY == 0 || file.Chars == 0 {
		return rarityBadge{}, fmt.Errorf("%s: incomplete badge", path)
	}

	return rarityBadge{file.Path.D, file.Font, file.TextY, file.Chars}, nil
}

// rarityBadges holds the drawings, keyed by rarity, with the default circle
// under the empty key. loadRarityBadges fills it at startup, before anything
// renders, so nothing reads a file per card.
var rarityBadges = map[string]rarityBadge{}

// loadRarityBadges reads the game's own shapes from its directory, and the
// circle beside them. A game with no directory draws that circle throughout.
// Magic draws keyrune glyphs instead and never asks for a badge, so it reads
// nothing.
func loadRarityBadges() {
	if Config().Game == DefaultGame {
		return
	}

	fallback, err := readBadge("img/setsymbol/default.svg")
	if err != nil {
		log.Println("no default set symbol:", err)
	}
	rarityBadges[""] = fallback

	// The directory is named for the game, but the name is written by whoever
	// edits the config, so it is matched against the games the matcher
	// actually registers and the registered spelling is what gets joined. A
	// game nobody registered has no symbols to read, and a name like "../.."
	// matches none of them.
	var game matcher.Game
	for _, registered := range matcher.RegisteredGames() {
		if registered == Config().Game {
			game = registered
			break
		}
	}
	if game == "" {
		log.Println("no set symbols for unregistered game:", Config().Game)
		return
	}

	dir := "img/setsymbol/" + string(game)
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".svg") {
			continue
		}
		badge, err := readBadge(dir + "/" + entry.Name())
		if err != nil {
			log.Println("skipping set symbol:", err)
			continue
		}
		rarityBadges[strings.TrimSuffix(entry.Name(), ".svg")] = badge
	}
}

// promoTypeLabel spells a promo type the way a page should show it - what
// fills a GenericCard's PromoLabels, one entry per promo token. A "ff" token
// (Final Fantasy's "ffi", "ffii", ...) reads as its own initialism rather than
// the fuller spelling PromoTypeLabels carries for it ("FF I"); everything
// else is matcher's own spelling, which - unlike title-casing the token -
// can put back a space the token dropped ("bestof" -> "Best Of").
func promoTypeLabel(b *matcher.Backend, value string) string {
	if strings.HasPrefix(value, "ff") {
		return strings.ToUpper(value)
	}
	return b.PromoTypeLabel(value)
}

type GenericCard struct {
	UUID string
	// ChartID is the id the UI passes to the chart system. uuid2card leaves it
	// as the matcher card id; chart-capable pages override it with ban:<id>
	// via chartIDForCard, so chartless pages (upload, arbit, news, ...) don't
	// pay the variant-cache lookup for every card they render.
	ChartID    string
	Name       string
	FlavorName string
	Edition    string
	SetCode    string
	Number     string
	// SetTotal is the set size printed beside Number, "236" of "222/236",
	// where the card prints one.
	SetTotal string
	// PromoTypes is every promo type token co.PromoTypes carries that is not
	// already shown some other way - not Boosterfun, not the alt-foil style
	// that became FinishTag or a Treatments entry. A frame effect (Showcase,
	// Extended Art, Borderless, Retro Frame) is a printing's own promo type
	// the same as Prerelease or Bundle, so it needs no field of its own and
	// arrives here like any other. Spelled for display via PromoLabels,
	// keyed by the token itself.
	PromoTypes []string
	Keyrune    string
	// SetSymbol is the set's own published symbol image, from the same
	// b.GetSet lookup keyruneForCardSet makes for Keyrune.
	SetSymbol   string
	Foil        bool
	Etched      bool
	FinishTag   string
	FinishClass string
	// Treatments is the alt-foil-style promo type badge beside a non-foil
	// card's name - a raw token each, same as PromoTypes, since every entry
	// here is a promo type and nothing else ever fills the slice.
	Treatments []string
	// PromoLabels spells every token PromoTypes or Treatments carries the
	// way a page should show it, keyed by the token. Nil when the card
	// carries neither.
	PromoLabels map[string]string
	Reserved    bool
	Title       string
	SearchURL   string
	SypList     bool
	Stocks      bool
	StocksURL   string
	Products    string
	NumProducts int
	TCGId       string
	// Card Kingdom's buylist id for the card, for its cart, and TCG Market's
	// price, which TCG Direct's is judged by; "" and 0 where they have none
	CKBuylistID    string
	TCGMarketPrice float64
	Date           string
	Sealed         bool
	Booster        bool
	HasDeck        bool
	Flag           string
	LangTag        string

	Rarity            string
	RarityColor       template.CSS
	ScryfallURL       string
	DeckboxURL        string
	CKRestockURL      string
	SourceSealed      []string
	HotlistStore      string
	HotlistNew        bool // a new 90-day high rather than a tie with it
	HotlistNewTip     string
	GoodBuylist       float64
	HighestBuylist    float64
	CKSignal          string // "sell", "wait" or "", see ckbuylist.go
	CKSignalTip       string
	CKFacts           string
	CKPause           string // "Paused 12d" on a card CK is not buying
	CKPauseWait       bool
	CKPauseTip        string
	Newspaper         bool
	HasContentWarning bool
	CropURL           string
	// ImageURL is the card's thumbnail.
	ImageURL string
	// FullImageURL is its full-size image, which the search page shows.
	FullImageURL string

	// Events is what happened to the card lately, filled by the pages that
	// list price moves or rising sales (cardEvents, checkpoints.go).
	Events []string

	// How fast it sells on the marketplace the reader puts first, and, on
	// search, on the other.
	VelocityRow
	OtherVelocity VelocityRow
}

// altFoilChipLabels overrides the default title-cased chip label for
// altFoilTags whose names are too long to render cleanly as a chip.
var altFoilChipLabels = map[string]string{
	"doublerainbow": "DblRnbw",
}

func fileExists(filename string) bool {
	fi, err := os.Lstat(filename)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if fi.Mode()&os.ModeSymlink == os.ModeSymlink {
		link, err := os.Readlink(filename)
		if err != nil {
			return false
		}
		fi, err = os.Stat(link)
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		return !fi.IsDir()
	}
	return !fi.IsDir()
}

// keyruneForCardSet returns a card's keyrune CSS class and its set's
// published symbol image, both off the one GetSet lookup a card needs.
func keyruneForCardSet(b *matcher.Backend, cardID string) (keyrune, symbol string) {
	co, err := b.GetUUID(cardID)
	if err != nil {
		return "", ""
	}

	set, err := b.GetSet(co.Card.SetCode)
	if err != nil {
		// Try again if token is under a related set
		if co.Card.Rarity == "token" {
			set, err = b.GetSet(strings.TrimPrefix(co.Card.SetCode, "T"))
		}
		if err != nil {
			return "", ""
		}
	}

	keyrune = set.KeyruneCode
	if keyrune == "" {
		return "", set.Symbol
	}

	out := "ss-" + strings.ToLower(keyrune)
	rarity := co.Card.Rarity
	if rarity == "special" || co.Etched {
		rarity = "timeshifted"
	} else if rarity == "token" || rarity == "oversize" {
		rarity = "common"
	}

	// Skip setting rarity for common, so that a color is not forcefully set
	// on the symbol, and can become white on a dark theme
	// Also skip setting rarity on any foil cards due to rendering issues
	// https://github.com/andrewgioia/keyrune/issues/228
	if rarity != "common" && !co.Foil {
		out += " ss-" + rarity
	}

	if co.Foil {
		out += " ss-foil ss-grad"
	}

	return out, set.Symbol
}

// getSetKeyrunes returns a map of set code -> bare "ss-CODE" keyrune class.
// Used by the search landing page to render set-search recent-search items.
func getSetKeyrunes(b *matcher.Backend) map[string]string {
	codes := b.GetAllSets()
	out := make(map[string]string, len(codes))
	for _, code := range codes {
		set, err := b.GetSet(code)
		if err != nil || set.KeyruneCode == "" {
			continue
		}
		out[code] = keyruneClass(set.KeyruneCode)
	}
	return out
}

// finishLabel spells the finish a card actually carries, or "" for one the
// Foil and Etched flags already describe as well as anything could.
//
// A game with finishes of its own names them in CardObject.Finish, the name
// TCGplayer prices the printing under with the spaces taken out, so it can be
// typed into a search; its row in matcher.Finishes spells it back as
// TCGplayer does. Magic never reaches it: its foil types live in PromoTypes.
func finishLabel(co *matcher.CardObject) string {
	switch co.Finish {
	case "", matcher.FinishNonfoil, matcher.FinishFoil, matcher.FinishEtched:
		return ""
	}
	return spellFinish(co.Finish)
}

// finishListLabel spells a finish for a list of them, which is a harder job
// than spelling one card's: the names come from two places.
//
// A treatment is a promo type on Magic, and the game spells its own promo
// types better than any rule could - "Double Rainbow", "Step-and-Compleat",
// "Dragon Scale Foil". PromoTypeLabel title-cases the bare token where it has
// no spelling of its own, which is worse than spellFinish, so it is taken
// only where it says something. Every other finish is spellFinish's.
func finishListLabel(b *matcher.Backend, finish string) string {
	if slices.Contains(altFoilTags, finish) {
		label := b.PromoTypeLabel(finish)
		if label != matcher.Title(finish) {
			return label
		}
	}
	return spellFinish(finish)
}

// spellFinish is the rule finishLabel applies, on a name rather than on a
// card, for callers listing the finishes a game has rather than naming one
// card's. It spells the shared names too, since a list of what f: accepts has
// to name them along with the rest. A name the finish table has no row for -
// Magic's etched foil - splits its trailing foil off and title-cases the rest.
func spellFinish(finish string) string {
	// The plain printing is asked for as f:nonfoil; TCGplayer's "Normal"
	// would send a reader to a word the search does not take.
	if finish == matcher.FinishNonfoil {
		return "Non-foil"
	}
	row, found := matcher.FinishOf(finish)
	if found {
		return row.TCGplayer
	}
	base := strings.TrimSuffix(finish, "foil")
	if base != finish && base != "" {
		return matcher.Title(base) + " Foil"
	}
	return matcher.Title(finish)
}

func editionTitle(b *matcher.Backend, cardID string) string {
	co, err := b.GetUUID(cardID)
	if err != nil {
		return ""
	}

	edition := co.Edition
	tag := ""
	if co.OriginalReleaseDate != "" {
		tag = co.OriginalReleaseDate
	}
	if co.Subsets != nil {
		tag = strings.Join(co.Subsets, " ")
	}
	if tag != "" {
		edition = fmt.Sprintf("%s (%s)", edition, tag)
	}

	finish := ""
	label := finishLabel(co)
	switch {
	case label != "":
		finish = " " + label
	case co.Etched:
		finish = " Etched"
	case co.Foil:
		finish = " Foil"
	}

	extra := ""
	if co.Sealed {
		extra = ": "
		if co.Side != "" {
			subtype := strings.Replace(co.Side, "_", " ", -1)
			extra += matcher.Title(" " + subtype + ", ")
		}
		category := strings.Replace(co.Layout, "_", " ", -1)
		extra += matcher.Title(category)
	} else {
		extra = " #" + co.Card.Number
		if co.SetTotal != "" {
			extra += "/" + co.SetTotal
		}
	}

	return fmt.Sprintf("%s -%s %s%s", edition, finish, b.RarityLabel(co.Card.Rarity), extra)
}

const (
	// After this amount just stop adding symbols
	MaxRuneSymbols = 57
)

// canAccessMode reports whether the caller is allowed to read the given
// API mode (retail/buylist/sealed). Access is granted if the mode is in
// the signed enabledModes list, the list contains "all", or signature
// checks are disabled in dev mode.
func canAccessMode(enabledModes []string, target string) bool {
	return slices.Contains(enabledModes, target) ||
		slices.Contains(enabledModes, "all") ||
		(DevMode && !SigCheck)
}

// setCSVDownloadHeaders announces the response as a CSV file to save as
// name. An export that fails before writing it takes them back with
// dropDownloadHeaders.
func setCSVDownloadHeaders(w http.ResponseWriter, name string) {
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")
}

// dropDownloadHeaders clears the headers that announce a file to save, for
// an export that fails before writing it and answers with a page or an
// error instead.
func dropDownloadHeaders(w http.ResponseWriter) {
	w.Header().Del("Content-Type")
	w.Header().Del("Content-Disposition")
}

// errorResponse writes a JSON error body with the given status code and
// the Content-Type header set to application/json. The message is encoded
// via json.NewEncoder so embedded quotes/backslashes are escaped properly.
func errorResponse(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{Error: msg})
}

// Look up a seller with its name; a seller of slabs can share its
// store's name, and is found by its shorthand instead
func findSellerByName(p *prices, name string, sealed bool) (mtgban.Seller, error) {
	for _, seller := range p.storeSellers() {
		info := seller.Info()
		if info.SealedMode == sealed && !info.GradedMode && strings.EqualFold(info.Name, name) {
			return seller, nil
		}
	}
	return nil, errors.New("seller not found")
}

// Look up a vendor with its name
func findVendorByName(p *prices, name string, sealed bool) (mtgban.Vendor, error) {
	for _, vendor := range p.vendors {
		if vendor.Info().SealedMode == sealed && strings.EqualFold(vendor.Info().Name, name) {
			return vendor, nil
		}
	}
	return nil, errors.New("vendor not found")
}

// Look for a TCGproductId in all available places
func findTCGproductID(b *matcher.Backend, p *prices, cardID string) string {
	co, err := b.GetUUID(cardID)
	if err != nil {
		return ""
	}

	tcgID := co.Identifiers["tcgplayerProductId"]
	if co.Etched {
		id, found := co.Identifiers["tcgplayerEtchedProductId"]
		if found {
			tcgID = id
		}
	}
	if tcgID == "" {
		tcgID = findOriginalID(p, "TCGLow", cardID)
	}
	if tcgID == "" {
		tcgID = findOriginalID(p, "TCGMarket", cardID)
	}

	return tcgID
}

// Look for the instance id (sku) of a card in a given inventory
func findInstanceID(p *prices, sellerName, cardID string, cond mtgban.Condition) string {
	tcgplayer, _ := p.sellerInventory(sellerName)
	for _, entry := range tcgplayer[cardID] {
		if entry.Conditions == cond {
			return entry.InstanceID
		}
	}
	return ""
}

// uuid2TCGSKU is the reverse of tcgskuparser.Resolve: it returns the TCGplayer SKU of
// a card in a given condition, picking the inventory the product lives in.
// Sources that carry no condition are assumed to be NM, the same way the
// TCGplayer CSV export does, and so is all sealed product, which has one SKU.
// Returns "" when the card has no SKU on file.
func uuid2TCGSKU(p *prices, cardID string, sealed bool, cond mtgban.Condition) string {
	if cond == "" {
		cond = "NM"
	}
	if sealed {
		return findInstanceID(p, "TCGSealed", cardID, mtgban.NM)
	}
	return findInstanceID(p, "TCGPlayer", cardID, cond)
}

// Look for the original id (product id) of a card in a given inventory
func findOriginalID(p *prices, sellerName, cardID string) string {
	tcgplayer, _ := p.sellerInventory(sellerName)
	entries, found := tcgplayer[cardID]
	if found {
		return entries[0].OriginalID
	}
	return ""
}

var allLanguageFlags = map[string]string{
	"Chinese Simplified":  "🇨🇳",
	"Chinese Traditional": "🇹🇼",
	"French":              "🇫🇷",
	"German":              "🇩🇪",
	"Italian":             "🇮🇹",
	"Japanese":            "🇯🇵",
	"Korean":              "🇰🇷",
	"Portuguese (Brazil)": "🇧🇷",
	"Russian":             "🇷🇺",
	"Spanish":             "🇪🇸",
}

// uuid2card reads what the pages show of one card. odds labels its source
// products with how often each yields it; nil off the search page.
func uuid2card(b *matcher.Backend, p *prices, cardID string, preferFlavorName bool, odds *productOdds) GenericCard {
	co, err := b.GetUUID(cardID)
	if err != nil {
		return GenericCard{}
	}

	var stocksURL string
	var sypList bool

	syp, err := p.vendorBuylist("SYP")
	if err == nil {
		_, sypList = syp[cardID]
	}

	inv, _ := p.sellerInventory("STKS")
	entries, stocks := inv[co.UUID]
	if stocks {
		stocksURL = entries[0].URL
	}

	var ckBuylistID string
	ckBuylist, err := p.vendorBuylist("CK")
	if err == nil && len(ckBuylist[cardID]) > 0 {
		ckBuylistID = ckBuylist[cardID][0].OriginalID
	}
	tcgMarket, _ := p.sellerInventory("TCGMarket")
	tcgMarketPrice := tcgMarketPriceIn(tcgMarket, cardID)

	var newspaper bool
	if uuids := GetNewspaperUUIDs(); uuids != nil {
		_, newspaper = uuids[cardID]
	}

	chips := printingChips(b, co)

	name, flavor := co.Name, co.FlavorName
	if flavor != "" {
		// Use allLanguageFlags to check whether the card should always
		// be displayed with the alternative name (ie for different fonts)
		if preferFlavorName || allLanguageFlags[co.Language] == "" {
			name, flavor = co.FlavorName, co.Name
		}
	}
	if co.Language == magic.LanguagePhyrexian {
		name = phyrexian.Respell(name)
	}

	query := genQuery(co)

	imgURL := co.Images["thumbnail"]
	cropURL := co.Images["crop"]

	var canBoosterGen bool
	var hasDecklist bool
	path := "search"
	if co.Sealed {
		path = "sealed"
		canBoosterGen = sealed.IsRandom(b, co.SetCode, co.UUID)
		hasDecklist = sealed.HasDecklist(b, co.SetCode, co.UUID)
	}

	searchURL := fmt.Sprintf("/%s?q=%s", path, url.QueryEscape(query))

	sourceSealed := cardobject2sources(co)

	products, numProducts := productsHTML(b, sourceSealed, odds, co.UUID)

	tcgID := findTCGproductID(b, p, co.UUID)

	// Retrieve the CK URL from the in memory api list, which uses mtgjson ids
	var restockURL string
	ckInv, _ := p.sellerInventory("CK")
	if co.Sealed {
		ckInv, _ = p.sellerInventory("CKSealed")
	}
	entries, found := ckInv[co.UUID]
	if found {
		restockURL = strings.Replace(entries[0].URL, "mtg", "catalog/restock_notice", 1)
	}

	scryfallURL := ""
	_, found = co.Identifiers["scryfallId"]
	if found {
		scryfallURL = "https://scryfall.com/card/" + strings.ToLower(co.SetCode) + "/" + co.Number
	}

	deckboxURL := "https://deckbox.org/mtg/" + url.QueryEscape(co.Name) + "?fromqs=true"
	deckboxID, found := co.Identifiers["deckboxId"]
	if found {
		deckboxURL += "&printing=" + deckboxID
	}

	var rarityColor template.CSS
	keyrune, setSymbol := keyruneForCardSet(b, cardID)
	if keyrune == "" {
		rarityColor = colorRarityMap[b.Game][matcher.RarityName(co.Rarity)]
	}

	var hotlistStore string
	_, atHigh := GetInfos()["hotlist"][cardID]
	_, newHigh := GetInfos()["newhigh"][cardID]
	if atHigh || newHigh {
		hotlistStore = "CK"
	}
	goodBuylist := getGoodBuylistPrice(cardID)
	highestBuylist := getHighestBuylistPrice(cardID)
	ck := ckSignalForCard(co)
	var hotlistNewTip string
	if newHigh {
		hotlistNewTip = ckNewHighTipFor(co)
	}

	return GenericCard{
		UUID:           co.UUID,
		ChartID:        cardID,
		Name:           name,
		FlavorName:     flavor,
		Edition:        co.Edition,
		SetCode:        co.Card.SetCode,
		Number:         co.Card.Number,
		SetTotal:       co.SetTotal,
		PromoTypes:     chips.promoTypes,
		Foil:           co.Foil,
		Etched:         co.Etched,
		FinishTag:      chips.finishTag,
		FinishClass:    chips.finishClass,
		Treatments:     chips.treatments,
		PromoLabels:    chips.labels,
		Keyrune:        keyrune,
		SetSymbol:      setSymbol,
		ImageURL:       imgURL,
		Title:          editionTitle(b, cardID),
		Reserved:       co.Card.IsReserved,
		SearchURL:      searchURL,
		SypList:        sypList,
		Stocks:         stocks,
		StocksURL:      stocksURL,
		Products:       products,
		NumProducts:    numProducts,
		TCGId:          tcgID,
		CKBuylistID:    ckBuylistID,
		TCGMarketPrice: tcgMarketPrice,
		Date:           co.OriginalReleaseDate,
		Sealed:         co.Sealed,
		Booster:        canBoosterGen,
		HasDeck:        hasDecklist,
		Flag:           allLanguageFlags[co.Language],
		LangTag:        matcher.LanguageTag2LanguageCode[co.Language],

		Rarity:            co.Rarity,
		RarityColor:       rarityColor,
		ScryfallURL:       scryfallURL,
		DeckboxURL:        deckboxURL,
		CKRestockURL:      restockURL,
		SourceSealed:      sourceSealed,
		HotlistStore:      hotlistStore,
		HotlistNew:        newHigh,
		HotlistNewTip:     hotlistNewTip,
		GoodBuylist:       goodBuylist,
		HighestBuylist:    highestBuylist,
		CKSignal:          ck.State,
		CKSignalTip:       ck.Tip,
		CKFacts:           ck.Facts,
		CKPause:           ck.PauseLabel,
		CKPauseWait:       ck.PauseWait,
		CKPauseTip:        ck.PauseTip,
		Newspaper:         newspaper,
		HasContentWarning: co.Card.HasContentWarning,
		CropURL:           cropURL,
		FullImageURL:      co.Images["full"],
	}
}

// cardChips is what a printing's chips say: its finish, the foiling
// treatments of a nonfoil printing, its promo types, and each one's label.
type cardChips struct {
	finishTag, finishClass string
	treatments, promoTypes []string
	labels                 map[string]string
}

// printingChips reads a printing's chips off its flags, its finish and its
// promo types: an alternate foiling names the finish of a foil printing.
func printingChips(b *matcher.Backend, co *matcher.CardObject) cardChips {
	// Build the finish chip: defaults to Foil/Etched, overridden by alt foil type
	var treatments []string
	finishTag := ""
	finishClass := ""
	if co.Etched {
		finishTag = "Etched"
		finishClass = "etched"
	} else if co.Foil {
		finishTag = "Foil"
		finishClass = "foil"
	}
	// A game that named its own finish says it better than the flag does. Only
	// the wording changes: a cold foil is that game's ordinary foil, not an
	// alternate treatment, so it keeps the plain foil styling.
	named := finishLabel(co)
	if named != "" {
		finishTag = named
	}

	// The supported promo types but Boosterfun. Showcase, Extended Art and
	// Borderless are promo types like the rest, shown wherever carried.
	var promoTypes []string
	for _, promoType := range co.PromoTypes {
		if !slices.Contains(b.AllPromoTypes, promoType) || promoType == magic.PromoTypeBoosterfun {
			continue
		}

		if slices.Contains(altFoilTags, promoType) {
			if co.Foil || co.Etched {
				// Foiling variant replaces the generic Foil/Etched chip
				if short, ok := altFoilChipLabels[promoType]; ok {
					finishTag = short
				} else {
					finishTag = matcher.Title(strings.TrimSuffix(promoType, "foil"))
				}
				finishClass = "altfoil"
			} else {
				// Non-foil card with a foiling-style treatment — show as chip
				treatments = append(treatments, promoType)
			}
			continue // already shown as a chip or the finish tag
		}

		promoTypes = append(promoTypes, promoType)
	}

	// Spelled once here rather than by the template at render time, so a
	// reload between the handler's snapshot and the draw can't disagree
	// with the rest of the page about what a token means.
	var promoLabels map[string]string
	if len(promoTypes) > 0 || len(treatments) > 0 {
		promoLabels = make(map[string]string, len(promoTypes)+len(treatments))
		for _, promoType := range promoTypes {
			promoLabels[promoType] = promoTypeLabel(b, promoType)
		}
		for _, promoType := range treatments {
			promoLabels[promoType] = promoTypeLabel(b, promoType)
		}
	}

	return cardChips{finishTag: finishTag, finishClass: finishClass, treatments: treatments, promoTypes: promoTypes, labels: promoLabels}
}

// productsHTML lists a card's source products as the sidebar's Available In
// box draws them; odds, when given, labels each product with how it yields
// the card, the title its tip.
func productsHTML(b *matcher.Backend, sourceSealed []string, odds *productOdds, cardUUID string) (string, int) {
	if len(sourceSealed) == 0 {
		return "", 0
	}
	products := "<h4>"
	var numProducts int
	for _, sealed := range sourceSealed {
		// The sealed uuids while known might have changed and we need to
		// make sure they don't crash the system here
		sealedCo, err := b.GetUUID(sealed)
		if err != nil {
			continue
		}
		var label string
		text, title := odds.label(sealed, cardUUID)
		if text != "" {
			label = ` <span class="product-odds" title="` + title + `">` + text + `</span>`
		}
		products += "<a href=/sealed?q=" + sealed + ` data-track="ui.sidebar.products" data-track-value="click">` + sealedCo.Name + label + "</a>"
		numProducts++
	}
	products += "</h4>"
	// The heading level follows the declared list, resolved or not, as before.
	if len(sourceSealed) > 5 {
		products = strings.Replace(products, "h4>", "h6>", -1)
	} else if len(sourceSealed) > 3 {
		products = strings.Replace(products, "h4>", "h5>", -1)
	}
	return products, numProducts
}

// cardPrintings is a card's printings row for the search sidebar: a symbol
// for each set the card was printed in. For a sealed product it is the set's
// value panel instead, priced in d.
func cardPrintings(b *matcher.Backend, cardID string, d currency.Display) string {
	co, err := b.GetUUID(cardID)
	if err != nil {
		return ""
	}
	if co.Sealed {
		return genSealedPrintings(co, d)
	}
	return genCardPrintings(b, co)
}

// VelocityRow is how fast a card sells on one marketplace, empty without data.
type VelocityRow struct {
	Velocity        string // copies sold a day, see salesvelocity.go
	VelocityDetail  string
	VelocityNotable bool // the rate is worth showing on a table of cards
	VelocityPace    salesvelocity.Pace
	VelocityNote    string // what the pace was judged against, the rate's tooltip
	VelocityRising  bool
	VelocityMarket  salesvelocity.Market
	VelocityDays    int // the days the rate is taken over
	// The marketplace's sales are loaded, and the card has none lately.
	VelocityNone bool
}

// VelocityLabel names the row.
func (v VelocityRow) VelocityLabel() string {
	return velocityLabel(v.VelocityMarket)
}

// HasVelocity reports whether the card has a rate on any marketplace.
func (c GenericCard) HasVelocity() bool {
	return c.Velocity != "" || c.OtherVelocity.Velocity != ""
}

// VelocityRows is the card's rows, the reader's marketplace first, one for each
// marketplace loaded.
func (c GenericCard) VelocityRows() []VelocityRow {
	var rows []VelocityRow
	for _, row := range []VelocityRow{c.VelocityRow, c.OtherVelocity} {
		if row.Velocity != "" || row.VelocityNone {
			rows = append(rows, row)
		}
	}
	return rows
}

// velocityRow is a card's row from sales, empty when it is nil, and with no
// rate for a card that has not sold in months.
func velocityRow(sales *salesvelocity.Snapshot, cardID string, d currency.Display) VelocityRow {
	if sales == nil {
		return VelocityRow{}
	}
	if !sales.Shown(cardID) {
		return VelocityRow{VelocityMarket: sales.Market, VelocityNone: true}
	}
	v, _ := sales.For(cardID)
	row := VelocityRow{
		VelocityPace:   v.Pace,
		VelocityNote:   sales.PaceNote(cardID),
		VelocityRising: sales.Rising(cardID),
		VelocityMarket: sales.Market,
		VelocityDays:   v.Over(sales.Window),
	}
	row.Velocity, row.VelocityDetail, row.VelocityNotable = sales.View(cardID, d)
	return row
}

// cardMetadata is what a page shows of each card it lists, keyed by card id.
type cardMetadata map[string]GenericCard

// fillSales reads every card's rate and details from sales.
func (m cardMetadata) fillSales(sales *salesvelocity.Snapshot, d currency.Display) {
	for cardID, card := range m {
		card.VelocityRow = velocityRow(sales, cardID, d)
		m[cardID] = card
	}
}

// add reads a card's details into m, once: a card already there is kept.
func (m cardMetadata) add(b *matcher.Backend, p *prices, cardID string, preferFlavor bool) {
	if _, found := m[cardID]; found {
		return
	}
	m[cardID] = uuid2card(b, p, cardID, preferFlavor, nil)
}

// quoteIfFilter quotes a card name the filter regexp would read a filter
// out of, "S:P Little Knight", so a query built from it searches the name.
// Every other name is returned as it is (#467).
func quoteIfFilter(name string) string {
	if re.MatchString(name) {
		return `"` + name + `"`
	}
	return name
}

func genQuery(co *matcher.CardObject) string {
	query := quoteIfFilter(co.Name)
	if !co.Sealed {
		// cns: compares the number as printed, which is what co.Number is.
		query = fmt.Sprintf("%s s:%s cns:%s", query, co.SetCode, co.Number)
		if co.Etched {
			query += " f:etched"
		} else if co.Foil {
			query += " f:foil"
		} else if !co.Etched && !co.Foil {
			query += " f:nonfoil"
		}
	}
	return query
}

func genCardPrintings(b *matcher.Backend, co *matcher.CardObject) string {
	symbol, err := setSymbolTemplate()
	if err != nil {
		log.Print("printings set symbol parsing error: ", err)
		return ""
	}

	var sb strings.Builder
	// Hack to generate HTML in the template
	//
	// drawn, not the loop index: a printing whose set the backend cannot
	// resolve is skipped without drawing anything, and counting the index
	// counted those too - so the cap was "stop after looking at 57" rather
	// than the "stop after drawing 57" its name claims, and the row came out
	// short by however many were skipped. It also decided how many symbols
	// the overflow panel would be built from, which is the number the script
	// compares against PRINTINGS_THRESHOLD + PRINTINGS_MIN_OVERFLOW.
	var drawn int
	for _, setCode := range co.Printings {
		set, err := b.GetSet(setCode)
		if err != nil {
			continue
		}
		fmt.Fprintf(&sb, `<a class="printing-symbol" title="%s" href="/search?q=%s" data-track="ui.sidebar.printing" data-track-value="row">`, html.EscapeString(set.Name), url.QueryEscape(quoteIfFilter(co.Name)+" s:"+setCode))

		// Trimmed, since the strip is inline text and the partial's own
		// whitespace would space out glyphs that sit flush.
		var icon strings.Builder
		err = symbol.ExecuteTemplate(&icon, "set-symbol", map[string]any{
			"Keyrune": keyruneClass(set.KeyruneCode),
			"Edition": set.Name,
			"Title":   set.Name,
			"Code":    setCode,
			"Rarity":  "",
			"Color":   "var(--normal)",
			"Foil":    false,
			"Symbol":  set.Symbol,
			"Size":    34,
			"Class":   "",
		})
		if err != nil {
			log.Print("printings set symbol executing error: ", err)
			return ""
		}
		sb.WriteString(strings.TrimSpace(icon.String()))
		sb.WriteString(`</a>`)

		drawn++

		if drawn == MaxRuneSymbols && len(co.Printings) > drawn {
			// An element rather than a bare text node: the overflow panel
			// moves this line into itself, where it belongs - it is a note
			// about what the panel is not showing, not about the row of
			// symbols beside it.
			sb.WriteString(`<span class="sidebar-printings-note">and many more (too many to list)...</span>`)
			break
		}
	}
	return sb.String()
}

func genSealedPrintings(co *matcher.CardObject, d currency.Display) string {
	var b strings.Builder
	// A hover/focus trigger with the tables in a panel that opens upward,
	// overlaying the picture, so the products list below stays visible.
	b.WriteString("<div class='sidebar-setvalue'>")
	b.WriteString("<h6 class='sidebar-setvalue-trigger' tabindex='0'>Set Value &#9662;</h6>")
	b.WriteString("<div class='sidebar-setvalue-panel'>")
	// The first chunk is always present, even for foil-only sets
	b.WriteString("<h6>Set Value</h6><table class='setValue'>")

	infos := GetInfos()
	for i, title := range ProductTitles {
		entries, found := infos[ProductKeys[i]][co.SetCode]
		if found {
			fmt.Fprintf(&b, "<tr class='setValue'><td class='setValue'><h5>%s</h5></td><td>%s</td></tr>", title, html.EscapeString(d.Format(entries[0].Price)))
		}
	}
	b.WriteString("</table>")

	// The second chunk is optional, check for the first key
	if len(infos[ProductFoilKeys[0]][co.SetCode]) > 0 {
		b.WriteString("<br>")
		b.WriteString("<h6>Foil Set Value</h6><table class='setValue'>")

		for i, title := range ProductTitles {
			entries, found := infos[ProductFoilKeys[i]][co.SetCode]
			if found {
				fmt.Fprintf(&b, "<tr class='setValue'><td class='setValue'><h5>%s</h5></td><td>%s</td></tr>", title, html.EscapeString(d.Format(entries[0].Price)))
			}
		}
		b.WriteString("</table>")
	}
	b.WriteString("</div></div>")
	return b.String()
}

// Log and send the notification for a user action
func ServerNotify(kind, message string, flags ...bool) {
	log.Println(message)
	serverPost(kind, message, len(flags) > 0 && flags[0])
}

// serverPost sends message to the server webhook without logging it,
// prefixed with @here when here is set.
func serverPost(kind, message string, here bool) {
	if Config().Discord.ServerWebhookURL == "" {
		return
	}
	if here {
		message = "@here " + message
	}
	go notify.Post(Config().Discord.ServerWebhookURL, kind, message, DevMode)
}

// Only send the notification for a user action
func UserNotify(kind, message string, flags ...bool) {
	if Config().Discord.UserWebhookURL == "" {
		return
	}
	if len(flags) > 0 && flags[0] {
		message = "@here " + message
		log.Println(kind, "-", message)
	}
	go notify.Post(Config().Discord.UserWebhookURL, kind, message, DevMode)
}

// Only send the notification for a user action
func APINotify(message string, flags ...bool) {
	kind := string(Config().Game)
	log.Println(kind, "-", message)
	if Config().Discord.APIWebhookURL == "" {
		return
	}
	if len(flags) > 0 && flags[0] {
		message = "@here " + message
	}
	go notify.Post(Config().Discord.APIWebhookURL, kind, message, DevMode)
}

// Read the query parameter, if present set a cookie that will be
// used as default preference, otherwise retrieve the said cookie
func readSetFlag(w http.ResponseWriter, r *http.Request, queryParam, cookieName string) bool {
	val := r.FormValue(queryParam)
	flag, err := strconv.ParseBool(val)
	if err != nil {
		flag, _ = strconv.ParseBool(readCookie(r, cookieName))
		return flag
	}
	setForeverCookie(w, r, cookieName, val)
	return flag
}

// Read a cookie from the request
// sealedContentsPref normalizes the setting that picks which reading a
// product's link opens, defaulting to everything the product can hold - which
// is what the link did before there was a choice.
func sealedContentsPref(value string) string {
	switch value {
	case ContentsFixed, ContentsVariable:
		return value
	}
	return ContentsAll
}

// sealedContentsFilter picks the filter a product's link should use. The
// setting only applies to a product with something on both sides of it: a
// booster box has no fixed list to open, and a plain precon has no variable
// one, so both keep the only reading they have.
func sealedContentsFilter(random, hasDeck bool, pref string) string {
	if random && hasDeck {
		return sealedContentsPref(pref)
	}
	if random {
		return ContentsAll
	}
	return ContentsFixed
}

func readCookie(r *http.Request, cookieName string) string {
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// searchMiscOpts are the reader's miscellaneous search options, from the
// SearchMiscOpts cookie.
type searchMiscOpts []string

// readSearchMiscOpts reads the reader's miscellaneous search options.
func readSearchMiscOpts(r *http.Request) searchMiscOpts {
	return strings.Split(readCookie(r, "SearchMiscOpts"), ",")
}

// has reports whether the reader turned opt on.
func (o searchMiscOpts) has(opt string) bool {
	return slices.Contains(o, opt)
}

// There is no forever in cookies, so pick a really large interval
func setForeverCookie(w http.ResponseWriter, r *http.Request, cookieName, value string) {
	tenYears := time.Now().Add(10 * 365 * 24 * 60 * 60 * time.Second)
	setCookie(w, r, cookieName, value, tenYears)
}

// setCookie sets a first-party cookie on this host at its route path.
func setCookie(w http.ResponseWriter, r *http.Request, cookieName, value string, expires time.Time) {
	cookie := http.Cookie{
		Name:    cookieName,
		Path:    cookiePath(r, cookieName),
		Expires: expires,
		Value:   value,
		// Only mark Secure when the site itself is served over HTTPS,
		// otherwise the cookie would be dropped during local HTTP dev.
		Secure:   isSecureRequest(r),
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, &cookie)
	if cookie.Path != "/" {
		// Remove the old Path=/ copy too. Otherwise both values can be sent
		// together until the user saves the preference again.
		legacy := cookie
		legacy.Path = "/"
		legacy.Expires = time.Unix(1, 0)
		legacy.MaxAge = -1
		http.SetCookie(w, &legacy)
	}
}

// expireCookie removes the reader's cookieName where the request carries
// one, at its route path and at /, where setCookie writes it.
func expireCookie(w http.ResponseWriter, r *http.Request, cookieName string) {
	if readCookie(r, cookieName) == "" {
		return
	}
	setCookie(w, r, cookieName, "", time.Unix(1, 0))
}

// cookieDomain returns the Domain that shares a cookie across the sites of
// one apex: mtgban.com for www.mtgban.com, ban.cards for mtg.ban.cards, and
// none on localhost, where the cookie stays on the host. When the request's
// origin is not a trusted host it returns no domain, so the cookie stays
// host-only there too.
func cookieDomain(r *http.Request) string {
	origin := siteorigin.Of(r)
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		// Untrusted hosts, including httptest's example.com and a platform's
		// raw ingress hostname, may still use host-only cookies. Never widen
		// those cookies to a parent domain derived from an untrusted Host.
		return ""
	}
	return siteorigin.Apex(u.Hostname())
}

// signatureCookie holds the reader's signature, on the parent domain so every
// site reads it. Scripts cannot read it; the page tells them what they need.
const signatureCookie = "BAN_SIG"

// signatureCookieFor is the signature cookie holding value until expires,
// on the parent domain so any site reads it. Every set and clear of the
// signature comes from here, since a browser drops a cookie only when name,
// domain and path all match. Secure always: the sites run over HTTPS, and
// Chrome and Firefox keep a Secure cookie on http://localhost too; Safari
// does not, so a local run there needs https or another browser. Lax lets it
// ride a top-level navigation from a link.
func signatureCookieFor(r *http.Request, value string, expires time.Time) *http.Cookie {
	return &http.Cookie{
		Name:     signatureCookie,
		Value:    value,
		Domain:   cookieDomain(r),
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
}

// clearSignatureCookie drops the signature cookie.
func clearSignatureCookie(w http.ResponseWriter, r *http.Request) {
	cookie := signatureCookieFor(r, "", time.Time{})
	cookie.MaxAge = -1
	http.SetCookie(w, cookie)
}

// sessionCookie holds only the id of a reader's renewal session. Scripts
// cannot read it, so a signature that leaks through a script, a link or a
// log cannot renew itself.
const sessionCookie = "BAN_SESSION"

// sessionCookieFor is the session cookie holding value for maxAge seconds,
// on the parent domain so any site may renew. The set and the clear both
// come from here, since a browser drops a cookie only when name, domain and
// path all match. Secure always: the sites run over HTTPS, and Chrome and
// Firefox keep a Secure cookie on http://localhost too; Safari does not,
// so a local run there needs https or another browser.
func sessionCookieFor(r *http.Request, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     sessionCookie,
		Value:    value,
		Domain:   cookieDomain(r),
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		// Lax, so the cookie rides a top-level navigation from a link
		SameSite: http.SameSiteLaxMode,
	}
}

// setSessionCookie binds the browser to the renewal session sessionID for
// maxAge, which must be at least a second: a shorter one would write a
// cookie the browser keeps only until it closes.
func setSessionCookie(w http.ResponseWriter, r *http.Request, sessionID string, maxAge time.Duration) {
	http.SetCookie(w, sessionCookieFor(r, sessionID, int(maxAge.Seconds())))
}

// clearSessionCookie drops the session cookie.
func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, sessionCookieFor(r, "", -1))
}

// clearLoginCookies drops everything a login set: the session cookie and the
// signature.
func clearLoginCookies(w http.ResponseWriter, r *http.Request) {
	clearSessionCookie(w, r)
	clearSignatureCookie(w, r)
}

// isSecureRequest reports whether the request reached us over HTTPS,
// accounting for a TLS-terminating proxy that sets X-Forwarded-Proto.
func isSecureRequest(r *http.Request) bool {
	if r == nil || !siteorigin.Trusted(siteorigin.Host(r)) {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return siteorigin.FirstForwarded(r.Header.Get("X-Forwarded-Proto")) == "https"
}

// dataReady reports whether the datastore and scrapers are loaded enough to
// serve real answers (the same predicate /healthz uses). Cacheable endpoints
// must not let degraded warmup responses into caches: an empty payload with
// a public max-age poisons every client behind the CDN for its lifetime.
func dataReady(b *matcher.Backend, p *prices) bool {
	return len(b.GetUUIDs()) != 0 && len(p.storeSellers()) != 0 && len(p.vendors) != 0
}

// storeEligible reports whether a store may appear in a price surface under
// the given policy: an explicit allowlist is the entire policy (a sig's own
// store list bypasses blocklists by design), otherwise the store just must
// not be blocklisted. Both the API's store list construction and the search
// default blocklists express this precedence rule.
func storeEligible(shorthand string, allowlist, blocklist []string) bool {
	if allowlist != nil {
		return slices.Contains(allowlist, shorthand)
	}
	return !slices.Contains(blocklist, shorthand)
}

// Retrieve default blocklists according to the signature contents.
// Callers append a reader's own stores, so the config lists are clipped:
// an append into their spare capacity would be seen by every other request.
func getDefaultBlocklists(sig string) ([]string, []string) {
	return blocklistsFromValues(parseSig(sig))
}

// listsStore reports whether a store list names the shorthand, in any case.
func listsStore(stores []string, shorthand string) bool {
	return slices.ContainsFunc(stores, func(store string) bool {
		return strings.EqualFold(store, shorthand)
	})
}

// requestBlocklists is getDefaultBlocklists for the request's verified
// signature.
func requestBlocklists(r *http.Request) ([]string, []string) {
	return getDefaultBlocklists(verifiedSignature(r))
}

// blocklistsFromValues reads the store blocklists off ACL values, as
// sigBlocklists does, plus the stores only the price API serves, blocked
// whatever the values say.
func blocklistsFromValues(v url.Values) ([]string, []string) {
	retail, buylist := sigBlocklists(v)
	retail = append(retail, Config().Stores.APIOnlyStores...)
	buylist = append(buylist, Config().Stores.APIOnlyStores...)
	return retail, buylist
}

// sigBlocklists reads the store blocklists off ACL values: an absent key
// falls back to the config list, NONE clears it.
func sigBlocklists(v url.Values) ([]string, []string) {
	var retail, buylist []string
	opt := v.Get("SearchDisabled")
	switch opt {
	case "":
		retail = slices.Clip(Config().Stores.SearchRetailBlockList)
	case "NONE":
	default:
		retail = strings.Split(opt, ",")
	}
	opt = v.Get("SearchBuylistDisabled")
	switch opt {
	case "":
		buylist = slices.Clip(Config().Stores.SearchBuylistBlockList)
	case "NONE":
	default:
		buylist = strings.Split(opt, ",")
	}
	return retail, buylist
}

// getSearchBlocklists combines the signature/config policy with the
// per-browser store preferences used by search and its price surfaces.
func getSearchBlocklists(r *http.Request, sig string) ([]string, []string, bool) {
	retail, buylist := getDefaultBlocklists(sig)
	defaults := len(retail) + len(buylist)
	retail, buylist = appendSearchListCookies(r, retail, buylist)
	return retail, buylist, sig != "" || len(retail)+len(buylist) > defaults
}

// appendSearchListCookies adds the stores the reader hides from search, in
// SearchSellersList and SearchVendorsList, to each side's blocklist.
func appendSearchListCookies(r *http.Request, retail, buylist []string) ([]string, []string) {
	retail = appendNonEmptyCSV(retail, readCookie(r, "SearchSellersList"))
	buylist = appendNonEmptyCSV(buylist, readCookie(r, "SearchVendorsList"))
	return retail, buylist
}

// gradedBlocklists is the Graded page's: the signature/config policy with
// the reader's SearchGradedSellersList, a list of its own, so hiding a seller of
// slabs from search leaves it on this page.
func gradedBlocklists(r *http.Request, sig string) ([]string, []string) {
	retail, buylist := getDefaultBlocklists(sig)
	retail = appendNonEmptyCSV(retail, readCookie(r, "SearchGradedSellersList"))
	return retail, buylist
}

func appendNonEmptyCSV(dst []string, value string) []string {
	for _, item := range strings.Split(value, ",") {
		if item != "" {
			dst = append(dst, item)
		}
	}
	return dst
}

// Return a random uuid from the pool of singles or sealed uuids
func randomUUID(b *matcher.Backend, sealed bool) string {
	uuids := b.GetUUIDs()
	if sealed {
		uuids = b.GetSealedUUIDs()
	}
	if len(uuids) == 0 {
		return ""
	}
	index := rand.Intn(len(uuids))
	return uuids[index]
}

// randomGradedUUID is a card a graded store lists, none of them in blocked,
// each card as likely as any other; empty with none.
func randomGradedUUID(p *prices, blocked []string) string {
	seen := map[string]bool{}
	var uuids []string
	for _, seller := range p.storeSellers() {
		info := seller.Info()
		if !info.GradedMode || slices.Contains(blocked, info.Shorthand) {
			continue
		}
		for cardID := range seller.Inventory() {
			if !seen[cardID] {
				seen[cardID] = true
				uuids = append(uuids, cardID)
			}
		}
	}
	if len(uuids) == 0 {
		return ""
	}
	return uuids[rand.Intn(len(uuids))]
}

type Pagination struct {
	TotalIndex   int
	CurrentIndex int
	PrevIndex    int
	NextIndex    int
	// PageSize is the size the page links name (ps), zero where a page
	// reads its links at its default size.
	PageSize int
}

// Divide results in sub pages
// slice - input results
// pageIndex - the current page being viewed
// maxResults - how many items can be present in a single page
// maxTotalResults - how many items can be present in all results
func Paginate[T any](slice []T, pageIndex, maxResults, maxTotalResults int) ([]T, Pagination) {
	var page Pagination

	if len(slice) == 0 {
		return slice, page
	}

	page.TotalIndex = (len(slice) + maxResults - 1) / maxResults
	page.TotalIndex = min(page.TotalIndex, (maxTotalResults+maxResults-1)/maxResults)

	// Make sure there is at least one page
	if page.TotalIndex < 1 {
		page.TotalIndex = 1
	}

	// Validate the requested input page
	if pageIndex <= 1 {
		pageIndex = 1
	} else if pageIndex > page.TotalIndex {
		pageIndex = page.TotalIndex
	}

	// Assign the current page index to enable pagination
	page.CurrentIndex = pageIndex

	// Initialize previous and next pagination links
	if page.CurrentIndex > 1 {
		page.PrevIndex = page.CurrentIndex - 1
	}
	if page.CurrentIndex < page.TotalIndex {
		page.NextIndex = page.CurrentIndex + 1
	}

	// Chop results where needed
	head := maxResults * (pageIndex - 1)
	if head > len(slice) {
		head = len(slice)
	}
	tail := maxResults * pageIndex
	if tail > len(slice) {
		tail = len(slice)
	}

	return slice[head:tail], page
}

// tcgMarketPriceIn probes an already-resolved TCGMarket inventory, so
// per-row loops resolve the seller once instead of per card.
func tcgMarketPriceIn(inv mtgban.InventoryRecord, cardID string) float64 {
	entries, found := inv[cardID]
	if !found {
		return 0
	}
	return entries[0].Price
}

// getGoodBuylistPrice returns the "good" buylist threshold for a card — Card
// Kingdom's latest 90-day P90 buylist price (goodP90) — or 0 when unavailable.
// A buylist offer at or above this is worth flagging to the user.
func getGoodBuylistPrice(cardID string) float64 {
	entries, found := GetInfos()["goodP90"][cardID]
	if !found || len(entries) == 0 {
		return 0
	}
	return entries[0].Price
}

// getHighestBuylistPrice returns Card Kingdom's peak buylist price for a card
// over the last 90 days (the "highest" metric), or 0 when unavailable.
func getHighestBuylistPrice(cardID string) float64 {
	entries, found := GetInfos()["highest"][cardID]
	if !found || len(entries) == 0 {
		return 0
	}
	return entries[0].Price
}

// Retrieve the IQR of the simulation using TCGplayer Low as base
func getTCGSimulationIQR(p *prices, productID string) float64 {
	inv, err := p.sellerInventory("TCGLowSim")
	if err != nil {
		return 0
	}
	entries, found := inv[productID]
	if !found {
		return 0
	}
	return entries[0].ExtraValues["iqr"]
}

// sortKeysByScraperName returns a new slice of shorthand keys sorted alphabetically
// by their listed name (case-insensitive). Stable for equal names.
func sortKeysByScraperName(p *prices, keys []string) []string {
	out := make([]string, len(keys))
	copy(out, keys)
	sort.SliceStable(out, func(i, j int) bool {
		return strings.ToLower(p.listedName(out[i])) < strings.ToLower(p.listedName(out[j]))
	})
	return out
}

// invalidDirect flags a TCG Direct price over twice TCG Market's, market 0
// for none. Anything under $1 passes, since Direct's minimum is $0.40.
func invalidDirect(price, market float64) bool {
	return price >= 1 && price > market*2
}

// directPriceWarning is the tooltip of a price invalidDirect flags: why it
// looks off, then the price beside TCG Market's, market 0 for none.
func directPriceWarning(d currency.Display, price, market float64) string {
	verdict, marketCell := "**Price looks off**: over twice TCG Market.", d.Format(market)
	if market <= 0 {
		verdict, marketCell = "**Price looks off**: TCG Market has no price for it.", "none"
	}
	return verdict + "\n|This price|" + d.Format(price) + "\n|TCG Market|" + marketCell
}

// invalidDirectIn is invalidDirect over an already-resolved TCGMarket
// inventory; a nil inventory reads as no market price.
func invalidDirectIn(inv mtgban.InventoryRecord, id string, price float64) bool {
	return invalidDirect(price, tcgMarketPriceIn(inv, id))
}

// keyruneClass turns a set's keyrune code into the class the font wants, and
// gives nothing at all to a game whose sets carry no keyrune.
func keyruneClass(code string) string {
	if code == "" {
		return ""
	}
	return "ss-" + strings.ToLower(code)
}

// formatExpectedCount spells an average count of copies with the decimals it
// needs and no more: a card one slot in five carries is 0.2, one two slots
// each carry is 2. Never a percentage - the same card counted from more than
// one slot can pass 1, past what a chance could mean.
func formatExpectedCount(count float64) string {
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", count), "0"), ".")
}

// formDecimal is a number as a form field sends it. A comma with one or two
// digits after it is a decimal point, the only separator a phone's decimal
// keypad has in some regions; commas before groups of three are dropped.
func formDecimal(s string) string {
	s = strings.TrimSpace(s)
	whole, frac, found := strings.Cut(s, ",")
	if !found {
		return s
	}
	if (len(frac) == 1 || len(frac) == 2) && !strings.ContainsAny(frac, ",.") {
		return whole + "." + frac
	}
	integer, decimals, _ := strings.Cut(s, ".")
	if strings.Contains(decimals, ",") {
		return s
	}
	for _, group := range strings.Split(integer, ",")[1:] {
		if len(group) != 3 {
			return s
		}
	}
	return strings.ReplaceAll(s, ",", "")
}
