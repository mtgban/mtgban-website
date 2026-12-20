package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bwmarrin/discordgo"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/go-mtgban/matcher/magic"
	"github.com/mtgban/go-mtgban/starcitygames"
	"github.com/mtgban/go-mtgban/tcgplayer"
	"github.com/mtgban/mtgban-website/internal/embed"
)

var poweredByFooter = discordgo.MessageEmbedFooter{
	IconURL: "https://www.mtgban.com/img/logo/ban-round.png",
	Text:    "Powered by mtgban.com",
}

// Scryfall-compatible mode
var squareBracketsRE = regexp.MustCompile(`\[\[.*?\]\]?`)

// Pricefall-only mode
var curlyBracketsRE = regexp.MustCompile(`\{\{.*?\}\}?`)

const (
	// Timeout before giving up on a last sold price request
	LastSoldTimeout = 30

	defaultDiscordGuildID        = "637563728711385091"
	defaultDiscordDevChannelID   = "769323295526748160"
	defaultDiscordRecapChannelID = "798588735259279453"
	defaultDiscordChatChannelID  = "736007847560609794"
)

var dg *discordgo.Session

func (c *DiscordConfig) applyDefaults() {
	if c.GuildID == "" {
		c.GuildID = defaultDiscordGuildID
	}
	if c.DevelopmentChannelID == "" {
		c.DevelopmentChannelID = defaultDiscordDevChannelID
	}
	if c.RecapChannelID == "" {
		c.RecapChannelID = defaultDiscordRecapChannelID
	}
	if c.ChatChannelID == "" {
		c.ChatChannelID = defaultDiscordChatChannelID
	}
}

func discordGuildID() string {
	if Config().Discord.GuildID != "" {
		return Config().Discord.GuildID
	}
	return defaultDiscordGuildID
}

func (s *site) setupDiscord() error {
	var err error

	if Config().Discord.BotToken == "" {
		return errors.New("no discord token")
	}

	// Create a new Discord session using the provided bot token.
	dg, err = discordgo.New("Bot " + Config().Discord.BotToken)
	if err != nil {
		return err
	}

	// Register the guildCreate func as a callback for GuildCreat events
	dg.AddHandler(guildCreate)

	// Register the messageCreate func as a callback for MessageCreate events.
	dg.AddHandler(s.messageCreate)

	// The changelog reads message content, embeds, and attachments through the
	// Discord API, so request the corresponding privileged intent as well.
	dg.Identify.Intents = discordgo.MakeIntent(
		discordgo.IntentsGuilds | discordgo.IntentsGuildMessages | discordgo.IntentsMessageContent,
	)

	// Open a websocket connection to Discord and begin listening.
	err = dg.Open()
	if err != nil {
		return err
	}

	return nil
}

// Cleanly close down the Discord session.
func cleanupDiscord() {
	if Config().Discord.BotToken == "" {
		return
	}
	log.Println("Closing connection with Discord")
	dg.Close()
}

// This function will be called every time the bot joins a discord server,
// and on every connect for each server it is already in.
func guildCreate(s *discordgo.Session, gc *discordgo.GuildCreate) {
	// discordgo runs each handler on a bare goroutine, where a panic would
	// end the process; recovered, it costs only this event.
	defer recoverJob("discord guildCreate")

	// Set a "is playing" status
	s.UpdateGameStatus(0, "http://mtgban.com")

	if !joinedRecently(gc.Guild, time.Now()) {
		// An install made while the bot was offline only shows up here.
		log.Printf("discord: connected to %s (%s), joined %s", gc.Guild.Name, gc.Guild.ID, gc.Guild.JoinedAt.Format(time.DateOnly))
		return
	}
	msg := fmt.Sprintf("New bot install at %s (%s)", gc.Guild.Name, gc.Guild.ID)
	UserNotify("bot", msg, true)
	observeJob("discord", "", "discord.guild_join", "")
}

// joinedRecently reports whether the bot joined the guild just now, rather
// than being told again about a guild it joined before this connect.
func joinedRecently(guild *discordgo.Guild, now time.Time) bool {
	return now.Sub(guild.JoinedAt) < time.Minute
}

var filteredEditions = []string{
	"30A",
	"4BB",
	"CHRJPN",
	"DPA",
	"DRKITA",
	"FBB",
	"LEGITA",
	"O90P",
	"OC13",
	"OC14",
	"OC15",
	"OC16",
	"OC17",
	"OC18",
	"OC19",
	"OC20",
	"OCM1",
	"OCMD",
	"PDP10",
	"PDP12",
	"PDP13",
	"PDP14",
	"PDP15",
	"PDTP",
	"PS14",
	"PS15",
	"PS16",
	"PS17",
	"PS18",
	"PS19",
	"PSDC",
	"PTC",
	"RIN",
	"SUM",
	"WC00",
	"WC01",
	"WC02",
	"WC03",
	"WC04",
	"WC97",
	"WC98",
	"WC99",
}

func parseMessage(ds *datastore, p *prices, content string, sealed bool) (*EmbedSearchResult, string) {
	// Clean up query, no blocklist because we only need keys. Without the
	// numbers snapshot: a bare number would leave no name for the check
	// below, where as an id it embeds its product.
	config := parseSearchOptionsNG(ds.backend, p, content, nil, nil, nil)
	query := config.CleanQuery

	// Enable sealed mode
	if sealed {
		config.SearchMode = "sealed"
	}

	// Prevent useless invocations
	if len(query) < 3 && query != "Ow" && query != "X" {
		return &EmbedSearchResult{Invalid: true}, ""
	}

	var editionSearched string
	// Filter out any undersirable sets, unless explicitly requested
	filterGoldOut := !sealed
	for _, filter := range config.CardFilters {
		if filter.Name == "edition" {
			filterGoldOut = false
			editionSearched = filter.Values[0]
			break
		}
	}
	if filterGoldOut {
		config.CardFilters = append(config.CardFilters, FilterElem{
			Name:   "edition",
			Negate: true,
			Values: filteredEditions,
		})
	}

	uuids, err := searchAndFilter(ds, p, config)
	if err != nil {
		// Not found again, let's provide a meaningful error
		if editionSearched != "" {
			set, err := ds.backend.GetSet(editionSearched)
			if err != nil {
				return nil, fmt.Sprintf("No edition found for \"%s\"", editionSearched)
			}
			msg := fmt.Sprintf("No card found named \"%s\" in %s", query, set.Name)
			printings, err := ds.backend.Printings4Card(query)
			if err == nil {
				msg = fmt.Sprintf("%s\n\"%s\" is printed in %s.", msg, query, embed.PrintingsLine(printings))
			}
			return nil, msg
		}

		// Do a quick retry to look through sealed
		if !sealed {
			return parseMessage(ds, p, content, true)
		}
		return nil, fmt.Sprintf("No card found for \"%s\"", query)
	}

	if len(uuids) == 0 {
		return nil, fmt.Sprintf("No results found for \"%s\"", query)
	}

	// Keep the first (most recent) result
	sortData := resolveSortingData(ds.backend, uuids)
	sort.Slice(uuids, func(i, j int) bool {
		return cmpSets(sortData[uuids[i]], sortData[uuids[j]])
	})
	cardID := uuids[0]

	return &EmbedSearchResult{
		CardID:          cardID,
		EditionSearched: editionSearched,
	}, ""
}

const (
	emoteShurg = "o͡͡͡╮༼ • ʖ̯ • ༽╭o͡͡͡"
	emoteSad   = "┏༼ ◉ ╭╮ ◉༽┓"
	emoteSleep = "(-, – )…zzzZZZ"
	emoteHappy = "ᕕ( ՞ ᗜ ՞ )ᕗ"
)

type AffiliateConfig struct {
	// The text upon which the URL is detected
	Trigger string

	// Skip the identified URL if it contains any of the text
	Skip []string

	// Name of the store (displayed in the title)
	Name string

	// Key to access the affiliate codes map
	Handle string

	// List of query parameters to be set to the same config value
	DefaultFields []string

	// Any custom query parameters to be set with the associated value
	CustomFields map[string]string

	// Answer only once the store's affiliate code is set, for a store whose
	// reply is its tagged link alone: untagged, it earns nothing.
	NeedsCode bool

	// Function to build the displayed title
	TitleFunc func(*url.URL) string

	// Function to build the complete URL
	URLFunc func(*url.URL) *url.URL

	// Function to name the printing the link points at, for the stores whose
	// URLs carry an identifier that names one. It is what lets the bot offer
	// the card on this site beside the store's own link, so it answers with
	// nothing rather than with a guess: a link to the wrong card is worse
	// than no link at all.
	CardFunc func(*matcher.Backend, *url.URL) *matcher.CardObject
}

// unknownTitle is the title a store's link carries where the printing behind
// it cannot be named. It is the whole title for a store whose URLs say
// nothing (Amazon), and the fallback for one whose URLs usually do.
func unknownTitle(*url.URL) string {
	return "Your search"
}

// storeLinkDescription is the body of the bot's reply to a store link: the
// line it has always carried, and - only where the store's URL named a
// printing - a second one offering that printing here. Every other address
// on this site would be a search for whatever the URL happened to spell,
// which is not what the reader clicked.
func storeLinkDescription(co *matcher.CardObject, guildID string) string {
	description := "Support **BAN** by using this link"
	if co == nil {
		return description
	}

	subject := "card"
	if co.Sealed {
		subject = "product"
	}
	return description + fmt.Sprintf("\n[Check the %s on our website too](%s)", subject, banSearchLink(co, guildID))
}

// banSearchLink is this site's address for a printing, as the bot hands it to
// a reader: the page that answers for its kind, the printing's own uuid as
// the query, and the tags that attribute the visit to the bot and to the
// server the message was posted in.
func banSearchLink(co *matcher.CardObject, guildID string) string {
	searchEndpoint := "search"
	if co.Sealed {
		searchEndpoint = "sealed"
	}
	return "https://www.mtgban.com/" + searchEndpoint + "?q=" + co.UUID + "&utm_source=banbot&utm_affiliate=" + guildID
}

// printingTitle names a printing the way the bot announces a link: the card,
// the set it is in, the number it is filed under, and a mark for a finish
// that is not the plain one.
func printingTitle(co *matcher.CardObject) string {
	title := fmt.Sprintf("%s [%s]", co.Name, co.SetCode)
	if co.Number != "" {
		title += " #" + co.Number
	}
	if co.Sealed {
		title += " 📦"
	} else if co.Etched {
		title += " 💫"
	} else if co.Foil {
		title += " ✨"
	}
	return title
}

// manapoolCard names the printing a Mana Pool card link points at.
//
// The path is /card/<set>/<number>/<tail>, and the tail is the card's name
// only in the links the price feed publishes - all 546k of its records spell
// it that way, which is why reading the last segment ever looked right. The
// site's own links put an internal id there instead, and
// /card/ltr/744z/3ca3376d-5850-4614-88ce-3081d4cbddcf - Sauron, the Dark Lord
// - came out as "3Ca3376D 5850 4614 88Ce 3081D4Cbddcf". The set and the
// number are in both shapes and name the printing between them, so the card
// is found from those and the tail is not read at all.
//
// Taking the first printing a set files under the number is safe because the
// two name one card: of the 106,229 pairs this datastore files, none is
// answered by two. Other games do file a number under two names - see
// openingName in redirect.go - but the bot reads links for Magic only, which
// checkForLinks gates on.
//
// The finish is not in the path at all; Mana Pool spells it in the query, as
// finish=nonfoil, foil or etched. A link that names one is answered with that
// sibling or with nothing, never with the finish the set files first: the
// reader was looking at a price for one of them.
//
// A link that names none is still answered, because most of them do not: the
// page's own canonical address is the bare /card/<set>/<number>/<tail>, and
// the query form is what a deep link to one finish's listing carries. Mana
// Pool also serves a /card/<slug> shape for a card across every set, which
// names no printing at all and so is answered with nothing.
func manapoolCard(b *matcher.Backend, u *url.URL) *matcher.CardObject {
	fields := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(fields) < 3 {
		return nil
	}

	cards := printingsAt(b, fields[1], fields[2])
	if len(cards) == 0 {
		cards = manapoolSheet(b, fields[1], fields[2], u.Query().Get("finish") == "foil")
	}
	for _, card := range cards {
		co, err := b.GetUUID(card.UUID)
		if err != nil {
			continue
		}

		finish := u.Query().Get("finish")
		if finish == "" {
			return co
		}
		sibling, err := b.MatchIDFinish(co.UUID, finish)
		if err != nil {
			return nil
		}
		co, err = b.GetUUID(sibling)
		if err != nil {
			return nil
		}
		return co
	}
	return nil
}

// manapoolSheet names the two-sided token sheet a dashed number points at:
// tm21/10-14 is Beast // Construct, whose faces the set numbers 10 and 14.
// A face's own number can hold a dash, so each one is tried as the join.
// In foil it is the sheet's one foil treatment where its foil is sold only as
// one, and nothing where there are two, as the Mana Pool scraper reads it.
func manapoolSheet(b *matcher.Backend, set, number string, foil bool) []matcher.Card {
	for i := range number {
		if number[i] != '-' {
			continue
		}
		facesA := printingsAt(b, set, number[:i])
		facesB := printingsAt(b, set, number[i+1:])
		if len(facesA) == 0 || len(facesB) == 0 {
			continue
		}
		id := magic.MatchTokenPairingByUUIDs(b, facesA[0].UUID, facesB[0].UUID, false)
		uuid, err := b.MatchID(id)
		if err != nil {
			continue
		}
		co, err := b.GetUUID(uuid)
		if err != nil {
			continue
		}
		treated := co.Identifiers["tokenPairFoilTreatments"]
		if foil && strings.Contains(treated, ",") {
			return nil
		}
		if foil && treated != "" {
			co, err = b.GetUUID(treated)
			if err != nil {
				return nil
			}
		}
		return []matcher.Card{co.Card}
	}
	return nil
}

// tcgplayerCard names the printing a TCGplayer product link points at.
//
// The product id is the first whole number in the path, and it is an id the
// matcher already indexes, so the printing it names is looked up rather than
// guessed from the slug beside it.
//
// The finish comes from which of the printing's two product ids this one is,
// not from the URL: TCGplayer sells an etched card as a product of its own
// but still labels its Printing "Foil", so asking for the foil sibling of an
// etched id lands on the plain foil wherever one exists. Measured over this
// datastore's 1,219 etched ids: 333 answer a non-etched printing when the
// finish is read off the URL, and 1 when it is read off the id - that one
// being a printing the datastore holds no etched sibling for at all.
func tcgplayerCard(b *matcher.Backend, u *url.URL) *matcher.CardObject {
	var id string
	for _, id = range strings.Split(u.Path, "/") {
		_, err := strconv.Atoi(id)
		if err == nil {
			break
		}
	}

	// A printing files its plain and its etched product under one id space,
	// so the id is etched exactly when it is the one filed as etched.
	base, err := b.GetUUID(b.ConvertID(matcher.IDSpaceTCGplayer, id))
	etched := err == nil && base.Identifiers["tcgplayerEtchedProductId"] == id

	cardID, err := b.MatchID(id, u.Query().Get("Printing") == "Foil", etched)
	if err != nil {
		return nil
	}
	co, err := b.GetUUID(cardID)
	if err != nil {
		return nil
	}
	return co
}

var AffiliateStores = []AffiliateConfig{
	{
		Trigger:       "cardkingdom.com/mtg",
		Name:          "Card Kingdom",
		Handle:        "CK",
		DefaultFields: []string{"partner", "utm_source", "utm_campaign"},
		CustomFields: map[string]string{
			"utm_medium": "affiliate",
		},
	},
	{
		Trigger:       "cardkingdom.com/purchasing",
		Name:          "Card Kingdom",
		Handle:        "CK",
		DefaultFields: []string{"partner", "utm_source", "utm_campaign"},
		CustomFields: map[string]string{
			"utm_medium": "affiliate",
		},
		TitleFunc: func(u *url.URL) string {
			title := "Your search"
			name := u.Query().Get("filter[name]")
			cleanName, err := url.QueryUnescape(name)
			if err != nil {
				return title
			}
			return matcher.Title(cleanName)
		},
	},
	{
		Trigger:       "coolstuffinc.com/p",
		Name:          "Cool Stuff Inc",
		Handle:        "CSI",
		DefaultFields: []string{"utm_referrer"},
		TitleFunc: func(u *url.URL) string {
			base, _ := url.QueryUnescape(path.Base(u.Path))
			return matcher.Title(base)
		},
	},
	{
		Trigger: "tcgplayer.com/product",
		Skip: []string{
			"seller", "help", "infinite", "@", "admin", "categories",
		},
		Name: "TCGplayer",
		URLFunc: func(u *url.URL) *url.URL {
			// Work around wrong tcgplayer defaults
			v := u.Query()
			if v.Get("Language") == "" {
				v.Set("Language", "all")
			}
			u.RawQuery = v.Encode()

			link := u.String()
			u, _ = u.Parse(fmt.Sprintf(tcgplayer.PartnerProductURL, Affiliates().Codes["TCG"]))
			v = url.Values{}
			v.Set("u", link)
			u.RawQuery = v.Encode()
			return u
		},
		TitleFunc: unknownTitle,
		CardFunc:  tcgplayerCard,
	},
	{
		Trigger: "starcitygames.com/",
		Skip:    []string{"sellyourcards", "articles", "goto", "scgcon"},
		Name:    "Star City Games",
		URLFunc: func(u *url.URL) *url.URL {
			link := u.String()
			u, _ = u.Parse(fmt.Sprintf(starcitygames.PartnerProductURL, Affiliates().Codes["SCG"]))
			v := url.Values{}
			v.Set("u", link)
			u.RawQuery = v.Encode()
			return u
		},
		TitleFunc: func(u *url.URL) string {
			urlpath := strings.ToLower(u.Path)
			if strings.Contains(urlpath, "-sgl-") {
				index := strings.Index(urlpath, "-sgl-")
				return matcher.Title(strings.Replace(urlpath[1:index], "-", " ", -1))
			}
			return "Your search"
		},
	},
	{
		Trigger:       "manapool.com/card",
		Name:          "Manapool",
		Handle:        "MP",
		DefaultFields: []string{"ref"},
		TitleFunc:     unknownTitle,
		CardFunc:      manapoolCard,
	},
	{
		Trigger:       "manapool.com/sealed",
		Name:          "Manapool",
		Handle:        "MP",
		DefaultFields: []string{"ref"},
		TitleFunc: func(u *url.URL) string {
			base := path.Base(u.Path)
			title := matcher.Title(strings.Replace(base, "-", " ", -1))
			urlpath := strings.TrimSuffix(u.Path, "/"+base)
			title += " from " + strings.ToUpper(path.Base(urlpath))
			return title
		},
	},
	{
		Trigger:       "https://www.cardtrader.com/",
		Name:          "CardTrader",
		Handle:        "CT",
		DefaultFields: []string{"share_code"},
	},
	{
		Trigger:       "amazon.com/",
		Skip:          []string{"images-amazon.com/images"},
		Name:          "Amazon",
		Handle:        "AMZN",
		DefaultFields: []string{"tag"},
		TitleFunc:     unknownTitle,
	},
	{
		Trigger:       "/a.co/",
		Name:          "Amazon",
		Handle:        "AMZN",
		DefaultFields: []string{"tag"},
		TitleFunc:     unknownTitle,
	},
	{
		Trigger:   "ebay.com/",
		Name:      "eBay",
		Handle:    "EBAY",
		NeedsCode: true,
		// An item link keeps only its variation: the rest is eBay's tracking
		// and, on a shared link, the sharer's own ids.
		URLFunc: func(u *url.URL) *url.URL {
			if strings.HasPrefix(u.Path, "/itm/") {
				v := url.Values{}
				variation := u.Query().Get("var")
				if variation != "" {
					v.Set("var", variation)
				}
				u.RawQuery = v.Encode()
			}
			return u
		},
		// The eBay Partner Network's click on ebay.com, as eBay's
		// tracking-link reference spells it.
		DefaultFields: []string{"campid"},
		CustomFields: map[string]string{
			"mkevt":  "1",
			"mkcid":  "1",
			"mkrid":  "711-53200-19255-0",
			"toolid": "10001",
		},
		TitleFunc: func(u *url.URL) string {
			if strings.HasPrefix(u.Path, "/itm/") {
				return "Your listing"
			}
			return unknownTitle(u)
		},
	},
}

// onStore reports whether u is a link on the store trigger names: the store's
// own host, and the trigger's path. The trigger turning up anywhere else - in a
// query, in another site's path - does not make a link the store's.
func onStore(u *url.URL, trigger string) bool {
	if u.Scheme != "https" && u.Scheme != "http" {
		return false
	}
	domain, prefix, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(trigger, "https://"), "/"), "/")
	domain = strings.ToLower(strings.TrimPrefix(domain, "www."))
	host := strings.ToLower(u.Hostname())
	if host != domain && !strings.HasSuffix(host, "."+domain) {
		return false
	}
	return strings.HasPrefix(strings.TrimPrefix(u.Path, "/"), prefix)
}

// checkForLinks answers a message carrying a well-known store's link with the
// reply the bot posts for it, and with nil where the message carries none.
// Nil is the whole of "nothing to say": a message naming no store, a store
// this guild or this game does not answer for, and a link that parsed into
// nothing all end the same way, and there is nothing a caller could do
// differently about any of them.
func checkForLinks(b *matcher.Backend, mGuildID, mContent string) *discordgo.MessageEmbed {
	reply, _ := matchStoreLink(b, mGuildID, mContent)
	return reply
}

// matchStoreLink is checkForLinks, also naming the store the reply is for.
func matchStoreLink(b *matcher.Backend, mGuildID, mContent string) (*discordgo.MessageEmbed, string) {
	// Only for the main discord and only for the main game
	if mGuildID != discordGuildID() || b.Game != DefaultGame {
		return nil, ""
	}

	for _, store := range AffiliateStores {
		if !strings.Contains(mContent, store.Trigger) {
			continue
		}
		if store.NeedsCode && Affiliates().Codes[store.Handle] == "" {
			continue
		}
		shouldSkip := false
		for _, skip := range store.Skip {
			if strings.Contains(mContent, skip) {
				shouldSkip = true
				break
			}
		}
		for _, skip := range store.DefaultFields {
			// Check for query params only
			if strings.Contains(mContent, "?"+skip+"=") || strings.Contains(mContent, "&"+skip+"=") {
				shouldSkip = true
				break
			}
		}
		if shouldSkip {
			continue
		}

		// Iterate over each segment of the message and look for known links
		fields := strings.Fields(mContent)
		for _, field := range fields {
			if !strings.Contains(field, store.Trigger) {
				continue
			}
			u, err := url.Parse(field)
			if err != nil || !onStore(u, store.Trigger) {
				continue
			}

			// Name the printing the link points at, where the store's URL
			// carries enough to. This reads the posted URL, so it has to
			// happen before URLFunc folds it into a partner redirect.
			var co *matcher.CardObject
			if store.CardFunc != nil {
				co = store.CardFunc(b, u)
			}

			// Extract a sensible link title
			title := matcher.Title(strings.Replace(path.Base(u.Path), "-", " ", -1))
			switch {
			case co != nil:
				title = printingTitle(co)
			case store.TitleFunc != nil:
				title = store.TitleFunc(u)
			}
			title += " at " + store.Name

			// Add a tag for ease of debugging
			if DevMode {
				title = "[DEV] " + title
			}

			// Tweak base URL if necessary
			if store.URLFunc != nil {
				u = store.URLFunc(u)
			}

			// Add the BAN affiliation
			v := u.Query()
			for _, value := range store.DefaultFields {
				v.Set(value, Affiliates().Codes[store.Handle])
			}
			for storeField, value := range store.CustomFields {
				v.Set(storeField, value)
			}
			u.RawQuery = v.Encode()

			return &discordgo.MessageEmbed{
				Title:       title,
				URL:         u.String(),
				Description: storeLinkDescription(co, mGuildID),
			}, store.Name
		}
	}
	return nil, ""
}

// discordStore is the registry value of an AffiliateStores name, else "".
func discordStore(name string) string {
	switch name {
	case "Card Kingdom":
		return "ck"
	case "Cool Stuff Inc":
		return "csi"
	case "TCGplayer":
		return "tcg"
	case "Star City Games":
		return "scg"
	case "Manapool":
		return "mp"
	case "CardTrader":
		return "ct"
	case "Amazon":
		return "amzn"
	case "eBay":
		return "ebay"
	}
	return ""
}

// discordForm names the form of a message the bot acts on, in the order
// messageCreate tests them, or "" for one it does not.
func discordForm(content string, bracketChannel bool) string {
	switch {
	case strings.HasPrefix(content, "!"):
		return "card"
	case strings.HasPrefix(content, "?"):
		return "sealed"
	case strings.HasPrefix(content, "$$"):
		return "last_sold"
	case bracketChannel && strings.Contains(content, "[["):
		return "brackets"
	case strings.Contains(content, "{{"):
		return "pricefall"
	case strings.Contains(content, "gatherer.wizards.com"):
		return "gatherer_link"
	}
	return ""
}

// This function will be called (due to AddHandler above) every time a new
// message is created on any channel that the authenticated bot has access to.
func (s *site) messageCreate(session *discordgo.Session, m *discordgo.MessageCreate) {
	// Recovered as guildCreate is. The scans the search below fans out to
	// recover their own panics, each costing only its side of the reply.
	defer recoverJob("discord messageCreate")

	ds := s.datastore()
	p := s.prices()
	b := ds.backend
	// Ignore requests if starting up
	if len(p.storeSellers()) == 0 || len(p.vendors) == 0 {
		return
	}

	// Ignore all messages created by a bot
	if m.Author.Bot {
		return
	}

	// Ignore too short messages
	if len(m.Content) < 2 {
		return
	}

	// Ingore messages not coming from the test channel when running in dev
	if DevMode && m.ChannelID != Config().Discord.DevelopmentChannelID {
		return
	}

	// The changelog page publishes that channel: any reply there would go
	// out beside the announcement it answered
	if inChangelogChannel(session, m.ChannelID) {
		return
	}

	// Parse message, look for bot command
	form := discordForm(m.Content, m.ChannelID == Config().Discord.DevelopmentChannelID || m.ChannelID == Config().Discord.RecapChannelID || m.ChannelID == Config().Discord.ChatChannelID)
	switch form {
	case "card":
		observeJob("discord", "", "discord.message", "card")
	case "sealed":
		observeJob("discord", "", "discord.message", "sealed")
	case "last_sold":
		observeJob("discord", "", "discord.message", "last_sold")
	case "brackets":
		observeJob("discord", "", "discord.message", "brackets")
	case "pricefall":
		observeJob("discord", "", "discord.message", "pricefall")
	case "gatherer_link":
		observeJob("discord", "", "discord.message", "gatherer_link")
	}
	if !strings.HasPrefix(m.Content, "!") &&
		!strings.HasPrefix(m.Content, "?") &&
		!strings.HasPrefix(m.Content, "$$") {
		switch form {
		// Check if selected channels can replace scryfall searches
		case "brackets":
			fields := squareBracketsRE.FindAllString(m.Content, -1)
			for _, field := range fields {
				m.Content = "!" + strings.Trim(field, "[]")
				s.discordLookup(session, m, ds, p)
			}
		// Check if the message uses the Pricefall syntax
		case "pricefall":
			fields := curlyBracketsRE.FindAllString(m.Content, -1)
			for _, field := range fields {
				m.Content = "!" + strings.Trim(field, "{}")
				s.discordLookup(session, m, ds, p)
			}
		// Check if we can intercept Gatherer requests
		case "gatherer_link":
			fields := strings.Fields(m.Content)
			for _, field := range fields {
				if !strings.Contains(field, "gatherer.wizards.com") {
					continue
				}
				u, err := url.Parse(field)
				if err != nil {
					continue
				}
				mid := u.Query().Get("multiverseid")
				uuids := b.GetUUIDs()
				for _, uuid := range uuids {
					co, _ := b.GetUUID(uuid)
					if co.Identifiers["multiverseId"] == mid {
						m.Content = fmt.Sprintf("!%s|%s|%s", co.Name, co.SetCode, co.Number)
						s.discordLookup(session, m, ds, p)
						return
					}
				}
			}
		// Check if the message contains potential links
		default:
			reply, store := matchStoreLink(b, m.GuildID, m.Content)
			if reply == nil {
				break
			}

			// Spam time!
			_, err := session.ChannelMessageSendEmbed(m.ChannelID, reply)
			if err != nil {
				log.Println(err)
				break
			}
			observeJob("discord", "", "discord.store_link", discordStore(store))
		}
		return
	}

	s.discordCommand(session, m, ds, p)
}

// discordLookup is one lookup of a message, recovered alone so the next still answers.
func (s *site) discordLookup(session *discordgo.Session, m *discordgo.MessageCreate, ds *datastore, p *prices) {
	defer recoverJob("discord messageCreate")
	s.discordCommand(session, m, ds, p)
}

// discordCommand answers a prefixed lookup: a card, a sealed product or last sold.
func (s *site) discordCommand(session *discordgo.Session, m *discordgo.MessageCreate, ds *datastore, p *prices) {
	if len(m.Content) < 2 {
		return
	}
	b := ds.backend

	allBls := strings.HasPrefix(m.Content, "!") || strings.HasPrefix(m.Content, "?")
	sealed := strings.HasPrefix(m.Content, "?")
	lastSold := strings.HasPrefix(m.Content, "$$")

	// Strip away beginning character
	content := strings.TrimPrefix(m.Content, "!")
	content = strings.TrimPrefix(content, "?")
	content = strings.TrimPrefix(content, "$$")

	// Search a single card match
	searchRes, errMsg := parseMessage(ds, p, content, sealed)
	if errMsg != "" {
		if DevMode {
			errMsg = "[DEV] " + errMsg
			session.ChannelMessageSendEmbed(m.ChannelID, &discordgo.MessageEmbed{
				Description: errMsg,
			})
		}
		return
	}
	if searchRes.Invalid {
		return
	}

	co, err := b.GetUUID(searchRes.CardID)
	if err != nil {
		return
	}

	var ogFields []EmbedField
	var channel chan *discordgo.MessageEmbed

	if allBls {
		// Read per message, so a config reload reaches the bot, and clipped,
		// so the bot's own additions never land in the config's slices.
		blocklistRetail := Config().siteRetailBlockList()
		blocklistBuylist := append(Config().siteBuylistBlockList(), "ABUCredit", "ABUCreditSealed", "CKBLLast")
		config := parseSearchOptionsNG(b, p, searchRes.CardID, blocklistRetail, blocklistBuylist, nil)

		// Keep the bot to stores a reader can actually buy from. That is a
		// reason to drop a foreign shop and not a reason to drop a foreign
		// price reference, so the index scrapers are exempt — Cardmarket's are
		// the ones flagged EU, and without the exemption its prices never reach
		// an embed. Built here rather than shared: filter values are edited in
		// place further down (parseSearchOptionsNG appends a trailing finish
		// character to the last regexp filter's first value), so one Values
		// slice handed to every message is a backing array the bot would be
		// rewriting under itself.
		config.StoreFilters = append(config.StoreFilters, FilterStoreElem{
			Name:         "region",
			Values:       []string{"us"},
			IncludeIndex: true,
		})

		// Skip non-NM buylist prices
		config.EntryFilters = append(config.EntryFilters, FilterEntryElem{
			Name:          "condition",
			Values:        []string{"NM"},
			OnlyForVendor: true,
		})

		cardIDs, _ := searchAndFilter(ds, p, config)
		foundSellers, foundVendors := searchParallel(p, cardIDs, config)

		searchRes.ResultsIndex = ProcessEmbedSearchResultsSellers(b, p, foundSellers, true)
		searchRes.ResultsSellers = ProcessEmbedSearchResultsSellers(b, p, foundSellers, false)
		searchRes.ResultsVendors = ProcessEmbedSearchResultsVendors(b, foundVendors)

		ogFields = embed.FormatSearchResult(externalURL(nil), searchRes)
	} else if lastSold {
		// Made before the goroutine, so the select below never waits on a
		// nil channel, and buffered, so the goroutine's one send completes
		// even after this handler has timed out or returned early.
		channel = make(chan *discordgo.MessageEmbed, 1)

		// Since the fetch is slow, spawn a goroutine and wait for the real
		// results later, after posting a "please wait" message
		go func() {
			// The handler's recover does not reach this goroutine. Recovered
			// here, a panic leaves the reply to the timeout below.
			defer recoverJob("discord last sold")

			// Its own fields and error, not the handler's ogFields and err:
			// the handler reads and writes those while this runs.
			var errMsg string
			var fields []EmbedField
			// The fetch lives here rather than behind the formatting: it is
			// the half that needs a context, a timeout and an error to
			// report back to the reader.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			lastSales, err := s.fetchLastSold(ctx, b, p, searchRes.CardID, false)
			cancel()
			if err == nil {
				fields = embed.LastSoldFields(lastSales2embed(lastSales), co.Language)
			}
			if err != nil {
				if errors.Is(err, ErrMissingTCGId) {
					errMsg = fmt.Sprintf("\"%s\" does not have any identifier set, I don't know what to do %s", content, emoteShurg)
				} else {
					errMsg = "Internal bot error " + emoteSad
					log.Println("Bot error:", err, "from", content)
				}
			} else if len(fields) == 0 {
				errMsg = fmt.Sprintf("No Last Sold Price available for \"%s\" %s", content, emoteShurg)
			}
			embed := prepareCard(b, p, searchRes, fields, m.GuildID, lastSold)
			if errMsg != "" {
				embed.Description += errMsg
			}
			channel <- embed
		}()
	}

	embed := prepareCard(b, p, searchRes, ogFields, m.GuildID, lastSold)
	if lastSold {
		embed.Description += "Grabbing last sold prices, hang tight " + emoteHappy
	}

	out, err := session.ChannelMessageSendEmbed(m.ChannelID, embed)
	if err != nil {
		log.Println(err)
		return
	}
	if lastSold {
		var edit *discordgo.MessageEmbed

		// Either get the result from the channel or time out
		select {
		case edit = <-channel:
			break
		case <-time.After(LastSoldTimeout * time.Second):
			edit = prepareCard(b, p, searchRes, nil, m.GuildID, lastSold)
			edit.Description += "Connection time out " + emoteSleep
			break
		}

		_, err = session.ChannelMessageEditEmbed(m.ChannelID, out.ID, edit)
		if err != nil {
			log.Println(err)
		}
	}
}

func prepareCard(b *matcher.Backend, p *prices, searchRes *EmbedSearchResult, ogFields []EmbedField, guildID string, lastSold bool) *discordgo.MessageEmbed {
	// Convert search results into proper fields
	var fields []*discordgo.MessageEmbedField
	for _, field := range ogFields {
		// Either print the raw field or format the Values slice
		msg := field.Raw
		for _, value := range field.Values {
			tag := ""
			if value.Tag != "" {
				tag = fmt.Sprintf(" (%s)", value.Tag)
			}
			msg += fmt.Sprintf("• **[`%s%s%s`](%s)** %s", value.ScraperName, tag, value.ExtraSpaces, value.Link, value.Price)
			if value.SuffixEmoji != "" {
				msg += " " + value.SuffixEmoji
			}
			msg += "\n"
		}
		fields = append(fields, &discordgo.MessageEmbedField{
			Name:   field.Name,
			Value:  msg,
			Inline: field.Inline,
		})
	}

	// Prepare card data
	card := uuid2card(b, p, searchRes.CardID, false, nil)
	co, _ := b.GetUUID(searchRes.CardID)

	printings := embed.PrintingsLine(co.Printings)
	if searchRes.EditionSearched != "" && len(co.Variations) > 0 {
		cn := []string{co.Number}
		for _, varid := range co.Variations {
			co, err := b.GetUUID(varid)
			if err != nil {
				continue
			}
			cn = append(cn, co.Number)
		}
		sort.Slice(cn, func(i, j int) bool {
			// Try integer comparison first
			cInum, errI := strconv.Atoi(cn[i])
			cJnum, errJ := strconv.Atoi(cn[j])
			if errI == nil && errJ == nil {
				return cInum < cJnum
			}
			// Else do a string comparison
			return cn[i] < cn[j]
		})
		printings = fmt.Sprintf("%s. Variants in %s are %s", printings, searchRes.EditionSearched, strings.Join(cn, ", "))
	}

	link := banSearchLink(co, guildID)

	// Set title of the main message
	name := card.Name
	// We need to restore the original English text if Language is a fantasy one
	if allLanguageFlags[co.Language] == "" {
		name = co.Name
	}
	title := "Prices for " + name
	if lastSold {
		title = "TCG Last Sold prices for " + name

		link = lastSoldLink(b, p, co, link)
	}

	// Add a tag for ease of debugging
	if DevMode {
		title = "[DEV] " + title
	}
	// Spark-ly
	if card.Sealed {
		title += " 📦"
	} else if card.Etched {
		title += " 💫"
	} else if card.Foil {
		title += " ✨"
	}

	desc := fmt.Sprintf("[%s] %s\n", card.SetCode, card.Title)
	if !co.Sealed {
		desc = fmt.Sprintf("%sPrinted in %s.\n", desc, printings)
	}
	desc += "\n"

	embed := discordgo.MessageEmbed{
		Title:       title,
		Color:       0xFF0000,
		URL:         link,
		Description: desc,
		Fields:      fields,
		Thumbnail: &discordgo.MessageEmbedThumbnail{
			URL: card.ImageURL,
		},
		Footer: &discordgo.MessageEmbedFooter{},
	}

	// Some footer action, RL, stocks, syp, powered by
	if card.Reserved {
		embed.Footer.Text = "Part of the Reserved List\n"
	}
	if card.Stocks {
		embed.Footer.Text += "On MTGStocks Interests page\n"
	}
	if card.SypList {
		embed.Footer.Text += "On TCGplayer SYP list\n"
	}
	if card.HotlistNew {
		embed.Footer.Text += "New 90-day high on the Card Kingdom buylist\n"
	} else if card.HotlistStore == "CK" {
		embed.Footer.Text += "Highest buylist price in three months\n"
	}

	// Show data source on non-ban servers
	if guildID != discordGuildID() {
		embed.Footer.IconURL = poweredByFooter.IconURL
		embed.Footer.Text += poweredByFooter.Text
	}

	return &embed
}

// lastSoldLink is TCGplayer's page for co's product, or fallback for a card
// with no product id.
func lastSoldLink(b *matcher.Backend, p *prices, co *matcher.CardObject, fallback string) string {
	productID, err := strconv.Atoi(findTCGproductID(b, p, co.UUID))
	if err != nil {
		return fallback
	}
	printing := "Normal"
	if co.Etched || co.Foil {
		printing = "Foil"
	}
	return tcgplayer.GenerateProductURL(productID, printing, Affiliates().Codes["TCG"], "", co.Language, false)
}
