package auctionlots

import (
	"strings"
	"testing"
)

var pokemonGames = []string{"Pokemon", "Magic: The Gathering"}

func TestCheckLive(t *testing.T) {
	ok := map[string][]string{"Pokemon": {"fanatics"}, "Magic: The Gathering": {}}
	err := Live().Check(ok, pokemonGames)
	if err != nil {
		t.Errorf("refused %v: %v", ok, err)
	}
	for _, house := range []string{"fanatics", "goldin", "alt"} {
		single := map[string][]string{"Pokemon": {house}}
		if err := Live().Check(single, pokemonGames); err != nil {
			t.Errorf("refused %v: %v", single, err)
		}
	}
	all := map[string][]string{"Pokemon": {"fanatics", "goldin", "alt"}}
	if err := Live().Check(all, pokemonGames); err != nil {
		t.Errorf("refused all three houses: %v", err)
	}
	if err := Live().Check(nil, pokemonGames); err != nil {
		t.Errorf("refused no setting: %v", err)
	}
	cases := []struct {
		name string
		live map[string][]string
		want string
	}{
		{"a house the site does not build", map[string][]string{"Pokemon": {"sothebys"}}, `"sothebys"`},
		{"a house the sales read but lots do not", map[string][]string{"Pokemon": {"ebay"}}, `"ebay"`},
		{"a house spelled with another case", map[string][]string{"Pokemon": {"Goldin"}}, `"Goldin"`},
		{"a house twice among others", map[string][]string{"Pokemon": {"alt", "goldin", "alt"}}, "twice"},
		{"a game spelled with another case", map[string][]string{"pokemon": {"fanatics"}}, `"pokemon"`},
		{"a game with no newspaper name", map[string][]string{"Star Wars": {"fanatics"}}, "Star Wars"},
		{"a house twice", map[string][]string{"Pokemon": {"fanatics", "fanatics"}}, "twice"},
	}
	for _, c := range cases {
		games := append([]string{"Star Wars"}, pokemonGames...)
		err := Live().Check(c.live, games)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), Setting) {
			t.Errorf("%s: err %v, want one naming %s", c.name, err, c.want)
		}
	}
}

func TestKnownLiveKeepsWhatItKnows(t *testing.T) {
	live := map[string][]string{
		"Pokemon":              {"fanatics", "sothebys", "fanatics"},
		"Some Future Game":     {"fanatics"},
		"Magic: The Gathering": {"sothebys"},
	}
	kept, dropped := Live().Known(live, pokemonGames)
	if len(kept) != 1 || len(kept["Pokemon"]) != 1 || kept["Pokemon"][0] != "fanatics" {
		t.Errorf("kept %v, want Pokemon's fanatics alone", kept)
	}
	if len(dropped) != 4 {
		t.Errorf("dropped %q, want the future game, sothebys twice and the repeat", dropped)
	}
	if len(live["Pokemon"]) != 3 {
		t.Error("the setting was changed")
	}
	kept, dropped = Live().Known(nil, pokemonGames)
	if kept != nil || dropped != nil {
		t.Errorf("no setting gave %v, %v", kept, dropped)
	}
}

func TestCheckAddedLiveKeepsAnEntryTheFileAlreadyHeld(t *testing.T) {
	running := map[string][]string{"Pokemon": {"fanatics", "sothebys"}, "Some Future Game": {"fanatics", "goldin"}}
	ok := []map[string][]string{
		running,
		{"Pokemon": {"fanatics", "sothebys"}, "Some Future Game": {"goldin"}},
		{"Pokemon": {"fanatics"}},
		{"Pokemon": {"fanatics", "sothebys"}, "Some Future Game": {"goldin", "fanatics"}},
	}
	for _, live := range ok {
		err := Live().CheckAdded(live, running, pokemonGames)
		if err != nil {
			t.Errorf("refused %v: %v", live, err)
		}
	}
	bad := []map[string][]string{
		{"Pokemon": {"fanatics", "sothebys", "christies"}},
		{"Pokemon": {"fanatics", "sothebys", "sothebys"}},
		{"Pokemon": {"fanatics", "sothebys"}, "Some Future Game": {"goldin", "goldin"}},
		{"Pokemon": {"fanatics", "sothebys"}, "Some Future Game": {"alt"}},
		{"Pokemon": {"fanatics", "sothebys"}, "Other Future Game": {"fanatics"}},
	}
	for _, live := range bad {
		err := Live().CheckAdded(live, running, pokemonGames)
		if err == nil {
			t.Errorf("passed %v", live)
		}
	}
}
