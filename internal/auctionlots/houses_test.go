package auctionlots

import (
	"slices"
	"strings"
	"testing"
)

func TestHousesAreNamedByTheirSource(t *testing.T) {
	houses := Houses()
	for source, house := range houses {
		if house.Source != source || house.Name == "" || house.Shorthand == "" {
			t.Errorf("house %q is %+v", source, house)
		}
	}
	if houses["fanatics"].Shorthand != "FCAuction" {
		t.Errorf("fanatics is %+v", houses["fanatics"])
	}
	// A caller may change what it is handed.
	delete(houses, "fanatics")
	if !slices.Contains(houseSources(), "fanatics") {
		t.Error("Houses hands out its own map")
	}
}

func TestHousesAreThreeWithUniqueShorthands(t *testing.T) {
	want := map[string]House{
		"fanatics": {Source: "fanatics", Name: "Fanatics Collect", Shorthand: "FCAuction"},
		"goldin":   {Source: "goldin", Name: "Goldin", Shorthand: "GDAuction"},
		"alt":      {Source: "alt", Name: "Alt", Shorthand: "ALTAuction"},
	}
	got := Houses()
	if len(got) != len(want) {
		t.Errorf("houses %v, want exactly %v", got, want)
	}
	for source, house := range want {
		if got[source] != house {
			t.Errorf("%s is %+v, want %+v", source, got[source], house)
		}
	}
	seen := map[string]string{}
	for source, house := range got {
		key := strings.ToLower(house.Shorthand)
		if other, dup := seen[key]; dup {
			t.Errorf("%s and %s share the shorthand %q in any case", other, source, house.Shorthand)
		}
		seen[key] = source
	}
}
