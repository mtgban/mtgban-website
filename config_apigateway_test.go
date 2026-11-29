package main

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/mtgban/go-mtgban/matcher"
)

func TestAPIGatewayConfigDecodes(t *testing.T) {
	var c ConfigType
	if err := json.Unmarshal([]byte(`{"api_gateway":{"url":"https://api.example/","games":["magic","pokemon"]}}`), &c); err != nil {
		t.Fatal(err)
	}
	applyAPIGatewayDefaults(&c.APIGateway, "magic")
	if c.APIGateway.URL != "https://api.example" {
		t.Errorf("url %q, want the trailing slash trimmed", c.APIGateway.URL)
	}
	want := []matcher.Game{"magic", "pokemon"}
	if !slices.Equal(c.APIGateway.Games, want) {
		t.Errorf("games %v want %v", c.APIGateway.Games, want)
	}
}

func TestAPIGatewayConfigDefaults(t *testing.T) {
	var c APIGatewayConfig
	applyAPIGatewayDefaults(&c, "pokemon")
	if c.URL != DefaultAPIGatewayURL || !slices.Equal(c.Games, []matcher.Game{"magic", "pokemon"}) {
		t.Errorf("defaults %+v", c)
	}

	var empty APIGatewayConfig
	applyAPIGatewayDefaults(&empty, "")
	if !slices.Equal(empty.Games, []matcher.Game{DefaultGame}) {
		t.Errorf("empty game: %+v", empty)
	}

	relative := APIGatewayConfig{URL: "api.example.com"}
	applyAPIGatewayDefaults(&relative, "magic")
	if relative.URL != DefaultAPIGatewayURL {
		t.Errorf("relative url %q, want the fallback", relative.URL)
	}
}

// A config that still carries tcgcsv_config loads: the ingest has its own repository.
func TestConfigLoadsWithTCGCSVKey(t *testing.T) {
	var c ConfigType
	text := `{"game":"lorcana","tcgcsv_config":{"games":[{"name":"Disney Lorcana","category_id":71}]}}`
	if err := json.Unmarshal([]byte(text), &c); err != nil {
		t.Fatal(err)
	}
	if c.Game != "lorcana" {
		t.Errorf("game %q, want lorcana", c.Game)
	}
}
