package main

import (
	"testing"

	"github.com/mtgban/go-mtgban/matcher"
)

// sealedWithoutTCGID is a backend holding one sealed product TCGplayer does
// not sell, so it has no product id, and one that has id 5.
func sealedWithoutTCGID(t *testing.T) (b *matcher.Backend, bare, linked *matcher.CardObject) {
	t.Helper()
	b = &matcher.Backend{
		Sets:           map[string]*matcher.Set{"SET": {Name: "Set", Code: "SET"}},
		UUIDs:          map[string]*matcher.CardObject{},
		Hashes:         map[string][]string{},
		SetSealedUUIDs: map[string][]string{},
	}
	b.AddSealed("set-bare", "Bare Box", "SET", "", nil)
	b.AddSealed("set-linked", "Linked Box", "SET", "", map[string]string{"tcgplayerProductId": "5"})
	bare, err := b.GetUUID("set-bare")
	if err != nil {
		t.Fatalf("GetUUID(set-bare): %v", err)
	}
	linked, err = b.GetUUID("set-linked")
	if err != nil {
		t.Fatalf("GetUUID(set-linked): %v", err)
	}
	return b, bare, linked
}

// A sealed product with no TCGplayer id has no link and no id anywhere the
// site reads one, rather than an error or product 0.
func TestSealedWithoutTCGIDHasNoLink(t *testing.T) {
	b, bare, linked := sealedWithoutTCGID(t)
	p := &prices{}

	if got := findTCGproductID(b, p, linked.UUID); got != "5" {
		t.Fatalf("findTCGproductID(linked) = %q, want 5", got)
	}
	if got := findTCGproductID(b, p, bare.UUID); got != "" {
		t.Errorf("findTCGproductID = %q, want none", got)
	}
	if pid, ok := tcgProductID(bare); ok {
		t.Errorf("tcgProductID = %d, want none", pid)
	}
	if got := chartIDForCard(b, bare.UUID); got != bare.UUID {
		t.Errorf("chartIDForCard = %q, want the uuid", got)
	}
	if got := salesLink(b, p, bare.UUID, ""); got != "" {
		t.Errorf("salesLink = %q, want none", got)
	}
	if got := lastSoldLink(b, p, bare, "fallback"); got != "fallback" {
		t.Errorf("lastSoldLink = %q, want the fallback", got)
	}
	if got := lastSoldLink(b, p, linked, "fallback"); got == "fallback" {
		t.Error("lastSoldLink(linked) kept the fallback, want TCGplayer's page")
	}
	for mode, want := range map[string]string{"tcg": "", "mkm": "", "name": "Bare Box", "mtgjson": "set-bare"} {
		if got := getIDFromMode(b, p, mode, "", bare); got != want {
			t.Errorf("getIDFromMode(%s) = %q, want %q", mode, got, want)
		}
	}
	if sealed := b.BuildSealedProductMap("tcgplayerProductId"); len(sealed) != 1 || len(sealed[5]) != 1 {
		t.Errorf("BuildSealedProductMap = %v, want only product 5", sealed)
	}
}

// The price API's mkm id mode answers a sealed product's Cardmarket id, with
// or without a TCGplayer id beside it.
func TestBanpriceMkmIDForSealed(t *testing.T) {
	b, _, linked := sealedWithoutTCGID(t)
	b.AddSealed("set-both", "Both Box", "SET", "", map[string]string{"tcgplayerProductId": "6", "mcmId": "7"})
	b.AddSealed("set-mkm", "Cardmarket Box", "SET", "", map[string]string{"mcmId": "9"})
	p := &prices{}

	for uuid, want := range map[string]string{"set-both": "7", linked.UUID: "", "set-mkm": "9"} {
		co, err := b.GetUUID(uuid)
		if err != nil {
			t.Fatalf("GetUUID(%s): %v", uuid, err)
		}
		if got := getIDFromMode(b, p, "mkm", "", co); got != want {
			t.Errorf("getIDFromMode(mkm, %s) = %q, want %q", uuid, got, want)
		}
	}
	co, err := b.GetUUID("set-mkm")
	if err != nil {
		t.Fatalf("GetUUID(set-mkm): %v", err)
	}
	if got := getIDFromMode(b, p, "tcg", "", co); got != "" {
		t.Errorf("getIDFromMode(tcg, set-mkm) = %q, want none", got)
	}
}
