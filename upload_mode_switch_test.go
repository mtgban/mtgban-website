package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// twoCards returns a pair of plain singles to build a list out of, so the
// tests name no uuid of their own.
func twoCards(t *testing.T) []string {
	t.Helper()
	uuids := backend().GetUUIDs()
	if len(uuids) < 2 {
		t.Skip("no datastore loaded")
	}
	return []string{uuids[0], uuids[1]}
}

// End to end: the rows the page posts back come out priced on the other side,
// with no file, no paste and no link involved - the list never left.
func TestModeSwitchPricesTheSameRowsTheOtherWay(t *testing.T) {
	cards := twoCards(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Upload")
	}

	var packed strings.Builder
	for _, card := range cards {
		fmt.Fprintf(&packed, "%s\t1\t\t0\t\n", card)
	}

	form := url.Values{}
	form.Set("mode", "true")
	form.Set("rows", packed.String())

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)

	out := rec.Body.String()
	if !strings.Contains(out, "Buylist mode") {
		t.Error("the list came back on the side it was already on")
	}
	if !strings.Contains(out, "Switch to Retail") {
		t.Error("the page back does not offer the way back")
	}
	for _, card := range cards {
		if !strings.Contains(out, card) {
			t.Errorf("%s did not survive the switch", card)
		}
	}
}

// A buylist run told to ignore conditions still posts each row back with the
// condition it came with: retail prices them, and copies of one card that
// differ only by condition must not come back merged into one row.
func TestModeSwitchKeepsIgnoredConditions(t *testing.T) {
	cards := twoCards(t)
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Upload")
	}

	form := url.Values{}
	form.Set("mode", "true")
	form.Set("nocond", "on")
	form.Set("rows", cards[0]+"\t1\tNM\t2\t\n"+cards[0]+"\t2\tMP\t1\t\n")

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)

	out := rec.Body.String()
	if !strings.Contains(out, "Buylist mode") {
		t.Fatal("the request did not come back as a page of buylist results")
	}
	for _, cond := range []string{"NM", "MP"} {
		if !strings.Contains(out, `data-cond="`+cond+`"`) {
			t.Errorf("the %s row lost its condition, so the switch would post it back blank", cond)
		}
	}
}

// A list that was opened stays opened across the switch. The rows the page
// posts back are the cards, each naming the box it came out of, so the other
// side is priced against the same sections rather than a flat list - and
// nothing is opened a second time.
func TestModeSwitchKeepsAnOpenedListOpen(t *testing.T) {
	skipWithoutDatastore(t)
	sealed, _ := sealedProducts(t)
	if sealed == "" {
		t.Skip("this datastore has no sealed product with a decklist")
	}
	withSigMode(t, true, false)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Upload")
	}

	var packed strings.Builder
	unpacked, _ := unpackSealed(backend(), []UploadEntry{{CardID: sealed, Quantity: 1, HasQuantity: true}})
	for _, entry := range unpacked {
		if entry.Unpacked {
			continue
		}
		fmt.Fprintf(&packed, "%s\t%d\t\t0\t%s\t%s\t%d\n", entry.CardID, entry.Quantity,
			entry.Notes, entry.UnpackedFrom, entry.UnpackedQuantity)
	}

	form := url.Values{}
	form.Set("mode", "true")
	form.Set("rows", packed.String())

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)

	out := rec.Body.String()
	if !strings.Contains(out, "Buylist mode") {
		t.Error("the opened list came back on the side it was already on")
	}
	if !strings.Contains(out, "ures-block-unpacked") {
		t.Error("the switch flattened the sections the unpack built")
	}
	if !strings.Contains(out, mustCard(t, sealed).Name) {
		t.Error("the rebuilt section is not headed by the product")
	}
}

// The button is a shortcut through the page, not around the grant: the same
// request from a reader without it is priced retail, as every other route to
// buylist mode is.
func TestModeSwitchCannotBuyTheGrant(t *testing.T) {
	cards := twoCards(t)
	// Signature checks on with no signature to read: the grants are all off,
	// which is what a reader without them looks like to the handler.
	withSigMode(t, true, true)
	if LogPages == nil {
		LogPages = map[string]*log.Logger{}
	}
	if LogPages["Upload"] == nil {
		LogPages["Upload"] = log.New(io.Discard, "", 0)
		defer delete(LogPages, "Upload")
	}

	form := url.Values{}
	form.Set("mode", "true")
	form.Set("rows", cards[0]+"\t1\t\t0\t\n")

	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	testSite.Upload(rec, req)

	out := rec.Body.String()
	if strings.Contains(out, "Buylist mode") {
		t.Error("a forged mode field priced the list against buylists")
	}
	if !strings.Contains(out, "Retail mode") {
		t.Fatal("the request did not come back as a page of results at all")
	}
	if !strings.Contains(out, "res-mode-upsell") {
		t.Error("the page offers no way to get what it just refused")
	}
}
