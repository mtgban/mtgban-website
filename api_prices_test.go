package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The ids are the path's last segment, comma separated, as the chart's are.
func TestBatchPricesReadsTheIdsFromThePath(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := somePlainCardUUIDs(t, 2)
	registerTestSeller(t, testSite, "ZZPRICES", uuids)
	registerTestVendor(t, testSite, "ZZPRICES", uuids)

	rec := httptest.NewRecorder()
	testSite.BatchPricesAPI(rec, httptest.NewRequest(http.MethodGet, "/data/prices/"+strings.Join(uuids, ","), nil))
	var got map[string]PriceResult
	err := json.Unmarshal(rec.Body.Bytes(), &got)
	if err != nil {
		t.Fatalf("%d %q: %v", rec.Code, rec.Body.String(), err)
	}
	for _, uuid := range uuids {
		if got[uuid].SellPrice == nil || got[uuid].BuyPrice == nil {
			t.Errorf("%s: %+v, want both prices", uuid, got[uuid])
		}
	}

	rec = httptest.NewRecorder()
	testSite.BatchPricesAPI(rec, httptest.NewRequest(http.MethodGet, "/data/prices/", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("no ids: %d, want 400", rec.Code)
	}
}

// ?seller= and ?vendor= read each side from that one store alone, one the
// reader hides from search included: a card it lacks has no price there.
func TestBatchPricesReadsOnlyThePickedStores(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := somePlainCardUUIDs(t, 2)
	registerTestSeller(t, testSite, "ZZPICKED", uuids[:1])
	registerTestVendor(t, testSite, "ZZPICKED", uuids[:1])
	registerTestSeller(t, testSite, "ZZOTHER", uuids)
	registerTestVendor(t, testSite, "ZZOTHER", uuids)

	req := httptest.NewRequest(http.MethodGet, "/data/prices/"+strings.Join(uuids, ",")+"?seller=ZZPICKED&vendor=ZZPICKED", nil)
	req.AddCookie(&http.Cookie{Name: "SearchSellersList", Value: "ZZPICKED"})
	req.AddCookie(&http.Cookie{Name: "SearchVendorsList", Value: "ZZPICKED"})
	rec := httptest.NewRecorder()
	testSite.BatchPricesAPI(rec, req)
	var got map[string]PriceResult
	err := json.Unmarshal(rec.Body.Bytes(), &got)
	if err != nil {
		t.Fatalf("%d %q: %v", rec.Code, rec.Body.String(), err)
	}
	picked := got[uuids[0]]
	if picked.SellVendor != "ZZPICKED" || picked.BuyVendor != "ZZPICKED" {
		t.Errorf("carried: %+v, want both sides from ZZPICKED", picked)
	}
	lacking := got[uuids[1]]
	if lacking.SellPrice != nil || lacking.BuyPrice != nil {
		t.Errorf("lacking: %+v, want no prices", lacking)
	}
}

func TestAuctionSellerLeftOutOfBatchPrices(t *testing.T) {
	cardID := auctionStores(t)
	rec := httptest.NewRecorder()
	testSite.BatchPricesAPI(rec, httptest.NewRequest(http.MethodGet, "/data/prices/"+cardID, nil))
	var got map[string]PriceResult
	err := json.Unmarshal(rec.Body.Bytes(), &got)
	if err != nil {
		t.Fatalf("%d %q: %v", rec.Code, rec.Body.String(), err)
	}
	best := got[cardID].SellPrice
	if best == nil || *best != 500 {
		t.Errorf("best retail = %v, want the store's 500 and not the bid", best)
	}
	if got[cardID].SellVendor == auctionName {
		t.Error("best retail is the auction house")
	}
}

// A browser's saved list can name a card by another spelling of its id: it
// gets the card's prices, under the id it asked by.
func TestBatchPricesAnswersUnderTheIDAsked(t *testing.T) {
	skipWithoutDatastore(t)
	uuids := somePlainCardUUIDs(t, 1)
	registerTestSeller(t, testSite, "ZZOLDID", uuids)
	registerTestVendor(t, testSite, "ZZOLDID", uuids)
	co, err := backend().GetUUID(uuids[0])
	if err != nil {
		t.Fatal(err)
	}
	suffix := "_n"
	if co.Foil {
		suffix = "_f"
	}
	asked, suffixed := strings.CutSuffix(uuids[0], suffix)
	if !suffixed {
		asked += suffix
	}

	rec := httptest.NewRecorder()
	testSite.BatchPricesAPI(rec, httptest.NewRequest(http.MethodGet, "/data/prices/"+asked, nil))
	var got map[string]PriceResult
	err = json.Unmarshal(rec.Body.Bytes(), &got)
	if err != nil {
		t.Fatal(err)
	}
	if got[asked].SellPrice == nil {
		t.Errorf("%s: %+v, want its price", asked, got[asked])
	}
}
