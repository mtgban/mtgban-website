package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRawCardAPIRefusesNonAdmins(t *testing.T) {
	withSigMode(t, false, true)

	w := httptest.NewRecorder()
	testSite.RawCardAPI(w, httptest.NewRequest("GET", "/search/raw/whatever", nil))
	if w.Code != http.StatusForbidden {
		t.Errorf("code = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestRawCardAPIDumpsEveryField(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)

	uuids := backend().GetUUIDs()
	if len(uuids) == 0 {
		t.Fatal("datastore loaded but no uuids")
	}

	w := httptest.NewRecorder()
	testSite.RawCardAPI(w, httptest.NewRequest("GET", "/search/raw/"+uuids[0], nil))
	if w.Code != http.StatusOK {
		t.Fatalf("code = %d, want %d: %s", w.Code, http.StatusOK, w.Body.String())
	}

	var decoded map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("response is not json: %v", err)
	}
	// The point of the endpoint: every field shows, the empty ones included
	// (watermark and faceName are empty on most printings), along with the
	// CardObject extras the plain card lacks.
	for _, key := range []string{"uuid", "name", "artist", "faceName", "watermark", "Edition", "Foil", "Etched", "Sealed"} {
		if _, found := decoded[key]; !found {
			t.Errorf("field %q missing from the dump", key)
		}
	}
}

func TestRawCardAPIUnknownId(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)

	w := httptest.NewRecorder()
	testSite.RawCardAPI(w, httptest.NewRequest("GET", "/search/raw/not-a-card-id", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("code = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestRawCardAPIOlderID(t *testing.T) {
	skipWithoutDatastore(t)
	withSigMode(t, true, false)

	for _, id := range []string{"78380203-7623-50bc-ab48-577cd655ee9a", "78380203-7623-50bc-ab48-577cd655ee9a_n"} {
		w := httptest.NewRecorder()
		testSite.RawCardAPI(w, httptest.NewRequest("GET", "/search/raw/"+id, nil))
		if w.Code != http.StatusOK {
			t.Errorf("%s: code = %d, want %d", id, w.Code, http.StatusOK)
		}
	}
}
