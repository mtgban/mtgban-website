package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// A reader with no signature, which is what a link unfurler is, is refused
// on a page that names the section it asked for.
func TestRefusalPreviewsTheSection(t *testing.T) {
	handler := anyTierNav(t, "")
	ExtraNavs["Gated"].Description = "Locked away"

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/gated?page=gap", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`<meta property="og:title" content="BAN Gated" />`,
		`<meta property="og:description" content="Locked away" />`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("refusal lacks %s", want)
		}
	}
}
