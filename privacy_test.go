package main

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mtgban/mtgban-website/internal/tmplparse"
)

func renderPrivacy(t *testing.T, mobile bool) string {
	t.Helper()
	return renderLegal(t, "privacy.html", mobile)
}

func renderLegal(t *testing.T, page string, mobile bool) string {
	t.Helper()
	baseName, files := renderTemplateFiles(page, mobile)
	tmpl, err := tmplparse.ParseFiles(baseName, files, funcMap)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := tmpl.ExecuteTemplate(&out, baseName, PageVars{Title: "Privacy", Hash: "test", UserNav: &NavElem{}}); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// The policy names what the site records: request logs and where they go,
// visits and searches against a hash, feature counts, synced state, third hosts.
func TestPrivacyPolicyDescribesWhatIsRecorded(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		page := renderPrivacy(t, mobile)
		for _, want := range []string{
			"Each page you visit is also recorded with your device type and, when you are signed in, your membership tier and a hashed form of your email",
			"Standard server logs (IP address, browser type, pages requested, and the text of a search)",
			"with the time and your account email when you are signed in, or your IP address when you are not",
			"A copy of each entry is posted to a private staff channel on Discord.",
			"and with Discord, which hosts the private staff channel our usage logs are posted to",
			"When a search you type while signed in finds results, it may also be recorded, with its text, against the same hash",
			"<strong>Feature usage.</strong> We count how often site features and settings are used. These counts carry your membership tier and device type but no account identifier.",
			"When one of our scripts fails, it reports the script's name, the line, the kind of error and the site version",
			"On one page load in ten it also reports, in broad ranges, how long the page took to load.",
			"your synced preferences, favorites, recent searches and backpack contents are also stored on our servers",
			"<code>mtgban_metrics_snap</code>, a record of the day your settings were last counted, and <code>mtgban_metrics_queue</code>, a short queue of counts that could not be sent",
			"Google Fonts, jsDelivr and unpkg",
			"Those hosts receive your IP address",
			"Do Not Track or Global Privacy Control signal, it sends us no feature-usage counts and keeps neither of the two local storage entries above",
			"Counts our servers make from the requests themselves continue",
		} {
			if !strings.Contains(page, want) {
				t.Errorf("mobile=%v: privacy policy lacks %q", mobile, want)
			}
		}
	}
}

// The retention the page states is the retention the jobs apply.
func TestPrivacyPolicyRetentionMatchesTheJobs(t *testing.T) {
	if minuteRetentionDays != 14 || errorRetentionDays != 90 || popularRetentionDays != 90 || eventsRetentionDays != 400 {
		t.Fatal("a retention changed: update templates/privacy.html and this test")
	}
	page := renderPrivacy(t, false)
	for _, want := range []string{
		"by the minute for two weeks and as daily totals after that, and delete script error reports after 90 days",
		"after about thirteen months",
		"search records are deleted after 90 days",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("privacy policy lacks %q", want)
		}
	}
}

// The two local storage keys the page names are the ones the script uses.
func TestPrivacyPolicyNamesTheScriptsStorageKeys(t *testing.T) {
	src, err := os.ReadFile("js/metrics.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"'mtgban_metrics_queue'", "'mtgban_metrics_snap'"} {
		if !strings.Contains(string(src), key) {
			t.Errorf("js/metrics.js no longer uses %s: update templates/privacy.html", key)
		}
	}
}

// The copy is typed with plain hyphens.
func TestLegalPagesHaveNoEmdash(t *testing.T) {
	for _, page := range []string{"templates/privacy.html", "templates/api-terms.html"} {
		src, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{string(rune(0x2014)), "&mdash;", "&#8212;", "&#x2014;"} {
			if strings.Contains(string(src), bad) {
				t.Errorf("%s contains %q", page, bad)
			}
		}
	}
}

// The terms hold the plan's promises, the limits on the data, and our
// right to watch and to end the service, on both layouts.
func TestAPITermsStateTheDeal(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		page := renderLegal(t, "api-terms.html", mobile)
		for _, want := range []string{
			"sold as a monthly subscription",
			"We are not able to offer refunds",
			"unlimited calls",
			"10 requests per second per account",
			"You may cache and store it for as long as you are a subscriber.",
			"Do not recreate BAN.",
			"Do not resell the data.",
			"Do not distribute your keys.",
			"We monitor how the API is used, to prevent abuse",
			"at any time, for any reason, and with or without notice",
			"governed by the laws of the State of Delaware",
		} {
			if !strings.Contains(page, want) {
				t.Errorf("mobile=%v: API terms lack %q", mobile, want)
			}
		}
	}
}

// Every contents link names a section by its own heading, in the page's order.
func TestAPITermsContentsMatchTheSections(t *testing.T) {
	page := renderLegal(t, "api-terms.html", false)
	links := regexp.MustCompile(`<a href="#([a-z]+)">(.*?)</a>`).FindAllStringSubmatch(page, -1)
	sections := regexp.MustCompile(`<section id="([a-z]+)">\s*<h2>(.*?)</h2>`).FindAllStringSubmatch(page, -1)
	if len(links) == 0 || len(links) != len(sections) {
		t.Fatalf("%d contents links for %d sections", len(links), len(sections))
	}
	for i := range links {
		if !slices.Equal(links[i][1:], sections[i][1:]) {
			t.Errorf("contents link %q, section %q", links[i][1:], sections[i][1:])
		}
	}
}
