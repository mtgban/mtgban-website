package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/simplecloud"
)

// A card reprinted on one day in sets of different categories gets a marker
// per set, and callers sort markers by date alone. The sets were read from a
// map of categories, so those markers came in a different order per request:
// a hundred requests all but ensure a wrong one if nothing else orders them.
func TestSameDayCheckpointsKeepOneOrder(t *testing.T) {
	const name = "Fixture Reprint"
	b := &matcher.Backend{
		UUIDs: map[string]*matcher.CardObject{
			"REPRINT-1": {Card: matcher.Card{
				UUID:      "REPRINT-1",
				Name:      name,
				Printings: []string{"AAA", "BBB", "CCC", "DDD"},
			}},
		},
		Hashes: map[string][]string{matcher.Normalize(name): {"REPRINT-1"}},
	}
	day := time.Date(2024, 2, 9, 0, 0, 0, 0, time.UTC)
	edition := func(name, code string) EditionEntry {
		return EditionEntry{Name: name, Code: code, Date: day, Keyrune: strings.ToLower(code)}
	}
	ds := &datastore{
		backend: b,
		editions: &editionsSnapshot{SealedEditionsList: map[string][]EditionEntry{
			"Expansions":  {edition("Set A", "AAA"), edition("Set E", "EEE")},
			"Commander":   {edition("Set B", "BBB")},
			"Masters":     {edition("Set C", "CCC")},
			"Promotional": {edition("Set D", "DDD")},
		}},
	}

	// The reprints by set, then the release of the one set the card is not in.
	want := []string{"reprint Set A", "reprint Set B", "reprint Set C", "reprint Set D", "release Set E"}
	for range 100 {
		var got []string
		for _, cp := range relevantCheckpoints(ds, name, day.AddDate(-1, 0, 0)) {
			got = append(got, cp.Type+" "+cp.Title)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("markers in order %v, want %v", got, want)
		}
	}
}

// A game with no checkpoints_path reads nothing, so the cron has nothing to
// report, and saving is refused rather than sent nowhere.
func TestCheckpointsNoPathReadsNothing(t *testing.T) {
	withConfigCopy(t)
	Config().Game = "lorcana"
	Config().CheckpointsPath = ""
	saved, savedDoc := checkpointsStore.Bucket, checkpointsStore.Get()
	t.Cleanup(func() {
		checkpointsStore.Bucket = saved
		checkpointsStore.Set(savedDoc)
	})
	checkpointsStore.Set(checkpointsFile{Events: []CheckpointEvent{{ID: "dropped"}}})
	checkpointsStore.Bucket = func(context.Context) (simplecloud.ReadWriter, string, error) {
		t.Error("the store asked for a bucket with no path set")
		return nil, "", errors.New("no path")
	}

	err := reloadCheckpoints()
	if err != nil {
		t.Errorf("reload with no path: %v", err)
	}
	if events := checkpointsStore.Get().Events; len(events) != 0 {
		t.Errorf("reload with no path kept %+v", events)
	}
	err = saveCheckpoints(context.Background(), []CheckpointEvent{{ID: "launch"}})
	if err == nil {
		t.Error("save with no path succeeded")
	}
	text, err := currentCheckpointsJSON()
	if err != nil || text != "" {
		t.Errorf("editor text with no path = %q, %v; want none", text, err)
	}
}

// The checkpoints and key overrides editors exist only with the config on
// B2: read from a local file, both show no text and both saves are refused.
func TestAdminEditorsOnlyWithConfigOnB2(t *testing.T) {
	withConfigCopy(t)
	Config().Game = "lorcana"
	dir := t.TempDir()
	Config().CheckpointsPath = filepath.Join(dir, "checkpoints.json")
	savedCheckpoints, savedOverrides := checkpointsStore.Get(), keyOverridesStore.Get()
	t.Cleanup(func() {
		checkpointsStore.Set(savedCheckpoints)
		keyOverridesStore.Set(savedOverrides)
	})
	checkpointsStore.Set(checkpointsFile{Events: []CheckpointEvent{{ID: "launch"}}})
	keyOverridesStore.Set(KeyOverrides{"CK": {overrideKindRetail: {"wrong": "right"}}})

	Config().sourcePath = filepath.Join(dir, "config.json")
	cpText, err := currentCheckpointsJSON()
	if err != nil || cpText != "" {
		t.Errorf("checkpoints text with a local config = %q, %v; want none", cpText, err)
	}
	koText, err := currentKeyOverridesJSON()
	if err != nil || koText != "" {
		t.Errorf("key overrides text with a local config = %q, %v; want none", koText, err)
	}
	err = saveCheckpoints(context.Background(), []CheckpointEvent{{ID: "launch"}})
	if err == nil {
		t.Error("checkpoints save with a local config succeeded")
	}
	err = saveKeyOverrides(KeyOverrides{})
	if err == nil {
		t.Error("key overrides save with a local config succeeded")
	}

	Config().sourcePath = "b2://mtgban-config/lorcana/config.json"
	cpText, err = currentCheckpointsJSON()
	if err != nil || !strings.Contains(cpText, "launch") {
		t.Errorf("checkpoints text with the config on B2 = %q, %v", cpText, err)
	}
	koText, err = currentKeyOverridesJSON()
	if err != nil || !strings.Contains(koText, "wrong") {
		t.Errorf("key overrides text with the config on B2 = %q, %v", koText, err)
	}
}

// A save is what the next reload reads, from where checkpoints_path says.
func TestCheckpointsSavedThenReloaded(t *testing.T) {
	withConfigCopy(t)
	Config().Game = "lorcana"
	Config().CheckpointsPath = filepath.Join(t.TempDir(), "checkpoints.json")
	Config().sourcePath = "b2://mtgban-config/lorcana/config.json"
	savedDoc := checkpointsStore.Get()
	t.Cleanup(func() { checkpointsStore.Set(savedDoc) })

	event := CheckpointEvent{ID: "launch", Type: "format", Date: "2026-10-01", Title: "Launch"}
	err := saveCheckpoints(context.Background(), []CheckpointEvent{event})
	if err != nil {
		t.Fatal(err)
	}
	checkpointsStore.Set(checkpointsFile{})
	err = reloadCheckpoints()
	if err != nil {
		t.Fatal(err)
	}
	events := checkpointsStore.Get().Events
	if len(events) != 1 || events[0].ID != "launch" {
		t.Errorf("reloaded %+v from %s, want the saved event", events, Config().CheckpointsPath)
	}
}

// With no file, the curated markers and the remaps are off, the page offers no
// editor and reports nothing, and no file is created. A file that could not be
// read offers no editor either, whose save would replace it.
func TestAdminEditorsWithoutAFile(t *testing.T) {
	withConfigCopy(t)
	dir := t.TempDir()
	Config().Game = "lorcana"
	Config().CheckpointsPath = filepath.Join(dir, "checkpoints.json")
	Config().sourcePath = "b2://mtgban-config/lorcana/config.json"
	savedBucket := keyOverridesStore.Bucket
	t.Cleanup(func() {
		keyOverridesStore.Bucket = savedBucket
		keyOverridesStore.Clear()
		checkpointsStore.Clear()
	})
	overridesPath := filepath.Join(dir, "key_overrides.json")
	keyOverridesStore.Bucket = func(context.Context) (simplecloud.ReadWriter, string, error) {
		return &simplecloud.FileBucket{}, overridesPath, nil
	}

	editors := func() PageVars {
		var pv PageVars
		r := httptest.NewRequest(http.MethodGet, "/admin", nil)
		adminCheckpointsEditor(r, &pv)
		testSite.adminKeyOverrides(r, nil, currentPrices(), &pv)
		return pv
	}

	checkpointsErr, overridesErr := reloadCheckpoints(), loadKeyOverrides()
	if !errors.Is(checkpointsErr, os.ErrNotExist) || !errors.Is(overridesErr, os.ErrNotExist) {
		t.Errorf("loads = %v and %v, want os.ErrNotExist", checkpointsErr, overridesErr)
	}
	if GetKeyOverrides() != nil || curatedCheckpoints("Any Card", time.Time{}) != nil {
		t.Error("a missing file still remaps or marks")
	}
	pv := editors()
	if pv.CheckpointsText != "" || pv.KeyOverridesText != "" || pv.InfoMessage != "" {
		t.Errorf("missing files: %q, %q, message %q; want nothing", pv.CheckpointsText, pv.KeyOverridesText, pv.InfoMessage)
	}
	written, err := os.ReadDir(dir)
	if err != nil || len(written) != 0 {
		t.Errorf("a missing file was created: %v, %v", written, err)
	}

	for _, path := range []string{Config().CheckpointsPath, overridesPath} {
		err := os.WriteFile(path, []byte("{truncated"), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	checkpointsErr, overridesErr = reloadCheckpoints(), loadKeyOverrides()
	if checkpointsErr == nil || overridesErr == nil {
		t.Errorf("loads of unreadable files = %v and %v, want errors", checkpointsErr, overridesErr)
	}
	pv = editors()
	if pv.CheckpointsText != "" || pv.KeyOverridesText != "" {
		t.Errorf("unreadable files: %q, %q; want nothing", pv.CheckpointsText, pv.KeyOverridesText)
	}
}
