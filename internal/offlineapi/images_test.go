package offlineapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
	"github.com/mtgban/simplecloud"
)

func newTestService(t *testing.T) (*Service, string) {
	t.Helper()
	dir := filepath.ToSlash(t.TempDir())
	s := NewService(Deps{
		// The empty datastore a site serves before its first load.
		Datastore: func() (*matcher.Backend, time.Time) {
			return &matcher.Backend{}, time.Time{}
		},
		ImagesBucket: func(ctx context.Context) (simplecloud.ReadWriter, string, error) {
			return &simplecloud.FileBucket{}, dir, nil
		},
		ImagesManifestBucket: func(ctx context.Context) (simplecloud.ReadWriter, string, error) {
			return &simplecloud.FileBucket{}, joinBucketPath(dir, "images-manifest.json"), nil
		},
		ImagesPathConfigured: func() bool { return true },
		RetailBlockList:      func() []string { return nil },
		BuylistBlockList:     func() []string { return nil },
	})
	return s, dir
}

func TestOfflineManifestIncludesImages(t *testing.T) {
	s, _ := newTestService(t)
	s.imagesStore.Set(ImagesManifest{
		"NEO": {Hash: "abc123", Count: 302, Bytes: 24800000},
	})

	w := httptest.NewRecorder()
	s.serveManifest(w, httptest.NewRequest("GET", "/api/offline/manifest.json", nil))

	var doc struct {
		Images map[string]struct {
			H string `json:"h"`
			N int    `json:"n"`
			B int64  `json:"b"`
		} `json:"images"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	img, found := doc.Images["NEO"]
	if !found || img.H != "abc123" || img.N != 302 || img.B != 24800000 {
		t.Fatalf("images map mismatch: %+v", doc.Images)
	}
}

// With no images manifest the sync document carries no images and no client is
// given an authorization for them.
func TestOfflineWithoutAnImagesManifest(t *testing.T) {
	s, _ := newTestService(t)
	s.deps.ImagesDownloadAuth = func(context.Context, time.Duration) (string, string, time.Time, error) {
		t.Error("an authorization was issued with no images to sync")
		return "", "", time.Time{}, nil
	}
	s.refreshImagesManifest()

	w := httptest.NewRecorder()
	s.serveManifest(w, httptest.NewRequest("GET", "/api/offline/manifest.json", nil))
	if strings.Contains(w.Body.String(), `"images"`) {
		t.Errorf("a missing images manifest should be omitted: %s", w.Body.String())
	}
	w = httptest.NewRecorder()
	s.serveBucketAuth(w, httptest.NewRequest("GET", "/api/offline/bucket-auth", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("bucket-auth = %d, want 404", w.Code)
	}
}
