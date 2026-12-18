package bucketstore

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/mtgban/simplecloud"
)

type testDoc struct {
	Events []string `json:"events"`
}

func fileStore(t *testing.T, name string) *Store[testDoc] {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	return &Store[testDoc]{
		Bucket: func(ctx context.Context) (simplecloud.ReadWriter, string, error) {
			return &simplecloud.FileBucket{}, path, nil
		},
	}
}

func TestStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := fileStore(t, "doc.json")

	if got := s.Get(); got.Events != nil {
		t.Errorf("unloaded Get = %v, want zero value", got)
	}

	want := testDoc{Events: []string{"a", "b"}}
	if err := s.Save(ctx, want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if got := s.Get(); len(got.Events) != 2 || got.Events[0] != "a" {
		t.Errorf("Get after Save = %v, want %v", got, want)
	}

	// A fresh store over the same path must read back what was saved
	fresh := &Store[testDoc]{Bucket: s.Bucket}
	if err := fresh.Load(ctx); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := fresh.Get(); len(got.Events) != 2 || got.Events[1] != "b" {
		t.Errorf("Get after Load = %v, want %v", got, want)
	}
}

// A document that does not exist is reported, not stood in for: no text for an
// editor and no file left behind.
func TestStoreMissingDocument(t *testing.T) {
	ctx := context.Background()
	s := fileStore(t, "absent.json")

	err := s.Load(ctx)
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Load = %v, want os.ErrNotExist", err)
	}
	got := s.Get()
	if got.Events != nil {
		t.Errorf("Get = %v, want the zero value", got)
	}
	text, err := s.JSON()
	if text != "" || err != nil {
		t.Errorf("JSON = %q, %v; want no text", text, err)
	}
	_, path, _ := s.Bucket(ctx)
	_, err = os.Stat(path)
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("loading a missing document left a file (stat: %v)", err)
	}
}

// lazyBucket opens every object and fails on the first read, as a download
// that breaks after the open does.
type lazyBucket struct {
	simplecloud.FileBucket
	err error
}

func (b *lazyBucket) NewReader(context.Context, string) (io.ReadCloser, error) {
	return io.NopCloser(iotest.ErrReader(b.err)), nil
}

func TestStoreLoadNamesDocumentOnReadFailure(t *testing.T) {
	const path = "b2://mtgban-config/lorcana/checkpoints.json"
	refused := errors.New("b2_download_file_by_id: 503: service unavailable")
	s := &Store[testDoc]{
		Bucket: func(ctx context.Context) (simplecloud.ReadWriter, string, error) {
			return &lazyBucket{err: refused}, path, nil
		},
	}

	err := s.Load(context.Background())
	if !errors.Is(err, refused) {
		t.Fatalf("Load = %v, want it to wrap %v", err, refused)
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("Load = %q, want it to name %s", err, path)
	}
}

// A reload that cannot read the document keeps the loaded one, and one that
// finds it gone drops it.
func TestStoreReload(t *testing.T) {
	ctx := context.Background()
	refused := errors.New("b2_download_file_by_id: 503: service unavailable")
	s := fileStore(t, "doc.json")
	err := s.Save(ctx, testDoc{Events: []string{"a"}})
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	files := s.Bucket
	_, path, _ := files(ctx)

	s.Bucket = func(context.Context) (simplecloud.ReadWriter, string, error) {
		return &lazyBucket{err: refused}, path, nil
	}
	err = s.Load(ctx)
	if !errors.Is(err, refused) {
		t.Errorf("Load in an outage = %v, want %v", err, refused)
	}
	got := s.Get()
	if len(got.Events) != 1 {
		t.Errorf("Get after a failed reload = %v, want the loaded document", got)
	}

	s.Bucket = files
	err = os.Remove(path)
	if err != nil {
		t.Fatal(err)
	}
	err = s.Load(ctx)
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Load of a removed document = %v, want os.ErrNotExist", err)
	}
	got = s.Get()
	if got.Events != nil {
		t.Errorf("Get of a removed document = %v, want the zero value", got)
	}
}

func TestStoreJSON(t *testing.T) {
	s := fileStore(t, "doc.json")

	if err := s.Save(context.Background(), testDoc{Events: []string{"x<y"}}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	out, err := s.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	// Pretty-printed without HTML escaping
	if !strings.Contains(out, "x<y") {
		t.Errorf("JSON should not HTML-escape, got %q", out)
	}
	if !strings.Contains(out, "\n  ") {
		t.Errorf("JSON should be indented, got %q", out)
	}
}
