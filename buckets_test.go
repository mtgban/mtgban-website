package main

import (
	"context"
	"iter"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mtgban/mtgban-website/internal/infrastructure"
	"github.com/mtgban/simplecloud"
)

// The config bucket's key pair is in the environment rather than a file, so a
// bucket_keys entry for it is ignored. A bucket with neither gets no pair.
func TestBucketCredentials(t *testing.T) {
	withConfigCopy(t)

	Config().sourcePath = "b2://mtgban-config/pokemon/config.json"
	Config().BucketKeys = map[string]infrastructure.BucketKey{
		"mtgban-images": {AccessKey: "images-key", AccessSecret: "images-secret"},
		"mtgban-config": {AccessKey: "stale-key", AccessSecret: "stale-secret"},
	}
	t.Setenv("BAN_CONFIG_KEY", "config-key")
	t.Setenv("BAN_CONFIG_SECRET", "config-secret")

	tests := []struct {
		name        string
		bucket      string
		key, secret string
	}{
		{"the config bucket, read with the pair the config itself was", "mtgban-config", "config-key", "config-secret"},
		{"another bucket, read with its bucket_keys entry", "mtgban-images", "images-key", "images-secret"},
		{"anything else gets no pair", "mtgban-dumps", "", ""},
		{"an empty name is not the config bucket", "", "", ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			key, secret := bucketCredentials(test.bucket)
			if key != test.key || secret != test.secret {
				t.Errorf("got %q/%q, want %q/%q", key, secret, test.key, test.secret)
			}
		})
	}
}

// A local config path names no bucket, so nothing may match it — otherwise
// every bucket would be "the config bucket" and take the environment's pair.
func TestBucketCredentialsLocalConfig(t *testing.T) {
	withConfigCopy(t)

	Config().sourcePath = "config.json"
	Config().BucketKeys = nil
	t.Setenv("BAN_CONFIG_KEY", "config-key")
	t.Setenv("BAN_CONFIG_SECRET", "config-secret")

	if name := configBucketName(); name != "" {
		t.Errorf("configBucketName() = %q, want empty for a local path", name)
	}
	key, _ := bucketCredentials("mtgban-config")
	if key != "" {
		t.Errorf("got %q, want no key", key)
	}
}

func TestBucketPathModTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "datastore.json")
	err := os.WriteFile(path, []byte("{}"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	set := time.Date(2026, 11, 20, 23, 30, 0, 0, time.FixedZone("west", -5*3600))
	err = os.Chtimes(path, set, set)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, known := bucketPathModTime(context.Background(), path+"?v=1")
		if !known || !got.Equal(set) {
			t.Errorf("local file: %v, %v, want %v", got, known, set)
		}
	}
	for _, unknown := range []string{path + ".missing", "https://example.invalid/datastore.json"} {
		if got, known := bucketPathModTime(context.Background(), unknown); known || !got.IsZero() {
			t.Errorf("%s: %v, %v, want unknown", unknown, got, known)
		}
	}
}

// hangingBucket lists nothing until its context ends.
type hangingBucket struct{ simplecloud.Reader }

func (hangingBucket) List(ctx context.Context, _ string) iter.Seq2[simplecloud.ObjectInfo, error] {
	return func(yield func(simplecloud.ObjectInfo, error) bool) {
		<-ctx.Done()
		yield(simplecloud.ObjectInfo{}, ctx.Err())
	}
}

// A bucket that hangs cannot stall the load: the lookup gives up at its
// timeout and answers unknown, which dates the matches by the load.
func TestBucketPathModTimeGivesUpOnAHungBucket(t *testing.T) {
	if bucketModTimeTimeout != 15*time.Second {
		t.Errorf("timeout %v, want 15s", bucketModTimeTimeout)
	}
	resolve := func(context.Context, string, string) (simplecloud.Reader, error) { return hangingBucket{}, nil }
	start := time.Now()
	got, known := bucketPathModTimeWith(context.Background(), 50*time.Millisecond, resolve, "b2://bucket/datastore.json.xz")
	if known || !got.IsZero() {
		t.Errorf("answered %v, %v for a bucket that never lists", got, known)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}
