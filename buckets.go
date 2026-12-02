package main

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/go-cleanhttp"
	"github.com/mtgban/simplecloud"
)

// configBucketName is the bucket the config itself was read from, or "" when
// the config is a local file. Parsed rather than remembered, so it cannot go
// stale against the path a reload reads.
func configBucketName() string {
	u, err := url.Parse(Config().sourcePath)
	if err != nil || u.Scheme != "b2" {
		return ""
	}
	return u.Host
}

// bucketCredentials returns the key pair for the named bucket: for the config
// bucket, the pair the config itself was read with, else the matching
// bucket_keys entry. Any other bucket gets no pair, and B2 refuses it.
//
// The config bucket's key pair is in the environment, not a file - a file
// cannot name the key it is itself read with - so a bucket_keys entry for it
// is ignored. Everything filed beside the config is read with it: the
// infrastructure file, the Google credentials, the key overrides.
func bucketCredentials(bucketName string) (string, string) {
	if bucketName != "" && bucketName == configBucketName() {
		return os.Getenv("BAN_CONFIG_KEY"), os.Getenv("BAN_CONFIG_SECRET")
	}
	creds := Infrastructure().BucketKeys[bucketName]
	return creds.AccessKey, creds.AccessSecret
}

// newB2ClientFor builds a B2 client for the named bucket with its credentials.
func newB2ClientFor(ctx context.Context, bucketName string) (*simplecloud.B2Bucket, error) {
	key, secret := bucketCredentials(bucketName)
	return simplecloud.NewB2Client(ctx, key, secret, bucketName)
}

// bucketConcurrentReads is how many parallel range requests a B2 read uses.
// It is sized for the datastore, much the largest thing read this way; blazer
// only splits an object big enough to be worth splitting, so a small file
// costs nothing for it.
const bucketConcurrentReads = 20

// bucketResolver gives simplecloud.Open a B2 bucket built with the key pair
// this deployment holds for that bucket name, and leaves every other scheme to
// Open's own backends.
//
// A resolver rather than a WithB2Credentials pair because the credentials are
// chosen by bucket name, and nothing knows the bucket until Open has parsed
// the path - which is the whole point of handing it the path.
func bucketResolver(ctx context.Context, scheme, host string) (simplecloud.Reader, error) {
	if scheme != "b2" {
		return nil, nil
	}
	bucket, err := newB2ClientFor(ctx, host)
	if err != nil {
		return nil, err
	}
	bucket.ConcurrentDownloads = bucketConcurrentReads
	return bucket, nil
}

// openBucketPath opens a path for reading, whatever it names: a local file, a
// bucket URL, an https one. The scheme picks the backend, so a caller needs
// neither a bucket of its own nor an opinion about which one - it hands over
// the path it was configured with and reads what comes back.
func openBucketPath(ctx context.Context, path string) (io.ReadCloser, error) {
	return simplecloud.Open(ctx, path,
		simplecloud.WithResolver(bucketResolver),
		simplecloud.WithHTTPClient(cleanhttp.DefaultClient()))
}

// openBucketWriter opens a path for writing. simplecloud.Open covers reads
// only - a writer needs a backend that can write, which not every scheme it
// reads from can - so the scheme switch survives here, for the two a
// deployment keeps anything writable under.
func openBucketWriter(ctx context.Context, path string) (io.WriteCloser, error) {
	bucket, err := writableBucket(ctx, path)
	if err != nil {
		return nil, err
	}
	return simplecloud.InitWriter(ctx, bucket, path)
}

// writableBucket returns the backend for a path that is read and written.
func writableBucket(ctx context.Context, path string) (simplecloud.ReadWriter, error) {
	u, err := url.Parse(path)
	if err != nil {
		return nil, err
	}

	switch u.Scheme {
	case "":
		return &simplecloud.FileBucket{}, nil
	case "b2":
		return newB2ClientFor(ctx, u.Host)
	default:
		return nil, fmt.Errorf("cannot write to %q: unsupported scheme %q", path, u.Scheme)
	}
}

// bucketModTimeTimeout bounds the lookup of a datastore's modification time,
// so a bucket that hangs cannot stall the datastore load that asked.
const bucketModTimeTimeout = 15 * time.Second

// bucketPathModTime is when the object path names was last modified, false
// where that cannot be known: a local file answers its mtime and a b2 object
// the time its bucket lists it with (the uploader's, else the upload's),
// resolved by bucketResolver as openBucketPath does. An s3, gs or https path,
// or any failure, answers false, and the caller falls back to the load time.
func bucketPathModTime(ctx context.Context, path string) (time.Time, bool) {
	return bucketPathModTimeWith(ctx, bucketModTimeTimeout, bucketResolver, path)
}

// bucketPathModTimeWith is bucketPathModTime with its timeout and its bucket
// resolver handed in, so a test can stand in for a bucket that hangs.
func bucketPathModTimeWith(ctx context.Context, timeout time.Duration, resolve simplecloud.BucketResolver,
	path string) (time.Time, bool) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	u, err := url.Parse(path)
	if err != nil || u.Host == "" {
		// The local file simplecloud.Open reads.
		local, _, _ := strings.Cut(path, "?")
		info, err := os.Stat(local)
		if err != nil {
			return time.Time{}, false
		}
		return info.ModTime(), true
	}
	bucket, err := resolve(ctx, u.Scheme, u.Host)
	if err != nil || bucket == nil {
		return time.Time{}, false
	}
	lister, ok := bucket.(simplecloud.Lister)
	if !ok {
		return time.Time{}, false
	}
	key := strings.TrimLeft(u.Path, "/")
	for object, err := range lister.List(ctx, key) {
		if err != nil {
			return time.Time{}, false
		}
		if object.Key == key {
			return object.LastModified, !object.LastModified.IsZero()
		}
	}
	return time.Time{}, false
}
