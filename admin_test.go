package main

import (
	"context"
	"testing"
)

func TestGenerateAPIKeyMatchesApisig(t *testing.T) {
	withAPIUserSecret(t, "golden@example.com", goldenSecret)

	// Duration 0 means no Expires, so the output is deterministic.
	got, err := generateAPIKey(context.Background(), "golden@example.com", "ALL_ACCESS", "all", 0)
	if err != nil {
		t.Fatal(err)
	}
	want := "QVBJPUFMTF9BQ0NFU1MmQVBJbW9kZT1hbGwmU2lnbmF0dXJlPU1tY0ZWZjBOMlBySzNvOHprOU81WWREcXo0ZyUzRCZVc2VyRW1haWw9Z29sZGVuJTQwZXhhbXBsZS5jb20="
	if got != want {
		t.Errorf("generateAPIKey:\n got %q\nwant %q", got, want)
	}
}

func TestGenerateAPIKeyRejectsUnexpiredDemoKey(t *testing.T) {
	if _, err := generateAPIKey(context.Background(), DefaultAPIDemoUser, "ALL_ACCESS", "all", 0); err == nil {
		t.Fatal("generateAPIKey accepted a no-expiration demo key")
	}
}
