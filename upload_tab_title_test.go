package main

import "testing"

func TestUploadTabLabel(t *testing.T) {
	tests := []struct {
		query    string
		isFile   bool
		quantity int
		want     string
	}{
		{"File 1.csv", true, 10, "File 1"},
		{"collection.xlsx", true, 10, "collection"},
		{".csv", true, 10, ".csv"},
		{"Deck v1.2", false, 10, "Deck v1.2"},
		{"pasted text", false, 42, "42 cards"},
		{"hashes", false, 3, "3 cards"},
		{"a shared list", false, 7, "7 cards"},
		{"a shared list", false, 1, "1 card"},
		{"remote URL", false, 5, "5 cards"},
		{"A very long spreadsheet name indeed", false, 1, "A very long spreadsheet…"},
	}
	for _, tc := range tests {
		got := uploadTabLabel(tc.query, tc.isFile, tc.quantity)
		if got != tc.want {
			t.Errorf("uploadTabLabel(%q, %v, %d) = %q, want %q", tc.query, tc.isFile, tc.quantity, got, tc.want)
		}
	}
}
