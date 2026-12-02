package timeseries

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestBuildTCGProductsUpsertQuery(t *testing.T) {
	products := []TCGProduct{
		{ProductID: 454229, CategoryID: 71, GroupID: 17690, Name: "Cruella De Vil", Number: "4", Rarity: "Promo"},
		{ProductID: 454231, CategoryID: 71, GroupID: 17690, Name: "Genie"},
	}
	q, args := buildTCGProductsUpsertQuery(products)
	if len(args) != len(products)*tcgProductColsPerRow {
		t.Errorf("got %d args, want %d", len(args), len(products)*tcgProductColsPerRow)
	}
	if !strings.Contains(q, "ON CONFLICT (product_id) DO UPDATE SET") {
		t.Errorf("query missing conflict target:\n%s", q)
	}
	if !strings.Contains(q, "synced_at   = now()") {
		t.Errorf("query should refresh synced_at:\n%s", q)
	}
	last := fmt.Sprintf("$%d", len(products)*tcgProductColsPerRow)
	if !strings.Contains(q, last) {
		t.Errorf("query missing final placeholder %s:\n%s", last, q)
	}
}

func TestDedupeTCGProducts(t *testing.T) {
	products := []TCGProduct{
		{ProductID: 454229, Name: "Cruella De Vil"},
		{ProductID: 454231, Name: "Genie"},
		{ProductID: 454229, Name: "Cruella De Vil (corrected)"}, // dup product_id: last wins
	}
	got := dedupeTCGProducts(products)
	if len(got) != 2 {
		t.Fatalf("got %d products, want 2: %+v", len(got), got)
	}
	if got[0].ProductID != 454229 || got[0].Name != "Cruella De Vil (corrected)" {
		t.Errorf("row 0 = %+v, want product 454229 with the last name", got[0])
	}
	if got[1].ProductID != 454231 {
		t.Errorf("row 1 = %+v, want product 454231", got[1])
	}
}

func TestTCGProductsReadOnly(t *testing.T) {
	c := &Client{readOnly: true}
	ctx := context.Background()
	if n, err := c.UpsertTCGProducts(ctx, []TCGProduct{{ProductID: 1}}, 0); err != nil || n != 0 {
		t.Errorf("read-only UpsertTCGProducts = (%d, %v), want (0, nil)", n, err)
	}
	if err := c.EnsureTCGProductsSchema(ctx); err != nil {
		t.Errorf("read-only EnsureTCGProductsSchema err = %v, want nil", err)
	}
}

// Catalog rows upsert and read back, a repeated product id last wins and a
// later sync overwrites, an unknown id reads nothing, and a read-only client
// writes nothing.
func TestTCGProductsLive(t *testing.T) {
	c := scratchClient(t)
	ctx := context.Background()
	if err := c.EnsureTCGProductsSchema(ctx); err != nil {
		t.Fatalf("EnsureTCGProductsSchema: %v", err)
	}
	t.Cleanup(func() { _, _ = c.db.ExecContext(ctx, `DELETE FROM tcg_products WHERE product_id IN (990010, 990011)`) })

	full := TCGProduct{ProductID: 990010, CategoryID: 71, GroupID: 5, Name: "New", CleanName: "new", Number: "4", Rarity: "Promo", ImageURL: "i", URL: "u", ModifiedOn: "2026-01-01"}
	bare := TCGProduct{ProductID: 990011, CategoryID: 71, GroupID: 5, Name: "Bare"}
	n, err := c.UpsertTCGProducts(ctx, []TCGProduct{{ProductID: 990010, CategoryID: 71, GroupID: 5, Name: "Old"}, bare, full}, 1)
	if err != nil || n != 2 {
		t.Fatalf("UpsertTCGProducts = %d, %v; want 2 rows", n, err)
	}
	read := func(id int, want TCGProduct, wantOK bool) {
		t.Helper()
		got, ok, err := c.GetTCGProduct(ctx, id)
		if err != nil || ok != wantOK || got != want {
			t.Errorf("GetTCGProduct(%d) = %+v %v %v; want %+v %v", id, got, ok, err, want, wantOK)
		}
	}
	read(990010, full, true)
	read(990011, bare, true)
	read(990012, TCGProduct{}, false)

	renamed := full
	renamed.Name = "Renamed"
	if _, err := c.UpsertTCGProducts(ctx, []TCGProduct{renamed}, 0); err != nil {
		t.Fatalf("UpsertTCGProducts: %v", err)
	}
	read(990010, renamed, true)

	cfg := liveConfig(t)
	cfg.ReadOnly = true
	ro, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient read-only: %v", err)
	}
	t.Cleanup(func() { _ = ro.Close() })
	n, err = ro.UpsertTCGProducts(ctx, []TCGProduct{full}, 0)
	if !ro.ReadOnly() || n != 0 || err != nil || ro.EnsureTCGProductsSchema(ctx) != nil {
		t.Errorf("a read-only client wrote: ReadOnly %v, %d rows, %v", ro.ReadOnly(), n, err)
	}
	read(990010, renamed, true)
}
