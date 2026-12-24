package salesvelocity

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/mtgban/go-mtgban/matcher"
)

// TestGradedSalesLive loads the graded sales from the newspaper as production
// does and prints what each filter dropped, with samples to read, and the
// snapshot's heap, then what the builder kept and dropped of the auction rows
// alone. Read-only, and skipped unless asked for:
//
//	NEWSPAPER_LIVE=1 NEWSPAPER_LIVE_CONFIG=<absolute path> POKEMON_PATH=<absolute path> go test ./internal/salesvelocity -run TestGradedSalesLive -v
func TestGradedSalesLive(t *testing.T) {
	b, db := liveNewspaperFor(t, matcher.GamePokemon, cmp.Or(os.Getenv("POKEMON_PATH"), "../../pokemon.json"))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := heap()
	start := time.Now()
	gb := newGradedBuilder(CardMatcher(b), cardFacts(b), time.Now())
	_, unavailable, err := readGraded(ctx, db, "Pokemon", gb)
	if err != nil {
		t.Fatal(err)
	}
	if unavailable != "" {
		fmt.Println(unavailable)
	}
	took := time.Since(start)
	var catchAll []string
	for cardID, card := range gb.cards {
		if card.catalog.number != "" && card.sales >= catchAllSales && float64(card.named) < catchAllShare*float64(card.sales) {
			co, _ := b.GetUUID(cardID)
			catchAll = append(catchAll, fmt.Sprintf("%s %s [%s]: %d of %d titles carry its number", co.Name, co.Number, co.Edition, card.named, card.sales))
		}
	}
	slices.Sort(catchAll)
	snap := gb.snapshot()
	numbers, st := gb.catalog, gb.st
	var doubtful []string
	for cardID, card := range snap.Cards {
		for slab, grade := range card.Grades {
			for _, sold := range grade.Sales {
				if sold.Doubtful {
					co, _ := b.GetUUID(cardID)
					doubtful = append(doubtful, fmt.Sprintf("%s [%s] %s 10: $%d", co.Name, co.Edition, slab.Grader, sold.Cents/100))
				}
			}
		}
	}
	gb = nil
	after := heap()

	fmt.Printf("%s\nread in %s, snapshot heap %.1f MB\n\n", st.report(len(snap.Cards)), took.Round(time.Millisecond), float64(after-before)/1e6)

	// Samples of the sales the number check drops, split by whether only
	// the total disagrees.
	rows, err := db.QueryContext(ctx, GradedQuery, "Pokemon", GradedSince)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	match := CardMatcher(b)
	var totalOnly, otherDigits, foreign, lots, guessed, reprints []string
	var totalOnlyCount, otherDigitsCount int
	for rows.Next() {
		var row gradedRow
		err := row.scan(rows, false)
		if err != nil {
			t.Fatal(err)
		}
		cardID := match(row.ProductID, row.Printing)
		if cardID == "" {
			continue
		}
		title := cleanTitle(row.Title)
		n := numbers(cardID)
		switch {
		case titleForeign.MatchString(title) && !n.nonEnglish:
			foreign = append(foreign, title)
			continue
		case titleLot.MatchString(title):
			lots = append(lots, title)
			continue
		case row.PrintingSource == "default" && contradicts(title, row.Printing):
			guessed = append(guessed, row.Printing+" | "+title)
			continue
		case n.namesReprint(title):
			co, _ := b.GetUUID(cardID)
			reprints = append(reprints, fmt.Sprintf("%s [%s] | %s", co.Name, co.Edition, title))
			continue
		}
		found := titleNumbers(row.Title)
		if n.number == "" || len(found) == 0 || slices.ContainsFunc(found, n.fits) {
			continue
		}
		co, _ := b.GetUUID(cardID)
		line := fmt.Sprintf("%s %s/%s [%s] | %s", co.Name, co.Number, co.SetTotal, co.Edition, row.Title)
		sameDigits := slices.ContainsFunc(found, func(f printedNumber) bool { return f.number == n.number })
		if sameDigits {
			totalOnlyCount++
			totalOnly = append(totalOnly, line)
		} else {
			otherDigitsCount++
			otherDigits = append(otherDigits, line)
		}
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	sample := func(name string, n int, lines []string) {
		rand.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
		fmt.Printf("%s: %d\n", name, n)
		for _, line := range lines[:min(25, len(lines))] {
			fmt.Println("  ", line)
		}
		fmt.Println()
	}
	fmt.Println("dropped as catch-all:")
	for _, line := range catchAll {
		fmt.Println("  ", line)
	}
	fmt.Println()
	sample("another language", len(foreign), foreign)
	sample("lots", len(lots), lots)
	sample("against their guessed printing", len(guessed), guessed)
	sample("the card's reprint", len(reprints), reprints)
	sample("doubtful", len(doubtful), doubtful)
	sample("same digits, another total", totalOnlyCount, totalOnly)
	sample("other digits", otherDigitsCount, otherDigits)
	if unavailable == "" {
		liveAuctionSources(ctx, t, b, db)
	}
	runtime.KeepAlive(snap)
}

// liveAuctionSources reads our auction sales and prints,
// per house, how many the builder kept and dropped and why, after checking
// the catalog and the crawl hold Pokemon under the names the reads pass.
func liveAuctionSources(ctx context.Context, t *testing.T, b *matcher.Backend, db *sql.DB) {
	t.Helper()
	var catalog, crawl bool
	name, _ := AuctionGame("Pokemon")
	err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM tcgplayerproductinfomodel WHERE game_name = $1),
	                                       EXISTS (SELECT 1 FROM auctionsalemodel WHERE game = $2)`, "Pokemon", name).Scan(&catalog, &crawl)
	if err != nil {
		t.Fatal(err)
	}
	if !catalog || !crawl {
		t.Errorf("Pokemon in the catalog %v, %q in the auction crawl %v; want both", catalog, name, crawl)
	}

	rows, err := readAuctionGraded(ctx, db, "Pokemon")
	if err != nil {
		t.Fatal(err)
	}
	bySource := map[string][]gradedRow{}
	for _, row := range rows {
		bySource[row.Source] = append(bySource[row.Source], row)
	}
	now := time.Now()
	for _, source := range slices.Sorted(maps.Keys(bySource)) {
		gb := newGradedBuilder(CardMatcher(b), cardFacts(b), now)
		for _, row := range bySource[source] {
			gb.add(row)
		}
		snap := gb.snapshot()
		fmt.Printf("auction sales of %s: %s\n", source, gb.st.report(len(snap.Cards)))
		if problem := gb.st.problem(); problem != "" {
			fmt.Printf("auction sales of %s: %s\n", source, problem)
		}
		if gb.st.kept == 0 {
			t.Errorf("kept none of %d auction sales of %s", gb.st.rows, source)
		}
	}
}

// TestGradedSalesLiveSkipsAGameWithNone loads a game the newspaper has no
// slab sales for, a made-up one no table can hold: the existence checks
// answer and the full reads never run, leaving an empty snapshot. Read-only,
// and skipped like TestGradedSalesLive.
func TestGradedSalesLiveSkipsAGameWithNone(t *testing.T) {
	b, db := liveNewspaperFor(t, matcher.GamePokemon, cmp.Or(os.Getenv("POKEMON_PATH"), "../../pokemon.json"))
	const game = "No Such Game"
	auctionGames[game] = "No-Such-Game"
	t.Cleanup(func() { delete(auctionGames, game) })
	var s GradedStore
	start := time.Now()
	result, problem := s.Load(context.Background(), db, b, game, time.Now())
	took := time.Since(start)
	snap := s.Snapshot()
	if result != "" || problem != "" || snap == nil || len(snap.Cards) != 0 {
		t.Fatalf("result %q, problem %q, snapshot %+v; want an empty one and nothing to report", result, problem, snap)
	}
	fmt.Printf("a game with no slab sales: answered in %s\n", took.Round(time.Millisecond))
}
