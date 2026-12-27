package main

import (
	"strings"

	"github.com/mtgban/go-mtgban/matcher"
)

// numbersSnapshot accelerates exact collector-number filters. The keys are
// the fields those filters compare, already normalized by the datastore
// loader. No game-specific normalization belongs in this snapshot.
type numbersSnapshot struct {
	loose  map[string][]string
	strict map[string][]string
	// lettered holds the numbers printed with their set total and no digit
	// in either, "r/rgb", which typesSetTotal takes for a name.
	lettered map[string]bool
}

func newNumbersSnapshot(b *matcher.Backend) *numbersSnapshot {
	all := b.GetUUIDs()
	numbers := &numbersSnapshot{
		loose:    make(map[string][]string),
		strict:   make(map[string][]string),
		lettered: make(map[string]bool),
	}
	for _, uuid := range all {
		co, err := b.GetUUID(uuid)
		if err != nil {
			continue
		}
		loose := strings.ToLower(co.PlainNumber)
		numbers.loose[loose] = append(numbers.loose[loose], uuid)
		strict := strings.ToLower(co.Number)
		numbers.strict[strict] = append(numbers.strict[strict], uuid)
		if co.SetTotal != "" && !strings.ContainsAny(strict+co.SetTotal, "0123456789") {
			numbers.lettered[strict+"/"+plainTotal(co.SetTotal)] = true
		}
	}
	return numbers
}

// typesSetTotal reports whether a word in a query is a number written with
// its set total, one without a digit, "R/RGB", only when a card prints it.
func (numbers *numbersSnapshot) typesSetTotal(token string) bool {
	return typesSetTotal(token) || numbers != nil && numbers.lettered[strings.ToLower(token)]
}
