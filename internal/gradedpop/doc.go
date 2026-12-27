// Package gradedpop holds how many copies of a card each grader has given each
// grade, for the headings of the Graded page and nothing else: the sources'
// terms let the site show the counts on its own pages, and forbid handing them
// out through an API, a feed or an export (docs/adr/0019-graded-population.md).
//
// The counts come from two sources, pokemonpricetracker's (on the Pokemon site
// alone) and the graders' own, read and checked each on its own and merged in
// that order: a slab shows the first source's count still young enough, and
// the second fills the rest.
package gradedpop
