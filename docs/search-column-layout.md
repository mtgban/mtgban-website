# How the search page's two columns are laid out

The search page is a two-column grid: a fixed sidebar holding the card and
its boxes, and a scrolling results column. Almost every rule in
`css/search.css` that sets a height, a top or a padding on either column is
load-bearing for something non-obvious, and several of them have been
"simplified" into bugs more than once.

This is the design and, more importantly, the reasoning — the numbers are
easy to re-derive, the reasons are not. `tests/offline/search-sticky-offsets.test.js`
pins the parts that can be checked without a browser; this file covers the
rest.

## One line governs the top of the page

A result header is `position: sticky` under the navbar, and
`.result-header-cover` paints the band between the two so nothing shows
through as a header pins. These have to agree on where that
line is:

| what | rule | must be |
|---|---|---|
| where the results column starts | `.search-layout` `margin-top` | `--nav-height` (the negative margin removes `--content-padding-slack`) |
| where the fixed sidebar starts | `--search-sidebar-top` | `--nav-height`, *without* the slack |
| the column's top padding | `.search-results` `padding-top` | `--result-cover-height` |

The negative margin only works while `.page-content` pads by the slack.
`main.css` drops the slack on a narrow window, so the search page restates the
padding: without it the grid starts a slack above the navbar, and the
sticky sort bar, pinned on the line, covers that much of the results.

**A sticky offset never moves anything else.** A header whose static
position sits *above* its own sticky `top` is painted lower than the space it
left behind, and covers whatever follows it — the variant row — by exactly
that difference, permanently, from load. That was an 11px fold: the column
padded 10px against a header offset of `nav + 21px`. The padding and the
cover's height are one token now so they cannot drift apart.

The tempting fix for the two columns not lining up is to add the slack to
`--search-sidebar-top`. That lines them up by pushing the results column down
into the drift instead, giving every header that much scroll to travel
through before it catches. **Bring the sidebar up to the line, never the
results column down to meet it.**

## The page is as wide as its contents need

`--search-page-width` is 1288px, or the window when that is narrower. In a
wider window the side margins take the rest: past that width the results
only gain empty space between a store's name and its price. In a narrowing
window the margins go first, and only then does the results column narrow.

1288px is the sidebar, the paddings and 930px of results: 200px of sales and
two offers columns of 365px. A whole row needs about 380px for the longest
store name beside two four-digit prices, and about 315px for a cheap card.

From there the results change in one direction only, each step giving the
rows less than the one before (`css/search-rows.css`):

1. under 840px, two offers columns of 320px, the Sales column goes behind the
   Buyers header's switch. A cheap card's rows still fit there; beside
   four-digit prices the longest store names are cut short;
2. under 684px what follows a price stacks under it;
3. under 560px the columns stack, and the rows, a column each, are whole
   again;
4. under an 800px window the sidebar goes, card and all.

The rows close up by the `search-rows` container, which `.search-results`
answers to except where it holds one column with room for whole rows
(413-890px windows). A phone's list closes up at 480px, and beside the card
the results get that narrow too.

**Don't close the rows up while the Sales column is still there.** Tucking the
sales away gives the offers their room back, so the rows would open again a
little further down, and close again after that.

A page with Live Auctions has three full columns of offers, which close up at
1100px, so its cap is 1462px. Move a breakpoint or widen the sidebar and the
cap has to follow.

It is a percentage of whatever reads it, not `100vw`, which counts a
classic scrollbar and would push the grid under it. The grid, the fixed
sidebar, the footer and the offline banner all measure against the same width.

The fixed sidebar sits exactly over its grid column. Its left padding is the
right padding of `.search-results`, which is what centres the page: the card's
left edge and the results' right edge are equally far from the window's.

## The site footer runs under the results, not across them

The sidebar is `position: fixed` and reaches the viewport bottom, so a
full-bleed footer crosses it at the end of every page. That used to be paid
for by reserving a strip the sidebar stopped short of, plus a `z-index` to
win where they still met — 90px of column given up at every scroll position
to protect one.

The footer is indented past the sidebar column instead
(`margin-left: calc(var(--search-sidebar-left) + var(--search-sidebar-width))`),
so the two never meet and the sidebar takes its full height.

`--search-footer-reserve` still exists, doing its *other* job: the grid's
floor is what the document must reach, and the footer comes after it, so
flooring the grid at the whole viewport pushes the footer below the fold by
its own height on every page with room to spare. Its value covers the two-line
case at the narrow end of this layout, where the indented column wraps the
disclosure sooner. **If the footer ever goes full-bleed again, the sidebar's
height has to give the strip back.**

`--search-sidebar-left` / `--search-sidebar-width` are declared once on
`body:has(.search-layout, .search-landing)`, which the grid, the fixed
sidebar and the footer all inherit from; the landing's panes take their
`--search-page-width` there too. Separate copies of the same centring arithmetic could drift
apart silently.

## The sidebar is a stack that degrades in a stated order

The boxes, on one gap: the card and its edition icons, Available In,
then Export/Upload, then the link to the card's graded copies or back to its
singles. The Graded page puts its Sales Velocity card in
Available In's place; it holds one row and never needs to shrink.

**The card never resizes.** It is the one thing here that cannot be made
smaller without making it worse, and because a replaced element's size is
content-driven, shrinking it happens in jumps rather than smoothly. It is
`flex: 0 0 auto`.

What gives, in order:

1. **Available In shrinks.** Its list cap is gone, so it takes whatever
   room the column has and scrolls inside itself.
2. **The graded link goes**, the first box to be dropped.
3. **Available In collapses to its title bar** below a threshold. It is not
   removed: `AVAILABLE IN 7` still answers how many products there are, and
   presses open over Export for as long as it is open.
4. **Export goes**, and only when its own rows cannot all be drawn.
5. **The column scrolls**, with a visible scrollbar. A hidden scrollbar on a
   cut-off list is exactly what reads as a bug.

### Why the thresholds are each box's own requirement

What else is in this column varies with the card — one result has a single
"Show all versions" link above these, another has three, plus Switch
Foil/Etched and MTGStocks. A threshold set for the busy case hides a box that
would have fitted comfortably in the quiet one; erring the other way costs at
worst a short scroll, which is reachable. So each threshold is what *that
box* needs, not a guess at the whole stack.

Two are set above it on purpose. Available In's: shown at exactly its floor,
the column has to scroll to hold it, which is worse than not showing it at
all. And the graded link's, which is what the boxes over it want plus its own
height, so that it is dropped before any of them.

### The one literal

`.sidebar-products-card` has a `min-height` in pixels — its title bar plus about
two rows. It cannot be derived: `auto` and `min-content` both floor a flex
item at
its **whole** content (every product the card knows, which pinned the card at
221px and made the column scroll 200px), and `auto` is collapsed to zero
anyway by the box's own `overflow: hidden`. Without a floor the box shrank
past its content to the 2px of border left over — the same "clipped sliver"
the collapse exists to prevent, reached from the other side.

### `container-type: size` on `.sidebar-body`

The body is a size container so the boxes inside can be told how much room is
left under the card. `flex: 1 1 auto` with a basis that size containment fixes
at 0 means it is never anything but the leftover: it does not ask for room of
its own, and hiding something inside it cannot change its height, so there is
no loop between the queries and what they hide.

### Specificity

Every rule in the desktop stack is written from `.search-sidebar` rather than
on the class alone. The shared rules they override — the Available In card's
list cap among them — sit further down the file, so matching their
specificity would lose to them on source order.

## Floating panels are placed against the viewport

The editions overflow panel (`+52`) is `position: fixed`, placed by the script
that opens it.

**`overflow: hidden` makes a box a scroll container.** The panel used to hang
below the symbol row, absolutely positioned, which counted as
`.sidebar-pinned`'s scrollable overflow; focusing the panel's filter then made
the browser scroll that box to "reveal" it, carrying the card up out of the
column with no scrollbar to bring it back (`scrollHeight` 565 → 727,
`scrollTop` 18.5 on open). The panel's own lower half was clipped by the same
box.

Every box between such a panel and the viewport either is a scroll box or can
become one, so **the viewport is the only ancestor that cannot clip it** — and
placing it from script means it gets the room that is actually there rather
than a number guessed from the card's height. Focus is taken with
`preventScroll`, and `.sidebar-pinned` no longer clips what it has no need to
clip.

## Icon placeholders reserve the icon's box

The server renders `<i data-lucide="…">` and the bundle swaps it for an `<svg>`
a frame later. An unsized placeholder is a 0×0 box, so the row lays out at the
wrong size and jumps when the swap happens — the SORT row was 16px shorter and
its label 8px higher; the result star, whose row is right-aligned, slid the
whole strip 24px sideways.

**Every rule that sizes one of these icons must size its placeholder in the
same selector list**, which is the only way the two cannot disagree. The star
is the exception: its own selector out-specifies anything the narrow layout
could reasonably write, so the size travels as an inherited custom property
(`--qi-icon-size`) instead. A first attempt without that traded a 24px jump
for a 4px one in the other direction.

The image button beside it (`.qi-view-image`, visible only on a narrow window)
reads
the same token, for the same reason and one more: `.qi-actions` has already
shrunk the token by the width the button appears at, so a rule of its own
would have to repeat that number to avoid standing taller than the
star.

The rest of the site is paired the same way — `css/landing.css`,
`css/guide.css`, `css/screener.css`, `css/command-palette.css`,
`css/mobile.css`, `css/search-mobile.css` — and guarded by
`tests/offline/icon-placeholders.test.js`.

Raising a placeholder's specificity is not free, though. Spelling a pairing
`i[data-lucide]` rather than `i` adds an attribute to the selector, and
`.m-sort-pill i[data-lucide]` (0,2,1) then beats `.m-sort-pill .m-sort-dir`
(0,2,0), which is what sizes the sort arrow to 20px. The placeholder took the
pill's generic 18px instead, against a 20px icon: measured, a 2px jump that
moved 1240 elements. **Where a placeholder is already reached by a class of
its own, leave the pairing spelled `i`** — or size it through that class,
the way `.settings-section-chevron` and `.group-chevron` do, which needs no
pairing at all because one selector covers both states.

This reserves the room; it does not make the icons arrive sooner. The slots
are empty until the bundle lands, they just no longer shove anything.

## Measuring this

Eyeballing does not work here — several of these bugs are a handful of pixels,
and two of them were mis-diagnosed from screenshots before being measured.
Useful method:

- Read `getBoundingClientRect()` and `getComputedStyle()`, not the rendering.
- For "did I regress this?", load the previous stylesheet into the live page
  and re-measure the same points. That is how the padding under the results
  was shown to be identical to what it had always been.
- For jump-on-paint, swap the `<svg>` back to an `<i data-lucide>` and compare
  geometry; identical numbers either way means no jump.
- Sweep the sidebar's height (`.search-sidebar { height }`) rather than the
  window when checking the degradation order — it is the input the layout
  actually reads, and it can be stepped finely.
