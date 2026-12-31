import { expect, test } from 'bun:test';

globalThis.self = globalThis;
// Another file's document stand-in may be here, with no addEventListener.
const standIn = globalThis.document;
delete globalThis.document;
await import('../js/search-folds.js');
if (standIn) globalThis.document = standIn;
const { onToggle } = globalThis.SearchFolds;

// fold is a details of the page, counting the times it is scrolled to.
function fold(cls, open) {
    return {
        open: open,
        scrolled: [],
        matches: function (selector) { return selector.split(', ').indexOf('.' + cls) >= 0; },
        scrollIntoView: function (options) { this.scrolled.push(options); },
    };
}

test('a fold closing is brought back into view, one opening or of another kind is left', () => {
    for (const [cls, open, want] of [
        ['sales-more', false, 1],
        ['sales-more-grades', false, 1],
        ['ebay-more', false, 1],
        ['ebay-more', true, 0],
        ['sales-velocity', false, 0],
    ]) {
        const el = fold(cls, open);
        onToggle({ target: el });
        expect([cls, open, el.scrolled.length]).toEqual([cls, open, want]);
        // nearest, so a fold still in view does not move the page
        if (want) expect(el.scrolled[0]).toEqual({ block: 'nearest', inline: 'nearest' });
    }
});
