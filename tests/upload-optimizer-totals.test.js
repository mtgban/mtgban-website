import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';

const read = (name) => readFileSync(new URL('../js/' + name, import.meta.url), 'utf8');
// wireLoadLists is left out: what it sends has its own test
const source = read('load-lists.js') + '\nwireLoadLists = () => {};\n' + read('upload-optimizer.js');

function text() {
    return { textContent: '' };
}

// A store's optimizer section as templates/upload.html lays it out: its rows
// with their offer and quantity, the count and total in its header, and its
// entry in the list above the stores. A leftover section is Not bought's.
function load(rows, leftovers = false) {
    const trs = rows.map(([price, qty, limit], idx) => ({
        dataset: { optId: 'card', optPrice: String(price), loadQty: String(qty), loadIdx: String(idx), ...(limit && { loadLimit: String(limit) }) },
        classList: {
            removed: false,
            contains(c) { return c === 'opt-removed' && this.removed; },
        },
    }));
    const count = text();
    const total = text();
    const share = { hidden: false };
    const section = {
        id: leftovers ? 'opt-not-bought' : 'opt-CK',
        classList: { contains: (c) => leftovers && c === 'opt-leftovers' },
        querySelectorAll: () => trs,
        querySelector: (sel) => ({ '.opt-count': count, '.opt-total': total, '.opt-share-btn': share })[sel],
    };
    const tocStats = text();
    const tocTotal = text();
    const toc = (href, stats, sum) => ({
        getAttribute: () => href,
        querySelector: (sel) => ({ '.toc-stats': stats, '.toc-total': sum })[sel],
    });
    const otherStats = text();
    const document = {
        querySelectorAll: (sel) => sel === '.opt-toc-item'
            ? [toc('#opt-SCG', otherStats, text()), toc('#opt-CK', tocStats, tocTotal)]
            : [],
        listeners: {},
        addEventListener(type, fn) { this.listeners[type] = fn; },
    };
    const updateOptTotals = new Function('window', 'document',
        source + '\nreturn updateOptTotals;')({}, document);
    const untick = (n) => { trs[n].classList.removed = true; };
    // A tick change as the page sends it, from a checkbox in a section or not
    const change = (inSection) => document.listeners.change({
        target: { closest: (sel) => (inSection && sel === '.opt-store' ? section : null) },
    });
    return { update: () => updateOptTotals(section), change, untick, count, total, share, tocStats, tocTotal, otherStats };
}

test('unticking a row takes its copies and offer off the store', () => {
    const t = load([[2.5, 4], [1.25, 1], [10, 1]]);
    t.update();
    expect([t.count.textContent, t.total.textContent]).toEqual(['3 cards (6 total)', '$ 21.25']);
    t.untick(0);
    t.update();
    expect([t.count.textContent, t.total.textContent]).toEqual(['2 cards', '$ 11.25']);
    expect([t.tocStats.textContent, t.tocTotal.textContent]).toEqual(['2 cards', '$ 11.25']);
    expect(t.otherStats.textContent).toBe('');
});

// Two conditions of a card, the rows in order, against the 8 its buylist takes
test('copies past the limit of a buylist are not counted', () => {
    const t = load([[2, 6, 8], [1, 4, 8], [10, 1]]);
    t.update();
    expect([t.count.textContent, t.total.textContent]).toEqual(['3 cards (9 total)', '$ 24.00']);
    t.untick(0);
    t.update();
    expect([t.count.textContent, t.total.textContent]).toEqual(['2 cards (5 total)', '$ 14.00']);
});

test('a store left with one card, or none, says so', () => {
    const t = load([[3, 2], [1, 1]]);
    t.untick(1);
    t.update();
    expect([t.count.textContent, t.total.textContent]).toEqual(['1 card (2 total)', '$ 6.00']);
    t.untick(0);
    t.update();
    expect([t.count.textContent, t.total.textContent]).toEqual(['0 cards', '$ 0.00']);
});

test('a store with no ticked card has no share button, and gets it back', () => {
    const t = load([[3, 2]]);
    t.update();
    expect(t.share.hidden).toBe(false);
    t.untick(0);
    t.update();
    expect(t.share.hidden).toBe(true);
});

test('a tick change in a store recounts it, and one elsewhere does not', () => {
    const t = load([[2.5, 4], [1.25, 1]]);
    t.untick(1);
    t.change(false);
    expect(t.count.textContent).toBe('');
    t.change(true);
    expect([t.count.textContent, t.total.textContent]).toEqual(['1 card (4 total)', '$ 10.00']);
    expect([t.tocStats.textContent, t.tocTotal.textContent]).toEqual(['1 card (4 total)', '$ 10.00']);
});

// Not bought counts its ticked cards with no copies, as the page draws it,
// and keeps its share button while one is ticked.
test('a leftover section counts its ticked cards alone', () => {
    const t = load([[0, 4], [0, 1]], true);
    t.update();
    expect(t.count.textContent).toBe('2 cards');
    t.untick(0);
    t.update();
    expect([t.count.textContent, t.share.hidden]).toEqual(['1 card', false]);
    t.untick(1);
    t.update();
    expect([t.count.textContent, t.share.hidden]).toEqual(['0 cards', true]);
});
