import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';

const source = readFileSync(new URL('../js/search-grid.js', import.meta.url), 'utf8');

function el(attrs = {}, rect = {}) {
    const a = { ...attrs };
    const on = {};
    const c = new Set();
    return {
        a, c, on, offsetHeight: 50,
        getAttribute: (k) => a[k],
        setAttribute: (k, v) => { a[k] = v; },
        classList: { toggle: (k, v) => (v ? c.add(k) : c.delete(k)), add: (k) => c.add(k) },
        addEventListener: (type, fn) => { on[type] = fn; },
        getBoundingClientRect: () => ({ top: 0, bottom: 0, ...rect }),
    };
}

// load runs the script over a page of three cards opened on view, scrolled
// to scrollY, with the cookie holding saved.
function load({ view = 'rows', saved = '', scrollY = 0, tiles } = {}) {
    const lists = {
        '.result-tile': tiles || [el({}, { top: -200, bottom: 60 }), el({}, { top: 500, bottom: 300 }), el({}, { top: 900, bottom: 600 })],
        '.result-header': [el({}, { top: 77 }), el({}, { top: 1077 }), el({}, { top: 2077 })],
        '.result-body': [el({}, { bottom: -10 }), el({}, { bottom: 90 }), el({}, { bottom: 900 })],
    };
    const results = el({ 'data-view': view });
    results.querySelectorAll = (sel) => lists[sel];
    const toggle = el();
    const document = {
        getElementById: () => toggle,
        querySelector: (sel) => (sel === '.navbar-v2' ? el({}, { bottom: 56 }) : results),
    };
    const cookies = [];
    const scrolls = [];
    const window = { scrollY, scrollTo: (x, y) => scrolls.push(y) };
    new Function('document', 'window', 'setCookie', 'getCookie', source)(
        document, window, (...c) => cookies.push(c), () => saved);
    return { results, toggle, cookies, scrolls };
}

test('the switch shows the other view, marks the button and is remembered', () => {
    const p = load();
    p.toggle.on.click();
    expect(p.results.a['data-view']).toBe('grid');
    expect(p.toggle.a['aria-pressed']).toBe('true');
    expect(p.toggle.c.has('active')).toBe(true);
    p.toggle.on.click();
    expect(p.results.a['data-view']).toBe('rows');
    expect(p.cookies).toEqual([['SearchResultsView', 'grid', 1000], ['SearchResultsView', 'rows', 1000]]);
});

test('the card at the top stays there: the third row is the third tile, the second tile the second row', () => {
    const rows = load({ scrollY: 2000 });
    rows.toggle.on.click();
    expect(rows.scrolls).toEqual([0, 900 - 77]);
    const grid = load({ view: 'grid', scrollY: 400 });
    grid.toggle.on.click();
    expect(grid.scrolls).toEqual([0, 1077 - 77]);
    const above = [-900, -600, -300].map((top) => el({}, { top, bottom: top + 250 }));
    const past = load({ view: 'grid', scrollY: 4000, tiles: above });
    past.toggle.on.click();
    expect(past.scrolls).toEqual([0, 2077 - 77]);
});

test('a page drawn before the last switch opens on the saved view', () => {
    expect(load({ view: 'rows', saved: 'grid' }).results.a['data-view']).toBe('grid');
    expect(load({ view: 'grid', saved: 'nonsense' }).results.a['data-view']).toBe('grid');
});

test('the first click on a blurred image shows it instead of opening the card', () => {
    const p = load({ view: 'grid' });
    const art = el();
    let prevented = 0;
    const click = (hit) => p.results.on.click({ target: { closest: () => hit }, preventDefault: () => { prevented++; } });
    click(art);
    expect(art.c.has('cw-revealed')).toBe(true);
    click(null);
    expect(prevented).toBe(1);
});
