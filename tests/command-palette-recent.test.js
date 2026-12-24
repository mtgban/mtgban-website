import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';

const source = readFileSync(new URL('../js/command-palette.js', import.meta.url), 'utf8');
const utils = readFileSync(new URL('../js/utils.js', import.meta.url), 'utf8');

// An element that takes any call or property the palette reaches for, and
// keeps what it was given: values set, listeners added, and one stable child
// per selector, so the input and the results list are the same object each
// time the palette looks them up.
function fakeElement() {
    const state = { value: '', innerHTML: '', textContent: '', style: {}, handlers: {}, children: {} };
    state.classList = { add() {}, remove() {}, toggle() {}, contains: () => false };
    state.addEventListener = (type, fn) => { state.handlers[type] = fn; };
    state.querySelector = sel => state.children[sel] || (state.children[sel] = fakeElement());
    state.querySelectorAll = () => [];
    // Anything else is another such element, which can also be called.
    return new Proxy(function () {}, {
        get(target, prop) {
            if (typeof prop === 'symbol') return undefined;
            if (!(prop in state)) state[prop] = fakeElement();
            return state[prop];
        },
        set(target, prop, value) { state[prop] = value; return true; },
        apply: () => fakeElement(),
    });
}

// Opens the palette's recent view over a stored list, or types text there,
// and presses a key (Enter by default) on its first row. Hands back the row's
// markup, where it went, and the list.
function runRecent(stored, key = { key: 'Enter' }, text = '<') {
    const values = new Map([['mtgban_recent_searches', JSON.stringify(stored)]]);
    const localStorage = {
        getItem: key => values.get(key) || null,
        setItem: (key, value) => values.set(key, value),
    };
    // The first element the palette makes is its overlay, which holds the
    // input and the results list.
    let overlay;
    const document = {
        body: fakeElement(),
        head: fakeElement(),
        activeElement: null,
        createElement: () => {
            const el = fakeElement();
            if (!overlay) overlay = el;
            return el;
        },
        getElementById: () => null,
        querySelector: () => null,
        querySelectorAll: () => [],
        addEventListener: () => {},
    };
    const location = { href: 'https://mtgban.test/search', origin: 'https://mtgban.test', pathname: '/search', search: '' };
    const window = {
        __BAN_PALETTE: { nav: [] },
        innerWidth: 1280,
        location,
        addEventListener: () => {},
    };
    const setTimeout = fn => { fn(); return 0; };
    new Function('window', 'document', 'localStorage', 'location', 'setTimeout', 'clearTimeout', utils + '\n' + source)(
        window, document, localStorage, location, setTimeout, () => {});

    const input = overlay.querySelector('#cp-input');
    input.value = text;
    input.handlers.input();
    const html = overlay.querySelector('#cp-results').innerHTML;
    input.handlers.keydown({ ...key, preventDefault() {} });
    return { html, href: location.href, searches: JSON.parse(values.get('mtgban_recent_searches')) };
}

test('a recent search run under a pinned bar runs again under it', () => {
    const { html, href, searches } = runRecent([{ q: 'bolt', sc: 's:sos', t: 1 }]);
    expect(html).toContain('Recent search in s:sos');
    expect(href).toBe('/search?q=bolt&scope=s%3Asos');
    expect(searches[0]).toMatchObject({ q: 'bolt', sc: 's:sos' });
});

test('a recent search with no bar runs by its query alone', () => {
    const { html, href, searches } = runRecent([{ q: 'bolt', t: 1 }]);
    expect(html).toContain('Recent search');
    expect(html).not.toContain('Recent search in');
    expect(href).toBe('/search?q=bolt');
    expect(searches[0].sc).toBeUndefined();
});

test('a sealed search runs again on the sealed page it was found on', () => {
    const stored = [{ q: 'Furby', u: '/sealed?q=Furby', img: 'furby.jpg', pinned: 5, t: 1, m: 1 }];
    const { href, searches } = runRecent(stored);
    expect(href).toBe('https://mtgban.test/sealed?q=Furby');
    expect(searches[0]).toMatchObject({ q: 'Furby', u: '/sealed?q=Furby', img: 'furby.jpg', pinned: 5 });
    expect(searches[0].m).toBeGreaterThan(1);
});

test('a stored link that leaves the site runs by its query instead', () => {
    for (const u of ['//evil.test/x', 'javascript:alert(1)', '/\\evil.test', '/\t/evil.test', '/\n/evil.test', '/\r/evil.test', 'https://evil.test/']) {
        const { href } = runRecent([{ q: 'bolt', u, t: 1 }]);
        expect(href).toBe('/search?q=bolt');
    }
});

test('a recent search reads as its label', () => {
    const { html } = runRecent([{ q: '0a1b2c3d-uuid', d: 'Lightning Bolt [LEA] {161}', t: 1 }]);
    expect(html).toContain('Lightning Bolt [LEA] {161}');
    expect(html).not.toContain('0a1b2c3d-uuid');
});

test('a pinned search typed again keeps its pin', () => {
    const { searches } = runRecent([{ q: 'forest', t: 2 }, { q: 'Swamp', pinned: 5, t: 1 }], undefined, 'swamp');
    expect(searches).toHaveLength(2);
    expect(searches[0]).toMatchObject({ q: 'swamp', pinned: 5 });
});

test('a new search past the limit drops the oldest unpinned one', () => {
    const stored = Array.from({ length: 15 }, (_, i) => ({ q: 'card ' + i, t: 15 - i }));
    stored[14].pinned = 5;
    const { searches } = runRecent(stored, undefined, 'swamp');
    expect(searches).toHaveLength(15);
    expect(searches[0].q).toBe('swamp');
    expect(searches.map(s => s.q)).toContain('card 14');
    expect(searches.map(s => s.q)).not.toContain('card 13');
});

test('a new search leaves a list full of pins as it was', () => {
    const stored = Array.from({ length: 15 }, (_, i) => ({ q: 'card ' + i, pinned: 15 - i, t: 15 - i }));
    const { searches } = runRecent(stored, undefined, 'swamp');
    expect(searches).toEqual(stored);
});

test('a removed search stays out of the list and stays removed', () => {
    const stored = [{ q: 'gone', del: 2, t: 1, m: 2 }, { q: 'bolt', t: 1 }];
    const { html, href, searches } = runRecent(stored);
    expect(html).not.toContain('gone');
    expect(href).toBe('/search?q=bolt');
    expect(searches.find(s => s.q === 'gone')).toMatchObject({ del: 2 });
});

test('removing a recent search leaves a tombstone for the sync', () => {
    const { searches } = runRecent([{ q: 'bolt', t: 1 }], { key: 'Delete', shiftKey: true });
    expect(searches).toHaveLength(1);
    expect(searches[0].q).toBe('bolt');
    expect(searches[0].del).toBeGreaterThan(0);
    expect(searches[0].m).toBe(searches[0].del);
});

test('the palette shows its toast in the one the guide already made', () => {
    const guideToast = { id: 'cp-toast' };
    const made = [];
    const document = {
        body: fakeElement(),
        head: fakeElement(),
        activeElement: null,
        createElement: () => { const el = fakeElement(); made.push(el); return el; },
        getElementById: id => (id === 'cp-toast' ? guideToast : null),
        querySelector: () => null,
        querySelectorAll: () => [],
        addEventListener: () => {},
    };
    const localStorage = { getItem: () => null, setItem() {} };
    const location = { href: 'https://mtgban.test/guide', origin: 'https://mtgban.test', pathname: '/guide', search: '' };
    const window = { __BAN_PALETTE: { nav: [] }, innerWidth: 1280, location, addEventListener: () => {} };
    new Function('window', 'document', 'localStorage', 'location', 'setTimeout', 'clearTimeout', utils + '\n' + source)(
        window, document, localStorage, location, () => 0, () => {});
    expect(made.filter(el => el.id === 'cp-toast')).toHaveLength(0);
});
