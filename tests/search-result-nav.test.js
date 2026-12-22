import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';

const source = readFileSync(join(import.meta.dir, '..', 'js', 'search-result-nav.js'), 'utf8');

// A header fake carrying just what stickyOffset/the stuck-header scan
// need: a mutable top so a test can move the "page" between scrolls.
function makeHeader(top) {
    return {
        _top: top,
        getBoundingClientRect() { return { top: this._top }; },
        getClientRects() { return this.hidden ? [] : [{}]; },
    };
}

// Runs the real js/search-result-nav.js IIFE with a fake document/window.
// opts.pointerTarget is what document.elementFromPoint returns (null for
// "pointer over nothing"); its closest() must resolve to the row under it,
// the way a real descendant element's closest('.result-header, .result-body')
// would. opts.mx/opts.my seed __mx/__my, the globals search-sidebar.js's
// mousemove listener would otherwise maintain.
function load(headers, opts) {
    opts = opts || {};
    const listeners = { document: {}, window: {} };
    const navbar = { getBoundingClientRect: () => ({ height: 0 }) };
    const cover = { getBoundingClientRect: () => ({ height: 0 }) };
    const showHoverCalls = [];
    const tracked = [];

    const document = {
        querySelectorAll: sel => (sel === '.result-header' ? headers : []),
        querySelector: sel => {
            if (sel === '.navbar-v2') return navbar;
            if (sel === '.result-header-cover') return cover;
            return null;
        },
        getElementById: () => opts.searchbox || null,
        elementFromPoint: () => (opts.pointerTarget === undefined ? null : opts.pointerTarget),
        addEventListener: (ev, fn) => { listeners.document[ev] = fn; },
        body: {},
        activeElement: null,
    };
    const window = {
        addEventListener: (ev, fn) => { listeners.window[ev] = fn; },
        scrollBy: () => {},
        scrollTo: () => {},
        parent: null,
        location: { origin: 'http://localhost' },
        showHoverFor: (el, trusted) => { showHoverCalls.push([el, trusted]); },
        BAN: { track: (...a) => tracked.push(a) },
    };
    const getComputedStyle = () => ({ getPropertyValue: () => '0' });
    function MouseEvent(type, init) { this.type = type; Object.assign(this, init || {}); }
    const requestAnimationFrame = cb => cb();

    new Function('document', 'window', 'getComputedStyle', 'MouseEvent', 'requestAnimationFrame', '__mx', '__my',
        source)(document, window, getComputedStyle, MouseEvent, requestAnimationFrame, opts.mx, opts.my);

    return { listeners, showHoverCalls, tracked };
}

test('a scroll with the pointer over a row calls showHoverFor(row, true) once and not again for the same row', () => {
    const h0 = makeHeader(0);
    const h1 = makeHeader(500);
    const pointerEl = { closest: sel => (sel === '.result-header, .result-body' ? h0 : null) };
    const { listeners, showHoverCalls } = load([h0, h1], { pointerTarget: pointerEl, mx: 10, my: 10 });

    listeners.window.scroll();
    listeners.window.scroll();

    expect(showHoverCalls).toEqual([[h0, true]]);
});

test('a keyboard page calls showHoverFor with trusted=true', () => {
    const h0 = makeHeader(0);
    const h1 = makeHeader(500);
    const { listeners, showHoverCalls } = load([h0, h1], {});

    // search-sidebar.js's own capture-phase keydown listener (not
    // loaded here) would have just set __lastKey; PageDown is a
    // deliberate action on a known header, not that phantom.
    listeners.document.keydown({
        key: 'PageDown',
        target: { tagName: 'BODY' },
        preventDefault: () => {},
    });

    expect(showHoverCalls).toEqual([[h1, true]]);
});

// Any other key, a modifier above all, leaves the card under the pointer
// on show rather than the header last stuck under the bar.
test('a key other than PageUp/PageDown does not drive the sidebar', () => {
    const h0 = makeHeader(0);
    const h1 = makeHeader(500);
    const { listeners, showHoverCalls } = load([h0, h1], {});

    for (const key of ['Shift', 'Control', 'Alt', 'Meta', 'a']) {
        listeners.document.keydown({
            key,
            target: { tagName: 'BODY' },
            preventDefault: () => {},
        });
    }

    expect(showHoverCalls).toEqual([]);
});

test('a scroll with the pointer over nothing calls showHoverFor(stuckHeader, true) when the stuck header changes', () => {
    const h0 = makeHeader(0);
    const h1 = makeHeader(500);
    const { listeners, showHoverCalls } = load([h0, h1], { pointerTarget: null, mx: 10, my: 10 });

    listeners.window.scroll();
    expect(showHoverCalls).toEqual([[h0, true]]);

    // Same stuck header again: no repeat call.
    listeners.window.scroll();
    expect(showHoverCalls).toEqual([[h0, true]]);

    // The page moved on: the other header is stuck now.
    h0._top = 500;
    h1._top = 0;
    listeners.window.scroll();
    expect(showHoverCalls).toEqual([[h0, true], [h1, true]]);
});

test('paging the results and Tab to the search box are counted by name, never by key', () => {
    const box = { focus() {}, blur() {}, setSelectionRange() {}, value: '' };
    const { listeners, tracked } = load([makeHeader(0), makeHeader(500)], { searchbox: box });
    const press = (key, tagName = 'BODY') => listeners.document.keydown({ key, target: { tagName }, preventDefault() {} });
    press('PageDown');
    press('PageUp');
    press('PageUp'); // already at the top: still a use of the key
    press('Tab');
    press('Tab', 'INPUT');
    press('a');
    expect(tracked).toEqual([
        ['ui.search.key', 'result_page_down'], ['ui.search.key', 'result_page_up'], ['ui.search.key', 'result_page_up'], ['ui.search.key', 'tab_to_search'],
    ]);
});

test('a held PageDown or PageUp pages on every repeat but counts once', () => {
    const h0 = makeHeader(0);
    const h1 = makeHeader(500);
    const h2 = makeHeader(1000);
    const { listeners, tracked, showHoverCalls } = load([h0, h1, h2]);
    const hold = (key, repeat) => listeners.document.keydown({ key, repeat, target: { tagName: 'BODY' }, preventDefault() {} });
    hold('PageDown', false);
    hold('PageDown', true);
    hold('PageUp', false);
    hold('PageUp', true);
    expect(tracked).toEqual([['ui.search.key', 'result_page_down'], ['ui.search.key', 'result_page_up']]);
    // The repeats still paged: down to h2, then back up to h0.
    expect(showHoverCalls.map((c) => c[0])).toEqual([h1, h2, h1, h0]);
});

test('with the image grid showing, PageDown is the browser\'s and a scroll picks no header', () => {
    const headers = [makeHeader(0), makeHeader(0)];
    headers.forEach(h => { h.hidden = true; });
    const page = load(headers);
    let prevented = false;
    page.listeners.document.keydown({ key: 'PageDown', target: { tagName: 'BODY' }, preventDefault: () => { prevented = true; } });
    page.listeners.window.scroll();
    expect(prevented).toBe(false);
    expect(page.showHoverCalls).toEqual([]);
});
