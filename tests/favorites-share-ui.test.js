import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';

const source = readFileSync(new URL('../js/favorites.js', import.meta.url), 'utf8');

// click runs the page's click listeners on a button whose data-fav-action is
// action, el's other fields included, and lets what it started settle.
async function click(clicks, action, el = {}) {
    const btn = { ...el, dataset: { ...(el.dataset || {}), favAction: action } };
    clicks.forEach(fn => fn({ target: { closest: () => btn }, preventDefault() {}, stopPropagation() {} }));
    await new Promise(r => setTimeout(r, 0));
}

// Every button favorites.js draws names an action its one click listener has.
test('every data-fav-action has a handler', () => {
    const drawn = new Set([...source.matchAll(/data-fav-action="([a-z-]+)"/g)].map(m => m[1]));
    const table = source.slice(source.indexOf('var favActions = {'), source.indexOf('};', source.indexOf('var favActions = {')));
    const handled = new Set([...table.matchAll(/^\s+'?([a-z-]+)'?: function/gm)].map(m => m[1]));
    expect(drawn.size).toBeGreaterThan(10);
    expect([...drawn].filter(a => !handled.has(a))).toEqual([]);
});

// The share button is drawn only for a signed-in reader, on both layouts.
test('the share button is gated on the signed-in flag', () => {
    const start = source.indexOf('function shareButtonHtml');
    expect(start).toBeGreaterThan(-1);
    const fn = source.slice(start, source.indexOf('\n    }\n', start));
    expect(fn).toContain("if (!isSignedIn()) return '';");
    expect(fn).toContain('data-fav-action="share-open"');
    // Both render paths call it.
    expect(source).toContain("shareButtonHtml('mobile')");
    expect(source).toContain("shareButtonHtml('desktop')");
});

// Opening the panel reuses an existing link and only makes one when none
// exists; stopping sends the DELETE.
test('open reuses an existing link, creates one otherwise, stop revokes', async () => {
    const calls = [];
    const headers = [];
    let existing = { id: 'LINKLINKLINKLINKLINKLI' };
    const fetch = (url, opts) => {
        calls.push((opts && opts.method) + ' ' + url);
        headers.push(opts && opts.headers);
        const method = opts && opts.method;
        if (method === 'GET') return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(existing) });
        if (method === 'POST') { existing = { id: 'NEWNEWNEWNEWNEWNEWNEWN' }; return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(existing) }); }
        if (method === 'DELETE') { existing = {}; return Promise.resolve({ ok: true, status: 204 }); }
        return Promise.reject(new Error('unexpected ' + method));
    };
    const inserted = [];
    const header = { insertAdjacentHTML: (where, html) => inserted.push(html) };
    const pane = { querySelector: sel => (sel.indexOf('header') >= 0 ? header : null) };
    const btn = { closest: () => pane };
    const byId = {};
    const clicks = [];
    const document = {
        readyState: 'complete', documentElement: { dataset: { signedIn: 'true' } },
        addEventListener: (type, fn) => { if (type === 'click') clicks.push(fn); },
        getElementById: id => byId[id] || null,
        querySelector: () => null,
        querySelectorAll: () => [],
        createElement: () => ({ style: {}, classList: { add: () => {}, remove: () => {} } }),
    };
    const localStorage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
    const window = { location: { origin: 'https://ban.test' }, addEventListener: () => {} };
    new Function('window', 'document', 'localStorage', 'fetch', 'navigator', 'location', 'ListStorage', 'escapeAttr', 'escapeHtml',
        source)(window, document, localStorage, fetch, {}, window.location, { read: () => [], save: () => {}, isLive: () => true, pinnedFirst: l => l, tombstones: () => [] }, s => String(s), s => String(s));

    await click(clicks, 'share-open', btn);
    expect(calls).toEqual(['GET /api/userstate/share']);
    expect(inserted.length).toBe(1);
    expect(inserted[0]).toContain('https://ban.test/search/shared?id=LINKLINKLINKLINKLINKLI');
    expect(inserted[0]).toContain('id="fav-share-panel"');

    existing = {};
    await click(clicks, 'share-open', btn);
    expect(calls.slice(1)).toEqual(['GET /api/userstate/share', 'POST /api/userstate/share']);
    expect(inserted[1]).toContain('NEWNEWNEWNEWNEWNEWNEWN');

    byId['fav-share-panel'] = { remove: () => { byId['fav-share-panel'] = null; } };
    await click(clicks, 'share-stop');
    expect(calls[calls.length - 1]).toBe('DELETE /api/userstate/share');
    expect(byId['fav-share-panel']).toBeNull();
    // Every request carries the header the server takes as same-origin.
    expect(headers.length).toBe(calls.length);
    headers.forEach(h => expect(h['X-Requested-With']).toBe('fetch'));
});

// Two quick clicks share one request chain: one GET, and with no link one POST.
test('a second click while the share opens sends nothing new', async () => {
    const calls = [];
    const fetch = (url, opts) => {
        calls.push(opts.method);
        const body = opts.method === 'POST' ? { id: 'NEWNEWNEWNEWNEWNEWNEWN' } : {};
        return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) });
    };
    const header = { insertAdjacentHTML: () => {} };
    const pane = { querySelector: () => header };
    const btn = { closest: () => pane };
    const clicks = [];
    const document = {
        readyState: 'complete', documentElement: { dataset: { signedIn: 'true' } },
        addEventListener: (type, fn) => { if (type === 'click') clicks.push(fn); },
        getElementById: () => null,
        querySelector: () => null,
        querySelectorAll: () => [],
        createElement: () => ({ style: {}, classList: { add: () => {}, remove: () => {} } }),
    };
    const localStorage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
    const window = { location: { origin: 'https://ban.test' }, addEventListener: () => {} };
    new Function('window', 'document', 'localStorage', 'fetch', 'navigator', 'location', 'ListStorage', 'escapeAttr', 'escapeHtml',
        source)(window, document, localStorage, fetch, {}, window.location, { read: () => [], save: () => {}, isLive: () => true, pinnedFirst: l => l, tombstones: () => [] }, s => String(s), s => String(s));

    click(clicks, 'share-open', btn);
    await click(clicks, 'share-open', btn);
    expect(calls).toEqual(['GET', 'POST']);
});

// The share panel counts what it showed: an existing link, or one it made.
test('opening the share counts open or create, and closing counts nothing', async () => {
    let existing = { id: 'LINKLINKLINKLINKLINKLI' };
    const fetch = (url, opts) => {
        if (opts.method === 'POST') existing = { id: 'NEWNEWNEWNEWNEWNEWNEWN' };
        return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(existing) });
    };
    const inserted = [];
    const header = { insertAdjacentHTML: (where, html) => inserted.push(html) };
    const pane = { querySelector: () => header };
    const btn = { closest: () => pane };
    const byId = {};
    const clicks = [];
    const document = {
        readyState: 'complete', documentElement: { dataset: { signedIn: 'true' } },
        addEventListener: (type, fn) => { if (type === 'click') clicks.push(fn); },
        getElementById: id => byId[id] || null,
        querySelector: () => null,
        querySelectorAll: () => [],
        createElement: () => ({ style: {}, classList: { add: () => {}, remove: () => {} } }),
    };
    const calls = [];
    const localStorage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
    const window = { location: { origin: 'https://ban.test' }, addEventListener: () => {}, BAN: { track: (...a) => calls.push(a) } };
    new Function('window', 'document', 'localStorage', 'fetch', 'navigator', 'location', 'ListStorage', 'escapeAttr', 'escapeHtml',
        source)(window, document, localStorage, fetch, {}, window.location, { read: () => [], save: () => {}, isLive: () => true, pinnedFirst: l => l, tombstones: () => [] }, s => String(s), s => String(s));

    await click(clicks, 'share-open', btn);
    expect(calls).toEqual([['ui.fav.share', 'open']]);
    expect(inserted[0]).toContain('data-track="ui.fav.share" data-track-value="copy"');
    expect(inserted[0]).toContain('data-track="ui.fav.share" data-track-value="stop"');
    expect(inserted[0]).not.toMatch(/data-track-value="[^"]*LINK/);

    byId['fav-share-panel'] = { remove: () => { byId['fav-share-panel'] = null; } };
    await click(clicks, 'share-open', btn);
    expect(calls.length).toBe(1);
    expect(byId['fav-share-panel']).toBeNull();

    existing = {};
    await click(clicks, 'share-open', btn);
    expect(calls).toEqual([['ui.fav.share', 'open'], ['ui.fav.share', 'create']]);

    byId['fav-share-panel'] = null;
    pane.querySelector = () => null;
    await click(clicks, 'share-open', btn);
    expect(calls.length).toBe(2);   // no header, no panel, no count
});
