import { test, expect } from 'bun:test';
import { read } from './metrics-helpers.js';

const source = read('js/alerts-bells.js');
const BELLS = '.alert-link[data-card-id], .m-actions-alert[data-card-id]';

function bell(card, side) {
    const attrs = { 'data-card-id': card };
    if (side) attrs['data-side'] = side;
    const b = { active: false, title: '', getAttribute: name => (name in attrs ? attrs[name] : null) };
    b.classList = { toggle: (c, on) => { b.active = on; } };
    return b;
}

// Loads js/alerts-bells.js on a page with only these bells; section is what
// #opt-not-bought answers, filtered what #opt-filtered-out does, and
// observers collects each IntersectionObserver.
function load(bells, { section = null, filtered = null, observers } = {}) {
    const listeners = {};
    const document = {
        addEventListener: (type, fn) => { listeners[type] = fn; },
        getElementById: id => ({ 'opt-not-bought': section, 'opt-filtered-out': filtered })[id] || null,
        querySelector: sel => (sel === BELLS ? bells[0] || null : null),
        querySelectorAll: sel => (sel === BELLS ? bells : []),
    };
    const window = { localStorage: { getItem: () => null, setItem() {} } };
    if (observers) {
        window.IntersectionObserver = function (fn) {
            const o = { fn, observed: [], connected: true, observe: el => o.observed.push(el), disconnect: () => { o.connected = false; } };
            observers.push(o);
            return o;
        };
    }
    const calls = [];
    const fetch = path => new Promise(resolve => {
        calls.push({ path, answer: data => resolve({
            status: 200, ok: true,
            headers: { get: () => 'application/json' },
            json: () => Promise.resolve(data),
        }) });
    });
    new Function('window', 'document', 'fetch', source)(window, document, fetch);
    return { calls, ready: () => listeners.DOMContentLoaded() };
}

const settle = () => new Promise(r => setTimeout(r, 0));

test('a bell with a side fills only for an alert on that side', async () => {
    const any = bell('card-a');
    const buylist = bell('card-a', 'buylist');
    const both = bell('card-b', 'buylist');
    const none = bell('card-c');
    const a = load([any, buylist, both, none]);
    a.ready();
    a.calls[0].answer([{ card_id: 'card-a', side: 'retail' }, { card_id: 'card-b', side: 'retail' }, { card_id: 'card-b', side: 'buylist' }]);
    await settle();
    expect([any.active, buylist.active, both.active, none.active]).toEqual([true, false, true, false]);
    expect([any.title, buylist.title]).toEqual(['Price alert set', 'Set a price alert']);
});

test("Upload reads the alerts when Not bought comes into view, once", async () => {
    const section = {};
    const observers = [];
    const a = load([bell('card-a', 'buylist')], { section, observers });
    a.ready();
    expect(a.calls.length).toBe(0);
    expect(observers[0].observed).toEqual([section]);
    observers[0].fn([{ isIntersecting: false }]);
    expect(a.calls.length).toBe(0);
    observers[0].fn([{ isIntersecting: true }]);
    expect(a.calls.map(c => c.path)).toEqual(['/api/alerts/']);
    expect(observers[0].connected).toBe(false);
});

test("Upload watches Filtered out instead when its bulk rows carry bells", () => {
    const section = {};
    const bulk = { querySelector: sel => (sel === '.alert-link' ? {} : null) };
    const plain = { querySelector: () => null };
    for (const [filtered, want] of [[bulk, bulk], [plain, section]]) {
        const observers = [];
        load([bell('card-a', 'buylist')], { section, filtered, observers }).ready();
        expect(observers[0].observed).toEqual([want]);
    }
});

test('a page without Not bought, or a browser without the observer, reads them at load', () => {
    const search = load([bell('card-a')], { observers: [] });
    search.ready();
    expect(search.calls.length).toBe(1);
    const old = load([bell('card-a', 'buylist')], { section: {} });
    old.ready();
    expect(old.calls.length).toBe(1);
});

// Loads utils.js and alerts-bells.js on a page whose head records what is
// appended to it.
function dialogPage() {
    const head = [];
    const errors = [];
    const opened = [];
    const document = {
        currentScript: { src: 'http://localhost/js/alerts-bells.js?hash=abc123' },
        head: { appendChild(el) { head.push(el); } },
        createElement(tag) { return { tagName: tag, remove() { head.splice(head.indexOf(this), 1); } }; },
        querySelector: () => null,
        addEventListener() {},
    };
    const window = { console: { error: m => errors.push(m) } };
    new Function('window', 'document', 'fetch', read('js/utils.js') + source)(window, document, () => {});
    const of = (tag, rel) => head.filter(el => el.tagName === tag && (!rel || el.rel === rel));
    return { window, errors, opened, of, takeOver: () => { window.openAlertModal = opts => opened.push(opts); } };
}

test('a bell loads both sheets, then the dialog, which opens once for the last bell pressed', async () => {
    const p = dialogPage();
    expect(p.of('link')).toHaveLength(0);
    const press = p.window.openAlertModal;
    press({ cardId: 'card-a' });
    press({ cardId: 'card-b' });
    const sheets = p.of('link', 'stylesheet');
    expect(sheets.map(l => l.href)).toEqual(['/css/settings-modal.css?hash=abc123', '/css/alerts.css?hash=abc123']);
    // alerts.js unhides the dialog, so it waits for the sheets
    expect(p.of('script')).toHaveLength(0);
    sheets.forEach(l => l.onload());
    await settle();
    expect(p.of('script').map(s => s.src)).toEqual(['/js/alerts.js?hash=abc123']);
    p.takeOver();
    p.of('script')[0].onload();
    await settle();
    expect(p.opened).toEqual([{ cardId: 'card-b' }]);
    expect(p.errors).toEqual([]);
});

test('a dialog that fails to load is reported and fetched again on the next press', async () => {
    const p = dialogPage();
    p.window.openAlertModal({ cardId: 'card-a' });
    p.of('link', 'stylesheet').forEach(l => l.onload());
    await settle();
    p.of('script')[0].onerror();
    await settle();
    expect(p.errors).toEqual(['alerts: /js/alerts.js did not load']);
    p.window.openAlertModal({ cardId: 'card-a' });
    p.of('link', 'stylesheet').slice(2).forEach(l => l.onload());
    await settle();
    expect(p.of('script')).toHaveLength(2);
});

test('search and upload load the bells alone, and the dialog starts hidden', () => {
    for (const f of ['search.html', 'mobile/search.html', 'upload.html']) {
        const html = read('templates/' + f);
        expect(html).toContain('/js/alerts-bells.js');
        for (const gone of ['/js/alerts.js', '/css/alerts.css', '/css/settings-modal.css']) expect(html).not.toContain(gone);
    }
    const modal = read('templates/partials/alert-modal.html');
    expect(modal).toContain('id="alert-modal-backdrop" hidden>');
    expect(modal).toMatch(/id="alert-modal" [^>]* hidden>/);
    expect(read('js/alerts.js')).toContain('modal.hidden = false;');
});
