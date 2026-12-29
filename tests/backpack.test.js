import { test, expect, describe } from 'bun:test';
import { readFileSync } from 'fs';

const source = readFileSync(new URL('../js/backpack.js', import.meta.url), 'utf8');
const listStorage = readFileSync(new URL('../js/list-storage.js', import.meta.url), 'utf8');

// A stand-in DOM: elements with attributes, classes, children, text, and the
// handful of lookups the script uses.
function el(tag) {
    const node = {
        tag, attrs: {}, classes: new Set(), children: [], listeners: {}, parentNode: null, textContent: '', hidden: false,
        value: '', checked: false, disabled: false, type: '', name: '',
        style: {},
        get classList() {
            const s = this.classes;
            return { add: (c) => s.add(c), remove: (c) => s.delete(c), toggle: (c, on) => { on ? s.add(c) : s.delete(c); }, contains: (c) => s.has(c) };
        },
        setAttribute(n, v) { this.attrs[n] = String(v); if (n === 'id') ids[v] = this; if (n === 'class') String(v).split(/\s+/).filter(Boolean).forEach((c) => this.classes.add(c)); },
        getAttribute(n) { return n in this.attrs ? this.attrs[n] : null; },
        removeAttribute(n) { delete this.attrs[n]; },
        appendChild(c) { c.parentNode = this; this.children.push(c); return c; },
        append(...cs) { cs.forEach((c) => this.appendChild(c)); },
        // Removing the focused node blurs it and, as Chrome does, lays out
        // its scrollers then, which loses their scroll.
        remove() {
            if (currentDoc && currentDoc.activeElement && this.contains(currentDoc.activeElement)) {
                currentDoc.activeElement = currentDoc.body;
                for (let n = this.parentNode; n; n = n.parentNode) if (n.scrollTop) n.scrollTop = 0;
            }
            if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this);
        },
        contains(n) { while (n) { if (n === this) return true; n = n.parentNode; } return false; },
        replaceWith(n) { const p = this.parentNode; if (!p) return; n.parentNode = p; p.children[p.children.indexOf(this)] = n; this.parentNode = null; },
        addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
        click() { (this.listeners.click || []).forEach((fn) => fn({ preventDefault() {}, stopPropagation() {} })); },
        focus() { if (currentDoc) currentDoc.activeElement = this; },
        closest(sel) { let n = this; while (n) { if (n.matches(sel)) return n; n = n.parentNode; } return null; },
        matches(sel) { return sel.split(',').some((s) => { s = s.trim(); return s.startsWith('.') && s.includes('[') ? this.classes.has(s.slice(1, s.indexOf('['))) && s.slice(s.indexOf('[') + 1, -1) in this.attrs : s.startsWith('.') ? this.classes.has(s.slice(1)) : s.startsWith('#') ? this.attrs.id === s.slice(1) : s.includes('[') ? this.tag === s.split('[')[0] && s.slice(s.indexOf('[') + 1, -1) in this.attrs : this.tag === s; }); },
        querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
        querySelectorAll(sel) { const out = []; const walk = (n) => { n.children.forEach((c) => { if (c.matches(sel)) out.push(c); walk(c); }); }; walk(this); return out; },
        submit() { submitted.push(this); if (submitHook) submitHook(); },
    };
    return node;
}
let ids = {};
let submitted = [];
let submitHook = null;
let confirms = [];
let currentDoc = null;

function page({ store = [], mobile = false, ban, pending, max, tabs, active, tabList, session, sections = [], results, navMenu = false, sort, fetch, signedIn = false, timers, uploadMode, narrowBar = false, heading = false, path = '/search', query = '' } = {}) {
    ids = {}; submitted = []; submitHook = null; confirms = [];
    const m = { mtgban_backpack: JSON.stringify(store) };
    if (uploadMode) m.uploadMode = uploadMode;
    if (active) m.mtgban_backpack_active = String(active);
    if (tabList) m.mtgban_backpack_tabs = JSON.stringify(tabList);
    if (sort) m.mtgban_backpack_sort = JSON.stringify(sort);
    const localStorage = { getItem: (k) => (k in m ? m[k] : null), setItem: (k, v) => { m[k] = String(v); }, removeItem: (k) => { delete m[k]; } };
    const sm = session || (pending ? { mtgban_backpack_pending_clear: JSON.stringify(pending) } : {});
    const sessionStorage = { getItem: (k) => (k in sm ? sm[k] : null), setItem: (k, v) => { sm[k] = String(v); }, removeItem: (k) => { delete sm[k]; } };
    const body = el('body'); if (mobile) body.classes.add('mobile');
    const nav = el('button'); nav.setAttribute('id', 'nav-backpack');
    const navCount = el('span'); navCount.setAttribute('id', 'nav-backpack-count'); navCount.hidden = true; nav.appendChild(navCount);
    // A narrow bar puts the button in the hamburger menu's top row.
    let hamburger = null;
    if (narrowBar) {
        const row = el('div'); row.setAttribute('id', 'mobile-util'); row.appendChild(nav); body.appendChild(row);
        hamburger = el('button'); hamburger.classes.add('ban-nav-hamburger'); body.appendChild(hamburger);
    } else body.appendChild(nav);
    // heading is the span Upload leaves beside Results on a page of hashes.
    if (heading) { const from = el('span'); from.setAttribute('id', 'upload-pack-from'); from.hidden = true; body.appendChild(from); }
    if (navMenu) { const menu = el('div'); menu.setAttribute('id', 'nav-backpack-menu'); menu.hidden = true; body.appendChild(menu); }
    // Two result rows, each with an add and a minus button carrying the card id.
    const minus = [];
    const rows = ['uuid-1', 'uuid-2'].map((id) => {
        const row = el('div'); row.classes.add('result-header');
        Object.entries({ 'data-card-id': id, 'data-card-name': 'Card ' + id, 'data-set-code': 'S', 'data-edition': 'Set', 'data-number': '7', 'data-image-url': '', 'data-finish-tag': '', 'data-finish-class': '', 'data-treatments': '', 'data-has-warning': 'false' }).forEach(([k, v]) => row.setAttribute(k, v));
        const btn = el('button'); btn.classes.add('pack-btn'); btn.setAttribute('data-card-id', id);
        const count = el('span'); count.classes.add('pack-btn-count'); count.hidden = true; btn.appendChild(count);
        const less = el('button'); less.classes.add('pack-minus-btn'); less.setAttribute('data-card-id', id); less.hidden = true;
        const wrap = el('div'); wrap.classes.add('pack-wrap');
        wrap.append(btn, less); row.appendChild(wrap); body.appendChild(row);
        minus.push(less);
        return btn;
    });
    // Upload optimizer sections, each an add and a take button and rows of
    // [id, qty, unticked, cond, price, ignored], ignored the loaded grade the
    // pricing left out.
    const optSections = sections.map((rows) => {
        const section = el('div'); section.classes.add('opt-store');
        const add = el('button'); add.classes.add('pack-add-btn'); add.setAttribute('title', 'Add to backpack'); add.hidden = true;
        const take = el('button'); take.classes.add('pack-take-btn'); take.setAttribute('title', 'Remove from backpack'); take.hidden = true;
        const move = el('button'); move.classes.add('pack-move-btn'); move.hidden = true;
        const fold = el('button'); fold.classes.add('section-fold');
        section.append(add, take, move, fold);
        rows.forEach(([id, qty, unticked, cond = '', price = '0', ignored = '']) => {
            const tr = el('tr'); tr.setAttribute('data-opt-id', id); tr.setAttribute('data-opt-cond', cond); tr.setAttribute('data-load-qty', String(qty)); tr.setAttribute('data-share-price', price);
            tr.setAttribute('data-share-cond', cond || ignored);
            Object.entries({ 'data-load-name': 'Card ' + id, 'data-load-set': 'S', 'data-load-number': '7', 'data-opt-edition': 'Set', 'data-opt-img': 'img/' + id, 'data-opt-finish-tag': '', 'data-opt-finish-class': '', 'data-opt-cw': 'false' }).forEach(([k, v]) => tr.setAttribute(k, v));
            if (unticked) tr.classes.add('opt-removed');
            section.appendChild(tr);
        });
        body.appendChild(section);
        return { section, add, take, move, fold, rows: section.children.filter((c) => c.tag === 'tr') };
    });
    // The results tab, when given: the toolbar's add and take pair, and its
    // rows of [id, qty, cond, removed, price, ignored] that exportRows hands
    // out by view, ignored the loaded grade the pricing left out.
    let res = null;
    if (results) {
        const bar = el('div');
        const add = el('button'); add.classes.add('pack-add-btn'); add.setAttribute('data-pack-rows', 'results'); add.hidden = true;
        const take = el('button'); take.classes.add('pack-take-btn'); take.setAttribute('data-pack-rows', 'results'); take.hidden = true;
        bar.append(add, take); body.appendChild(bar);
        const rows = results.map(([id, qty, cond = '', removed, price = '0', ignored = '']) => {
            const tr = el('tr'); tr.setAttribute('data-hash', id); tr.setAttribute('data-qtys', String(qty)); tr.setAttribute('data-cond', cond || ignored); tr.setAttribute('data-price', price);
            if (cond) tr.setAttribute('data-grade', cond);
            Object.entries({ 'data-card-name': 'Card ' + id, 'data-edition': 'Set', 'data-set-code': 'S', 'data-number': '7', 'data-image-url': 'img/' + id, 'data-finish-tag': 'Foil', 'data-finish-class': 'foil', 'data-has-warning': 'false' }).forEach(([k, v]) => tr.setAttribute(k, v));
            if (removed) tr.classes.add('ures-removed-row');
            return tr;
        });
        const remove = el('button'); remove.classes.add('ures-remove-btn');
        res = { add, take, rows, remove, view: 'all' };
    }
    const storageListeners = [];
    const pageshowListeners = [];
    const pagehideListeners = [];
    const tracked = [];
    const window = {
        localStorage, sessionStorage, confirm: (msg) => { confirms.push(msg); return true; },
        addEventListener: (ev, fn) => { if (ev === 'storage') storageListeners.push(fn); if (ev === 'pageshow') pageshowListeners.push(fn); if (ev === 'pagehide') pagehideListeners.push(fn); },
        location: { pathname: path, search: query },
        BAN: { track: (...a) => tracked.push(a) },
    };
    if (ban) window.BAN_BACKPACK = ban;
    if (max) window.BAN_BACKPACK_MAX = max;
    if (tabs) window.BAN_BACKPACK_TABS = tabs;
    if (fetch) window.fetch = fetch;
    if (res) {
        window.currentExportView = () => res.view;
        window.exportRows = (view) => (view === 'all' ? res.rows : []);
        window.setRowRemoved = (tr, on) => tr.classList.toggle('ures-removed-row', on);
    }
    const docListeners = {};
    const document = {
        body, readyState: 'complete', addEventListener: (ev, fn) => { (docListeners[ev] = docListeners[ev] || []).push(fn); },
        documentElement: { dataset: { signedIn: String(signedIn) } },
        getElementById: (id) => ids[id] || null,
        createElement: (tag) => el(tag),
        querySelectorAll: (sel) => body.querySelectorAll(sel),
        querySelector: (sel) => body.querySelector(sel),
        activeElement: null,
        title: '2 cards - BAN Upload',
    };
    currentDoc = document;
    // key fires a keydown on the document and says whether it was prevented.
    const key = (k, shiftKey = false) => {
        let prevented = false;
        (docListeners.keydown || []).forEach((fn) => fn({ key: k, shiftKey, preventDefault() { prevented = true; } }));
        return prevented;
    };
    window.CardRow = { read: (btn) => {
        const row = btn.closest('.result-header'); if (!row) return null;
        return { id: row.getAttribute('data-card-id'), name: row.getAttribute('data-card-name'), set: 'S', edition: 'Set', number: '7', finishTag: '', finishClass: '', img: '', cw: false, t: Date.now() };
    } };
    // A test passing timers runs the page's timeouts itself, not the clock.
    const later = timers ? (fn, ms) => { timers.push({ fn, ms }); } : setTimeout;
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'ListStorage', 'setTimeout',
        listStorage + '; window.ListStorage = ListStorage; ' + source)(
        window, document, localStorage, sessionStorage, undefined, later);
    const stored = () => JSON.parse(m.mtgban_backpack);
    const pendingIds = () => (sm.mtgban_backpack_pending_clear === undefined ? undefined : JSON.parse(sm.mtgban_backpack_pending_clear));
    return {
        window, document, m, sm, rows, minus, nav, navCount, hamburger, stored, key, pendingIds, optSections, res, tracked,
        fireClick: (target) => (docListeners.click || []).forEach((fn) => fn({ target })),
        fireOver: (target) => (docListeners.mouseover || []).forEach((fn) => fn({ target })),
        fireChange: (target) => (docListeners.change || []).forEach((fn) => fn({ target })),
        fireStorage: (key = 'mtgban_backpack') => storageListeners.forEach((fn) => fn({ key })),
        firePageshow: (persisted) => pageshowListeners.forEach((fn) => fn({ persisted })),
        firePagehide: () => pagehideListeners.forEach((fn) => fn({})),
    };
}

describe('adding', () => {
    test('the first click creates an entry with qty 1 and marks the row and navbar', () => {
        const p = page();
        p.window.addToBackpack(p.rows[0]);
        const live = p.stored().filter((e) => !e.del);
        expect(live.length).toBe(1);
        expect(live[0].qty).toBe(1);
        expect(live[0].m).toBe(live[0].t);
        expect(p.rows[0].classes.has('active')).toBe(true);
        expect(p.rows[0].children[0].textContent).toBe('1');
        expect(p.rows[0].children[0].hidden).toBe(false);
        expect(p.rows[0].getAttribute('title')).toBe('Add another');
        expect(p.navCount.textContent).toBe('1');
        expect(p.navCount.hidden).toBe(false);
        expect(p.nav.getAttribute('aria-label')).toBe('Backpack, 1 copy');
    });

    test('an empty backpack names the navbar button without a count', () => {
        const p = page();
        expect(p.nav.getAttribute('aria-label')).toBe('Backpack');
    });

    test('a second click adds a copy and bumps m', async () => {
        const p = page();
        p.window.addToBackpack(p.rows[0]);
        const before = p.stored()[0].m;
        await new Promise((r) => setTimeout(r, 2));
        p.window.addToBackpack(p.rows[0]);
        expect(p.stored()[0].qty).toBe(2);
        expect(p.stored()[0].m).toBeGreaterThan(before);
        expect(p.rows[0].children[0].textContent).toBe('2');
        expect(p.navCount.textContent).toBe('2');
    });

    test('a click at 999 toasts without writing', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'x', qty: 999, t: 1, m: 1 }] });
        const toast = el('div'); toast.setAttribute('id', 'desktop-fav-toast'); p.document.body.appendChild(toast);
        const before = p.m.mtgban_backpack;
        p.window.addToBackpack(p.rows[0]);
        expect(p.m.mtgban_backpack).toBe(before);
        expect(toast.textContent).toBe('999 copies is the most for one product');
    });

    test('the phone menu item says it adds another copy once the card is in', () => {
        const p = page();
        const item = el('button'); item.classes.add('pack-btn'); item.setAttribute('data-card-id', 'uuid-1');
        const label = el('span'); label.classes.add('pack-btn-label'); label.textContent = 'Add to backpack'; item.appendChild(label);
        p.rows[0].parentNode.appendChild(item);
        p.window.addToBackpack(item);
        expect(label.textContent).toBe('Add another');
        expect(p.rows[0].classes.has('active')).toBe(true);
    });

    test('the collapsed desktop menu label follows the title', () => {
        const p = page();
        const label = el('span'); label.classes.add('qi-label'); label.textContent = 'Remove from backpack'; p.minus[0].appendChild(label);
        p.window.addToBackpack(p.rows[0]);
        p.window.addToBackpack(p.rows[0]);
        expect(p.minus[0].getAttribute('title')).toBe('Remove one');
        expect(label.textContent).toBe('Remove one');
    });

    test('the add and minus buttons are named by their action, not the count they show', () => {
        const p = page();
        expect(p.rows[0].getAttribute('aria-label')).toBe('Add to backpack');
        p.window.addToBackpack(p.rows[0]);
        p.window.addToBackpack(p.rows[0]);
        expect(p.rows[0].children[0].textContent).toBe('2');
        expect(p.rows[0].getAttribute('aria-label')).toBe('Add another');
        expect(p.minus[0].getAttribute('aria-label')).toBe('Remove one');
    });

    test('the phone menu items carry the same names as their labels', () => {
        const p = page();
        const item = el('button'); item.classes.add('pack-btn'); item.setAttribute('data-card-id', 'uuid-1');
        const less = el('button'); less.classes.add('pack-minus-btn'); less.setAttribute('data-card-id', 'uuid-1');
        p.rows[0].parentNode.append(item, less);
        p.window.addToBackpack(item);
        expect(item.getAttribute('aria-label')).toBe('Add another');
        expect(less.getAttribute('aria-label')).toBe('Remove from backpack');
    });

    test('re-adding a removed card gives a live entry with qty 1', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'x', qty: 4, t: 1, m: 2, del: 2 }] });
        p.window.addToBackpack(p.rows[0]);
        const e = p.stored().find((x) => x.id === 'uuid-1');
        expect(e.del).toBeUndefined();
        expect(e.qty).toBe(1);
    });

    test('the cap refuses the 101st product with a toast', () => {
        const store = [];
        for (let i = 0; i < 100; i++) store.push({ id: 'c' + i, name: 'c', qty: 1, t: i, m: i });
        const p = page({ store });
        const toast = el('div'); toast.setAttribute('id', 'desktop-fav-toast'); p.document.body.appendChild(toast);
        p.window.addToBackpack(p.rows[0]);
        expect(p.stored().filter((e) => !e.del).length).toBe(100);
        expect(toast.textContent).toBe('Backpack is full (100 products)');
    });

    test('a tier backpack size moves the cap', () => {
        const store = [];
        for (let i = 0; i < 200; i++) store.push({ id: 'c' + i, name: 'c', qty: 1, t: i, m: i });
        const p = page({ store, max: 201 });
        const toast = el('div'); toast.setAttribute('id', 'desktop-fav-toast'); p.document.body.appendChild(toast);
        p.window.addToBackpack(p.rows[0]);
        expect(p.stored().filter((e) => !e.del).length).toBe(201);
        p.window.addToBackpack(p.rows[1]);
        expect(p.stored().filter((e) => !e.del).length).toBe(201);
        expect(toast.textContent).toBe('Backpack is full (201 products)');
    });

    test('a card already in a full backpack still takes another copy', () => {
        const store = [];
        for (let i = 0; i < 100; i++) store.push({ id: i === 0 ? 'uuid-1' : 'c' + i, name: 'c', qty: 1, t: i, m: i });
        const p = page({ store });
        p.window.addToBackpack(p.rows[0]);
        expect(p.stored().find((e) => e.id === 'uuid-1').qty).toBe(2);
    });

    test('a removed entry is stored with only what names and orders it', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', edition: 'E', img: 'x', qty: 2, t: 1, m: 1 }] });
        p.window.Backpack.remove('uuid-1');
        expect(Object.keys(p.stored()[0]).sort()).toEqual(['cond', 'del', 'id', 'm', 'pack', 't']);
        p.window.Backpack.undo();
        expect(p.stored()[0].name).toBe('A');
    });

    test('the 999 ceiling toasts without writing', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'x', qty: 999, t: 1, m: 1 }] });
        const toast = el('div'); toast.setAttribute('id', 'desktop-fav-toast'); p.document.body.appendChild(toast);
        const before = p.m.mtgban_backpack;
        p.window.Backpack.setQty('uuid-1', 1000);
        expect(p.m.mtgban_backpack).toBe(before);
        expect(toast.textContent).toBe('999 copies is the most for one product');
    });

    test('a stored string qty counts as a number and steps up', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'x', qty: '5', t: 1, m: 1 }, { id: 7, name: 'bad id', qty: 1, t: 1, m: 1 }] });
        expect(p.window.Backpack.count()).toEqual({ copies: 5, cards: 1 });
        p.window.Backpack.setQty('uuid-1', p.window.Backpack.read()[0].qty + 1);
        expect(p.stored().find((e) => e.id === 'uuid-1').qty).toBe(6);
    });

    test('a quantity out of range is held to 1..999', () => {
        const p = page({ store: [{ id: 'uuid-1', qty: 5000, t: 1, m: 1 }, { id: 'uuid-2', qty: -3, t: 1, m: 1 }] });
        expect(p.window.Backpack.read().map((e) => e.qty)).toEqual([999, 1]);
    });

    test('the fallback entry for a button outside a row has an empty name', () => {
        const p = page();
        const btn = el('button'); btn.setAttribute('data-card-id', 'loose'); btn.setAttribute('title', 'Add to backpack');
        p.window.addToBackpack(btn);
        expect(p.stored()[0].name).toBe('');
    });

    test('stamps come from the UserState clock when there is one', () => {
        const p = page();
        p.window.UserState = { now: () => 12345 };
        p.window.addToBackpack(p.rows[0]);
        expect(p.stored()[0].t).toBe(12345);
        expect(p.stored()[0].m).toBe(12345);
    });

    test('a stored entry without an id is skipped, not fatal', () => {
        const p = page({ store: [{ name: 'broken', qty: 1, t: 1, m: 1 }, { id: 'uuid-2', name: 'ok', qty: 2, t: 1, m: 1 }] });
        expect(p.window.Backpack.count()).toEqual({ copies: 2, cards: 1 });
        expect(p.rows[1].children[0].hidden).toBe(false);
    });
});

describe('the minus button', () => {
    test('shows only for a card in the backpack', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 1, t: 1, m: 1 }] });
        expect(p.minus[0].hidden).toBe(false);
        expect(p.minus[0].getAttribute('title')).toBe('Remove from backpack');
        expect(p.minus[1].hidden).toBe(true);
    });

    test('takes one copy out, then the card at 1', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        expect(p.minus[0].getAttribute('title')).toBe('Remove one');
        p.window.takeFromBackpack(p.minus[0]);
        expect(p.stored()[0].qty).toBe(1);
        expect(p.rows[0].children[0].textContent).toBe('1');
        expect(p.minus[0].getAttribute('title')).toBe('Remove from backpack');
        p.window.takeFromBackpack(p.minus[0]);
        expect(p.stored()[0].del).toBeDefined();
        expect(p.minus[0].hidden).toBe(true);
        expect(p.rows[0].classes.has('active')).toBe(false);
        expect(p.rows[0].children[0].hidden).toBe(true);
        expect(p.rows[0].getAttribute('title')).toBe('Add to backpack');
        expect(p.navCount.hidden).toBe(true);
    });

    test('taking the last copy with the minus focused moves focus to the add button', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        p.minus[0].focus();
        p.window.takeFromBackpack(p.minus[0]);
        expect(p.document.activeElement).toBe(p.minus[0]);
        p.window.takeFromBackpack(p.minus[0]);
        expect(p.minus[0].hidden).toBe(true);
        expect(p.document.activeElement).toBe(p.rows[0]);
    });

    test('taking the last copy leaves focus alone when the minus did not have it', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 1, t: 1, m: 1 }] });
        p.rows[1].focus();
        p.window.takeFromBackpack(p.minus[0]);
        expect(p.document.activeElement).toBe(p.rows[1]);
    });

    test('a card not in the backpack writes nothing', () => {
        const p = page();
        p.window.takeFromBackpack(p.minus[0]);
        expect(p.stored()).toEqual([]);
    });
});

describe('grades', () => {
    const live = (p) => p.stored().filter((e) => !e.del).map((e) => [e.id, e.cond, e.qty]);

    test('an entry stored without a grade reads as NM, keyed by the bare id', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }, { id: 'uuid-1', cond: 'bogus', qty: 1, t: 1, m: 1 }] });
        expect(p.window.Backpack.read().map((e) => e.cond)).toEqual(['NM', 'NM']);
        p.window.Backpack.setQty('uuid-1', 3);
        expect(p.stored()[0].qty).toBe(3);
    });

    test('the same card in two grades is two entries', () => {
        const p = page({ store: [{ id: 'uuid-1', cond: 'SP', qty: 2, t: 1, m: 1 }, { id: 'uuid-1', qty: 1, t: 1, m: 1 }] });
        p.window.Backpack.setQty('uuid-1|SP', 5);
        expect(live(p)).toEqual([['uuid-1', 'SP', 5], ['uuid-1', 'NM', 1]]);
        p.window.Backpack.remove('uuid-1');
        expect(live(p)).toEqual([['uuid-1', 'SP', 5]]);
        expect(p.window.Backpack.count()).toEqual({ copies: 5, cards: 1 });
    });

    test('the panel lists a card\'s grades best first', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A HP', cond: 'HP', qty: 1, t: 5, m: 5 }, { id: 'uuid-2', name: 'B', qty: 1, t: 9, m: 9 }, { id: 'uuid-1', name: 'A SP', cond: 'SP', qty: 1, t: 5, m: 5 }] });
        p.nav.click();
        const rows = ids['backpack-panel'].querySelectorAll('.backpack-row-name').map((n) => n.textContent);
        expect(rows).toEqual(['B', 'A SP', 'A HP']);
        const form = p.window.Backpack.sendForm('retail');
        expect(form.children.filter((i) => i.name === 'hashes').map((i) => i.value)).toEqual(['uuid-2', 'uuid-1', 'uuid-1']);
        expect(form.getAttribute('action')).toBe('/upload?from=backpack');
        expect(form.children.filter((i) => i.name === 'from')).toEqual([]);
    });

    test('the search add puts an NM copy in beside another grade', () => {
        const p = page({ store: [{ id: 'uuid-1', cond: 'SP', qty: 2, t: 1, m: 1 }] });
        p.window.addToBackpack(p.rows[0]);
        p.window.addToBackpack(p.rows[0]);
        expect(live(p).sort()).toEqual([['uuid-1', 'NM', 2], ['uuid-1', 'SP', 2]]);
    });

    test('a card held only in another grade shows an active add with no count and no minus', () => {
        const p = page({ store: [{ id: 'uuid-1', cond: 'SP', qty: 2, t: 1, m: 1 }] });
        expect(p.rows[0].classes.has('active')).toBe(true);
        expect(p.rows[0].children[0].hidden).toBe(true);
        expect(p.rows[0].getAttribute('title')).toBe('Add NM');
        expect(p.minus[0].hidden).toBe(true);
    });

    test('beside another grade the buttons count and name NM copies', () => {
        const p = page({ store: [{ id: 'uuid-1', cond: 'SP', qty: 2, t: 1, m: 1 }, { id: 'uuid-1', qty: 3, t: 1, m: 1 }] });
        expect(p.rows[0].children[0].textContent).toBe('3');
        expect(p.rows[0].getAttribute('title')).toBe('Add another NM');
        expect(p.minus[0].getAttribute('title')).toBe('Remove one NM');
        p.window.Backpack.setQty('uuid-1', 1);
        p.window.renderBackpack();
        expect(p.minus[0].getAttribute('title')).toBe('Remove NM');
    });

    test('the search minus takes NM copies only', () => {
        const p = page({ store: [{ id: 'uuid-1', cond: 'SP', qty: 2, t: 1, m: 1 }, { id: 'uuid-1', qty: 1, t: 1, m: 1 }] });
        p.window.takeFromBackpack(p.minus[0]);
        expect(live(p)).toEqual([['uuid-1', 'SP', 2]]);
        p.window.takeFromBackpack(p.minus[0]);
        expect(live(p)).toEqual([['uuid-1', 'SP', 2]]);
        expect(p.minus[0].hidden).toBe(true);
    });

    test('undo puts back a removed grade and takes out an added one', () => {
        const p = page({ store: [{ id: 'uuid-1', cond: 'SP', qty: 2, t: 1, m: 1 }] });
        p.window.addToBackpack(p.rows[0]);
        p.window.Backpack.remove('uuid-1|SP');
        p.window.Backpack.undo();
        expect(live(p).sort()).toEqual([['uuid-1', 'NM', 1], ['uuid-1', 'SP', 2]]);
        p.window.Backpack.undo();
        expect(live(p)).toEqual([['uuid-1', 'SP', 2]]);
    });

    test('a send to empty after records keys, and Upload clears just those', () => {
        const store = [{ id: 'uuid-1', cond: 'SP', qty: 2, t: 1, m: 1 }, { id: 'uuid-1', qty: 1, t: 1, m: 1 }, { id: 'uuid-2', qty: 1, t: 2, m: 2 }];
        const p = page({ store });
        p.nav.click();
        ids['backpack-empty-after'].checked = true;
        ids['backpack-send'].click();
        expect(p.pendingIds()).toEqual(['uuid-2', 'uuid-1', 'uuid-1|SP']);
        const later = [...store, { id: 'uuid-1', cond: 'HP', qty: 1, t: 3, m: 3 }];
        const u = page({ store: later, pending: p.pendingIds(), ban: { canUpload: true, priced: ['uuid-2', 'uuid-1', 'uuid-1'] } });
        expect(live(u)).toEqual([['uuid-1', 'HP', 1]]);
    });
});

describe('numbered backpacks', () => {
    const live = (p) => p.stored().filter((e) => !e.del).map((e) => [e.pack, e.id, e.cond, e.qty]).sort();
    const two = [{ id: 'uuid-1', name: 'One', qty: 2, t: 1, m: 1 }, { id: 'uuid-1', name: 'Two', pack: 2, qty: 5, t: 2, m: 2 }, { id: 'uuid-2', name: 'Two B', pack: 2, qty: 1, t: 3, m: 3 }];

    test('an entry without a backpack is in backpack 1, keyed as before', () => {
        const p = page({ store: [{ id: 'uuid-1', qty: 1, t: 1, m: 1 }] });
        expect(p.window.Backpack.read()[0].pack).toBe(1);
        p.window.Backpack.setQty('uuid-1', 4);
        expect(live(p)).toEqual([[1, 'uuid-1', 'NM', 4]]);
    });

    test('the search buttons and the navbar act on the active backpack', () => {
        const p = page({ store: two, tabs: 3, active: 2 });
        expect(p.rows[0].children[0].textContent).toBe('5');
        expect(p.navCount.textContent).toBe('6');
        p.window.addToBackpack(p.rows[0]);
        p.window.takeFromBackpack(p.minus[1]);
        expect(live(p)).toEqual([[1, 'uuid-1', 'NM', 2], [2, 'uuid-1', 'NM', 6]]);
        expect(p.stored().find((e) => e.id === 'uuid-2').del).toBeDefined();
    });

    test('the search buttons name the active backpack once there are several', () => {
        const p = page({ store: [{ id: 'uuid-1', qty: 2, t: 1, m: 1 }, { id: 'uuid-1', pack: 2, qty: 1, t: 1, m: 1 }], active: 2, tabList: [{ pack: 1, name: 'Trades' }, { pack: 2, name: 'Deck' }] });
        expect(p.rows[0].getAttribute('title')).toBe('Add another: Deck');
        expect(p.minus[0].getAttribute('title')).toBe('Remove from backpack: Deck');
        expect(p.rows[1].getAttribute('title')).toBe('Add to backpack: Deck');
        p.window.addToBackpack(p.rows[0]);
        expect(p.minus[0].getAttribute('title')).toBe('Remove one: Deck');
        const one = page({ store: [{ id: 'uuid-1', qty: 1, t: 1, m: 1 }], tabList: [{ pack: 1, name: 'Trades' }] });
        expect(one.rows[1].getAttribute('title')).toBe('Add to backpack');
        expect(one.minus[0].getAttribute('title')).toBe('Remove from backpack');
        // A tier with room for more names its one backpack, as its strip does
        const room = page({ store: [{ id: 'uuid-1', qty: 1, t: 1, m: 1 }], tabs: 2, tabList: [{ pack: 1, name: 'Trades' }] });
        expect(room.rows[1].getAttribute('title')).toBe('Add to backpack: Trades');
    });

    test('the upload buttons name the active backpack, and follow a switch', () => {
        const tabList = [{ pack: 1, name: 'Trades' }, { pack: 2, name: 'Deck' }];
        const p = page({ store: two, tabs: 2, active: 1, tabList, sections: [[['uuid-1', 1, false, 'NM']]] });
        const { add, take } = p.optSections[0];
        expect(add.getAttribute('title')).toBe('Add to backpack: Trades');
        expect(take.getAttribute('aria-label')).toBe('Remove from backpack: Trades');
        p.m.mtgban_backpack_active = '2';
        p.fireStorage('mtgban_backpack_active');
        expect(add.getAttribute('title')).toBe('Add to backpack: Deck');
        expect(add.getAttribute('aria-label')).toBe('Add to backpack: Deck');
        const one = page({ store: [two[0]], sections: [[['uuid-1', 1, false, 'NM']]] });
        expect(one.optSections[0].add.getAttribute('title')).toBe('Add to backpack');
    });

    test('the add starts a card in the active backpack beside another backpack\'s copy', () => {
        const p = page({ store: [{ id: 'uuid-1', qty: 2, t: 1, m: 1 }], tabs: 2, active: 2, tabList: [{ pack: 1 }, { pack: 2 }] });
        expect(p.rows[0].classes.has('active')).toBe(false);
        p.window.addToBackpack(p.rows[0]);
        expect(live(p)).toEqual([[1, 'uuid-1', 'NM', 2], [2, 'uuid-1', 'NM', 1]]);
    });

    test('each backpack fills on its own', () => {
        const store = [];
        for (let i = 0; i < 3; i++) store.push({ id: 'c' + i, qty: 1, t: i, m: i }, { id: 'd' + i, pack: 2, qty: 1, t: i, m: i });
        const p = page({ store, max: 3, tabs: 3, active: 3, tabList: [{ pack: 1 }, { pack: 2 }, { pack: 3 }] });
        p.window.addToBackpack(p.rows[0]);
        expect(p.stored().filter((e) => !e.del)).toHaveLength(7);
        const full = page({ store, max: 3, tabs: 3, active: 2 });
        full.window.addToBackpack(full.rows[0]);
        expect(full.stored().filter((e) => !e.del)).toHaveLength(6);
        expect(ids['backpack-toast'].textContent).toBe('Backpack is full (3 products)');
    });

    test('the panel, Clear and a send take only the active backpack', () => {
        const p = page({ store: two, tabs: 2, active: 2 });
        p.nav.click();
        ids['backpack-empty-after'].checked = true;
        expect(ids['backpack-panel'].querySelectorAll('.backpack-row-name').map((n) => n.textContent)).toEqual(['Two B', 'Two']);
        expect(ids['backpack-count'].textContent).toBe('6 copies of 2 products');
        ids['backpack-send'].click();
        expect(submitted[0].children.filter((i) => i.name === 'hashesQtys').map((i) => i.value)).toEqual(['1', '5']);
        expect(p.pendingIds()).toEqual(['2/uuid-2', '2/uuid-1']);
        ids['backpack-clear'].click();
        expect(live(p)).toEqual([[1, 'uuid-1', 'NM', 2]]);
    });

    test('Upload empties the backpack a send came from', () => {
        const p = page({ store: two, pending: ['2/uuid-2', '2/uuid-1'], ban: { canUpload: true, priced: ['uuid-2', 'uuid-1'] } });
        expect(live(p)).toEqual([[1, 'uuid-1', 'NM', 2]]);
    });

    test('undo takes back an add to another backpack, and a grade change stays in its backpack', () => {
        const p = page({ store: two, tabs: 2, active: 2 });
        p.window.Backpack.setCond('2/uuid-2', 'SP');
        expect(live(p)).toContainEqual([2, 'uuid-2', 'SP', 1]);
        p.window.addToBackpack(p.rows[1]);
        p.window.Backpack.undo();
        p.window.Backpack.undo();
        expect(live(p)).toEqual([[1, 'uuid-1', 'NM', 2], [2, 'uuid-1', 'NM', 5], [2, 'uuid-2', 'NM', 1]]);
    });

    test('a save keeps every backpack\'s cards up to the size each', () => {
        const store = [];
        for (let i = 0; i < 4; i++) store.push({ id: 'c' + i, qty: 1, t: i, m: i }, { id: 'd' + i, pack: 2, qty: 1, t: i, m: i });
        const p = page({ store, max: 4, tabs: 2 });
        p.window.Backpack.setQty('c0', 2);
        expect(p.stored().filter((e) => !e.del)).toHaveLength(8);
    });

    test('a tier lowered to fewer backpacks keeps every card it holds', () => {
        const store = [{ id: 'a', qty: 1, t: 1, m: 1 }, { id: 'b', pack: 2, qty: 1, t: 2, m: 2 }, { id: 'c', pack: 2, qty: 1, t: 3, m: 3 }];
        const p = page({ store, max: 2, tabs: 1 });
        p.window.Backpack.setQty('2/c', 2);
        expect(p.stored().filter((e) => !e.del).map((e) => e.id).sort()).toEqual(['a', 'b', 'c']);
    });

    test('a Clear on a backpack kept over a lowered tier stamps every card', () => {
        const store = [{ id: 'a', qty: 1, t: 1, m: 1 }, { id: 'b', qty: 1, t: 2, m: 2 }, { id: 'c', qty: 1, t: 3, m: 3 }];
        const p = page({ store, max: 1, tabs: 1 });
        p.window.Backpack.clear();
        expect(p.stored().filter((e) => e.del).map((e) => e.id).sort()).toEqual(['a', 'b', 'c']);
    });

    test('an add past the total across backpacks is refused', () => {
        const store = [{ id: 'a', qty: 1, t: 1, m: 1 }, { id: 'b', pack: 2, qty: 1, t: 2, m: 2 }, { id: 'c', pack: 2, qty: 1, t: 3, m: 3 }];
        const p = page({ store, max: 3, tabs: 1 });
        p.window.addToBackpack(p.rows[0]);
        expect(p.stored().filter((e) => !e.del)).toHaveLength(3);
        expect(ids['backpack-toast'].textContent).toBe('Backpacks are full (3 products in all)');
    });

    test('the optimizer takes from the active backpack', () => {
        const p = page({ store: two, tabs: 2, active: 2, sections: [[['uuid-1', 2, false, 'NM']]] });
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(live(p)).toEqual([[1, 'uuid-1', 'NM', 2], [2, 'uuid-1', 'NM', 3], [2, 'uuid-2', 'NM', 1]]);
    });
});

describe('the backpack tabs', () => {
    function open(p) { p.nav.click(); return ids['backpack-panel']; }
    const strip = () => ids['backpack-tabs'];
    const tabsOf = () => strip().children.filter((b) => b.classes.has('backpack-tab'));
    const labels = () => tabsOf().map((b) => b.children[0].textContent + ':' + b.children[1].textContent + (b.getAttribute('aria-selected') === 'true' ? '*' : ''));
    const names = () => ids['backpack-list'].querySelectorAll('.backpack-row-name').map((n) => n.textContent);
    const keydown = (n, key) => { const ev = { key, prevented: false, stopped: false, preventDefault() { this.prevented = true; }, stopPropagation() { this.stopped = true; } }; (n.listeners.keydown || []).forEach((fn) => fn(ev)); return ev; };
    const two = [{ id: 'uuid-1', name: 'One', qty: 2, t: 1, m: 1 }, { id: 'uuid-2', name: 'Two', pack: 2, qty: 3, t: 2, m: 2 }];

    test('one backpack and no room for another shows no strip', () => {
        open(page({ store: two.slice(0, 1) }));
        expect(strip().hidden).toBe(true);
    });

    test('a tier with room shows the one backpack and a +', () => {
        open(page({ store: two.slice(0, 1), tabs: 3 }));
        expect(strip().hidden).toBe(false);
        expect(strip().getAttribute('role')).toBe('tablist');
        expect(labels()).toEqual(['Backpack 1:2*']);
        expect(ids['backpack-tab-add'].getAttribute('aria-label')).toBe('Add a backpack');
    });

    test('+ opens an empty backpack the search add then fills', () => {
        const p = page({ store: two.slice(0, 1), tabs: 2 });
        open(p);
        ids['backpack-tab-add'].click();
        expect(labels()).toEqual(['Backpack 1:2', 'Backpack 2:0*']);
        expect(names()).toEqual([]);
        expect(strip().children.some((b) => b.classes.has('backpack-tab-add'))).toBe(false);
        expect(p.document.activeElement).toBe(tabsOf()[1]);
        p.window.addToBackpack(p.rows[1]);
        expect(labels()).toEqual(['Backpack 1:2', 'Backpack 2:1*']);
        expect(p.navCount.textContent).toBe('1');
        expect(p.stored().find((e) => e.id === 'uuid-2').pack).toBe(2);
    });

    test('picking a tab shows its backpack and moves the search buttons to it', () => {
        const p = page({ store: two, tabs: 2 });
        open(p);
        expect(names()).toEqual(['One']);
        tabsOf()[1].click();
        expect(names()).toEqual(['Two']);
        expect(labels()).toEqual(['Backpack 1:2', 'Backpack 2:3*']);
        expect(p.m.mtgban_backpack_active).toBe('2');
        expect(p.rows[0].classes.has('active')).toBe(false);
        expect(p.rows[1].children[0].textContent).toBe('3');
        expect(p.navCount.textContent).toBe('3');
    });

    test('the arrow keys move along the tabs', () => {
        const p = page({ store: two, tabs: 3 });
        open(p);
        expect(keydown(tabsOf()[0], 'ArrowRight').prevented).toBe(true);
        expect(p.m.mtgban_backpack_active).toBe('2');
        expect(p.document.activeElement).toBe(tabsOf()[1]);
        keydown(tabsOf()[1], 'ArrowRight');
        expect(p.m.mtgban_backpack_active).toBe('1');
        keydown(tabsOf()[0], 'ArrowLeft');
        expect(p.m.mtgban_backpack_active).toBe('2');
    });

    test('a tab is no button, and Enter or Space picks it as a click would', () => {
        const p = page({ store: two, tabs: 3 });
        open(p);
        expect(tabsOf().map((b) => b.tag)).toEqual(['div', 'div']);
        expect(keydown(tabsOf()[1], 'Enter').prevented).toBe(true);
        expect(p.m.mtgban_backpack_active).toBe('2');
        keydown(tabsOf()[0], ' ');
        expect(p.m.mtgban_backpack_active).toBe('1');
        keydown(tabsOf()[0], 'Enter');
        expect(strip().children.some((n) => n.classes.has('backpack-tab-field'))).toBe(true);
    });

    test('a backpack with cards the synced list lacks still has a tab', () => {
        open(page({ store: two, tabs: 1, tabList: [{ pack: 1, name: 'Trades' }] }));
        expect(strip().hidden).toBe(false);
        expect(labels()).toEqual(['Trades:2*', 'Backpack 2:3']);
        expect(strip().children.some((b) => b.classes.has('backpack-tab-add'))).toBe(false);
    });

    test('clicking the open tab renames it; Enter saves and Escape keeps the name', () => {
        const p = page({ store: two, tabs: 2 });
        open(p);
        tabsOf()[0].click();
        let field = strip().children[0];
        expect(field.getAttribute('aria-label')).toBe('Backpack name');
        expect(p.document.activeElement).toBe(field);
        field.value = '  Trade binder  ';
        keydown(field, 'Enter');
        expect(labels()[0]).toBe('Trade binder:2*');
        expect(JSON.parse(p.m.mtgban_backpack_tabs).map((t) => t.pack + ':' + t.name)).toEqual(['1:Trade binder', '2:Backpack 2']);
        expect(p.document.activeElement).toBe(tabsOf()[0]);
        tabsOf()[0].click();
        field = strip().children[0];
        field.value = 'Nope';
        const ev = keydown(field, 'Escape');
        expect(ev.stopped).toBe(true);
        expect(labels()[0]).toBe('Trade binder:2*');
        expect(ids['backpack-panel'].classes.has('open')).toBe(true);
    });

    test('leaving the field saves, and a blank or long name is held', () => {
        const p = page({ store: two, tabs: 2 });
        open(p);
        tabsOf()[0].click();
        let field = strip().children[0];
        field.value = 'x'.repeat(50);
        (field.listeners.blur || []).forEach((fn) => fn());
        expect(labels()[0]).toBe('x'.repeat(40) + ':2*');
        tabsOf()[0].click();
        field = strip().children[0];
        field.value = '   ';
        keydown(field, 'Enter');
        expect(labels()[0]).toBe('x'.repeat(40) + ':2*');
    });

    test('deleting a backpack with cards asks, drops it and its cards, and undo brings both back', () => {
        const p = page({ store: two, tabs: 2, active: 2, tabList: [{ pack: 1 }, { pack: 2, name: 'Trades' }] });
        open(p);
        const del = strip().children.find((b) => b.classes.has('backpack-tab-del'));
        expect(del.getAttribute('aria-label')).toBe('Delete Trades');
        del.click();
        expect(confirms).toEqual(['Delete Trades and its 1 product?']);
        expect(labels()).toEqual(['Backpack 1:2*']);
        expect(p.stored().find((e) => e.id === 'uuid-2').del).toBeDefined();
        ids['backpack-undo'].click();
        expect(labels()).toEqual(['Backpack 1:2', 'Trades:3*']);
        expect(names()).toEqual(['Two']);
    });

    test('an empty backpack goes without asking, and the last one has no ×', () => {
        const p = page({ store: two.slice(0, 1), tabs: 2, active: 2, tabList: [{ pack: 1 }, { pack: 2 }] });
        open(p);
        strip().children.find((b) => b.classes.has('backpack-tab-del')).click();
        expect(confirms).toEqual([]);
        expect(labels()).toEqual(['Backpack 1:2*']);
        expect(strip().children.some((b) => b.classes.has('backpack-tab-del'))).toBe(false);
    });

    test('undo opens the backpack its step changed', () => {
        const p = page({ store: two, tabs: 2 });
        open(p);
        p.window.Backpack.setQty('2/uuid-2', 9);
        expect(names()).toEqual(['One']);
        ids['backpack-undo'].click();
        expect(labels()).toEqual(['Backpack 1:2', 'Backpack 2:3*']);
    });

    test('a saved tab list carries stamps for the sync merge', () => {
        const p = page({ store: two.slice(0, 1), tabs: 3, tabList: [{ pack: 1, name: 'Main', m: 5 }, { pack: 2, name: 'Old', m: 5 }, { pack: 3, name: 'Gone', del: true, m: 6 }] });
        p.window.UserState = { now: () => 100 };
        const saved = () => JSON.parse(p.m.mtgban_backpack_tabs);
        open(p);
        expect(labels()).toEqual(['Main:2*', 'Old:0']);
        p.window.Backpack.renameTab(2, 'Trades');
        expect(saved()).toEqual([{ pack: 1, name: 'Main', m: 5, o: 0 }, { pack: 2, name: 'Trades', m: 100, o: 0 }, { pack: 3, name: 'Gone', del: true, m: 6 }]);
        p.window.UserState.now = () => 200;
        p.window.Backpack.deleteTab(2);
        expect(saved()).toEqual([{ pack: 1, name: 'Main', m: 5, o: 0 }, { pack: 2, del: true, m: 200 }, { pack: 3, name: 'Gone', del: true, m: 6 }]);
        p.window.renderBackpack();
        expect(labels()).toEqual(['Main:2*']);
        p.window.UserState.now = () => 300;
        ids['backpack-undo'].click();
        expect(saved().map((t) => [t.pack, t.name, t.m, t.del])).toEqual([[1, 'Main', 5, undefined], [2, 'Trades', 300, undefined], [3, 'Gone', 6, true]]);
        p.window.Backpack.addTab();
        expect(saved().map((t) => [t.pack, t.name, t.m, t.del])).toEqual([[1, 'Main', 5, undefined], [2, 'Trades', 300, undefined], [4, 'Backpack 4', 300, undefined], [3, 'Gone', 6, true]]);
    });

    test('a new backpack is numbered past the deleted ones too', () => {
        const p = page({ store: two.slice(0, 1), tabs: 4, tabList: [{ pack: 1, m: 5 }, { pack: 2, del: true, m: 6 }, { pack: 3, m: 5 }] });
        p.window.UserState = { now: () => 100 };
        p.window.Backpack.addTab();
        expect(p.window.Backpack.tabs().map((t) => [t.pack, t.name])).toEqual([[1, 'Backpack 1'], [3, 'Backpack 3'], [4, 'Backpack 4']]);
        const q = page({ store: [], tabs: 2, tabList: [] });
        q.window.Backpack.addTab();
        expect(q.window.Backpack.tabs().map((t) => t.pack)).toEqual([1, 2]);
    });

    test('deleting a backpack the list had deleted, or never named, stamps its delete now', () => {
        const p = page({ store: two, tabs: 3, tabList: [{ pack: 1, name: 'Main', m: 5 }, { pack: 2, name: 'Old', del: true, m: 6 }] });
        p.window.UserState = { now: () => 100 };
        expect(p.window.Backpack.tabs().map((t) => t.pack)).toEqual([1, 2]);
        p.window.Backpack.deleteTab(2);
        expect(JSON.parse(p.m.mtgban_backpack_tabs).filter((t) => t.del)).toEqual([{ pack: 2, del: true, m: 100 }]);
        const q = page({ store: two, tabs: 3, tabList: [{ pack: 1, name: 'Main', m: 5 }] });
        q.window.UserState = { now: () => 100 };
        q.window.Backpack.deleteTab(2);
        expect(JSON.parse(q.m.mtgban_backpack_tabs).filter((t) => t.del)).toEqual([{ pack: 2, del: true, m: 100 }]);
    });

    test('another window changing the tabs re-renders', () => {
        const p = page({ store: two, tabs: 2 });
        open(p);
        p.m.mtgban_backpack_active = '2';
        p.fireStorage('mtgban_backpack_active');
        expect(names()).toEqual(['Two']);
        p.m.mtgban_backpack_tabs = JSON.stringify([{ pack: 1, name: 'A' }, { pack: 2, name: 'B' }]);
        p.fireStorage('mtgban_backpack_tabs');
        expect(labels()).toEqual(['A:2', 'B:3*']);
    });
});

describe('taking from the open backpack on a send', () => {
    const live = (p) => p.stored().filter((e) => !e.del).map((e) => [e.pack, e.id, e.qty]).sort();
    const store = [{ id: 'uuid-1', qty: 2, t: 1, m: 1 }, { id: 'uuid-1', pack: 2, qty: 3, t: 2, m: 2 }];
    const tabList = [{ pack: 1 }, { pack: 2, name: 'Trades' }];

    // sent sends backpack 2 and returns the session the Upload page opens with.
    function sent() {
        const p = page({ store, tabs: 2, active: 2, tabList });
        p.nav.click();
        ids['backpack-send'].click();
        return p.sm;
    }

    test('the Upload page showing the send takes from the open backpack, warning it is not the one sent', () => {
        const session = sent();
        const p = page({ store, tabs: 2, active: 1, tabList, session, ban: { canUpload: true, priced: ['uuid-1'] }, sections: [[['uuid-1', 1, false, 'NM']]] });
        expect(p.optSections[0].take.hidden).toBe(false);
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(confirms).toEqual(["Remove 1 item from Backpack 1? These items were sent from Trades."]);
        expect(live(p)).toEqual([[1, 'uuid-1', 1], [2, 'uuid-1', 3]]);
        expect(ids['backpack-toast'].textContent).toBe('Removed 1 copy from Backpack 1');
        // The condition and copies menu (upload-edit.js) still edits the backpack sent
        expect(p.window.Backpack.sentPack()).toBe(2);
    });

    test('the Upload page showing the send names its backpack beside Results', () => {
        const session = sent();
        const p = page({ store, tabs: 2, active: 1, tabList, session, ban: { canUpload: true, priced: ['uuid-1'] }, heading: true });
        expect(ids['upload-pack-from'].hidden).toBe(false);
        expect(ids['upload-pack-from'].textContent).toBe(' from Trades');
        expect(p.document.title).toBe('Trades - BAN Upload');
        p.m.mtgban_backpack_tabs = JSON.stringify([{ pack: 1 }, { pack: 2, name: 'Binder' }]);
        p.fireStorage('mtgban_backpack_tabs');
        expect(ids['upload-pack-from'].textContent).toBe(' from Binder');
        expect(p.document.title).toBe('Binder - BAN Upload');
    });

    test('the send page names no backpack once its backpack is deleted', () => {
        const session = sent();
        const p = page({ store, tabs: 2, active: 1, tabList, session, ban: { canUpload: true, priced: ['uuid-1'] }, heading: true });
        p.window.Backpack.deleteTab(2);
        p.window.renderBackpack();
        expect(ids['upload-pack-from'].hidden).toBe(true);
        expect(ids['upload-pack-from'].textContent).toBe('');
        expect(p.document.title).toBe('2 cards - BAN Upload');
    });

    test('a send from the only backpack keeps the card count in the tab title', () => {
        const session = sent();
        const p = page({ store: [store[1]], tabs: 1, active: 2, tabList: [{ pack: 2, name: 'Trades' }], session, ban: { canUpload: true, priced: ['uuid-1'] }, heading: true });
        expect(ids['upload-pack-from'].hidden).toBe(false);
        expect(p.document.title).toBe('2 cards - BAN Upload');
    });

    test('an Upload page of other cards names no backpack', () => {
        const session = sent();
        page({ store, tabs: 2, active: 1, tabList, session, ban: { canUpload: true, priced: ['uuid-9'] }, heading: true });
        expect(ids['upload-pack-from'].hidden).toBe(true);
        expect(ids['upload-pack-from'].textContent).toBe('');
    });

    test('the Upload page showing the send takes from its backpack with no warning while it is open', () => {
        const session = sent();
        const p = page({ store, tabs: 2, active: 2, tabList, session, ban: { canUpload: true, priced: ['uuid-1'] }, sections: [[['uuid-1', 1, false, 'NM']]] });
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(confirms).toEqual(["Remove 1 item from Trades?"]);
        expect(live(p)).toEqual([[1, 'uuid-1', 2], [2, 'uuid-1', 2]]);
    });

    test('the take button follows the open backpack, not the one sent', () => {
        const session = sent();
        const p = page({ store: [store[1]], tabs: 2, active: 1, tabList, session, ban: { canUpload: true, priced: ['uuid-1'] }, sections: [[['uuid-1', 1, false, 'NM']]] });
        expect(p.optSections[0].take.hidden).toBe(true);
    });

    test('a page posting itself back still knows the backpack sent', () => {
        const session = sent();
        page({ store, tabs: 2, active: 1, tabList, session, ban: { canUpload: true, priced: ['uuid-1'] } });
        const p = page({ store, tabs: 2, active: 1, tabList, session, ban: { canUpload: true, priced: ['uuid-1'] }, sections: [[['uuid-1', 1, false, 'NM']]] });
        expect(p.window.Backpack.sentPack()).toBe(2);
    });

    test('a re-price posting the rows in another order still knows the backpack sent', () => {
        const more = [...store, { id: 'uuid-2', pack: 2, qty: 1, t: 3, m: 3 }];
        const s = page({ store: more, tabs: 2, active: 2, tabList });
        s.nav.click();
        ids['backpack-send'].click();
        const priced = JSON.parse(s.sm.mtgban_backpack_sent).ids.slice().reverse();
        expect(priced).toEqual(['uuid-1', 'uuid-2']);
        const p = page({ store: more, tabs: 2, active: 1, tabList, session: s.sm, ban: { canUpload: true, priced }, sections: [[['uuid-1', 1, false, 'NM']]] });
        expect(p.window.Backpack.sentPack()).toBe(2);
    });

    // reprice leaves the send's page with these result rows and returns the page pricing priced.
    function reprice(results, priced) {
        const more = [...store, { id: 'uuid-2', pack: 2, qty: 1, t: 3, m: 3 }];
        const s = page({ store: more, tabs: 2, active: 2, tabList });
        s.nav.click();
        ids['backpack-send'].click();
        const first = page({ store: more, tabs: 2, active: 1, tabList, session: s.sm, ban: { canUpload: true, priced: ['uuid-2', 'uuid-1'] }, results });
        expect(first.window.Backpack.sentPack()).toBe(2);
        first.firePagehide();
        return page({ store: more, tabs: 2, active: 1, tabList, session: s.sm, ban: { canUpload: true, priced } });
    }

    test('a re-price after a card was added in a second condition still knows the backpack sent', () => {
        const p = reprice([['uuid-2', 1, 'NM'], ['uuid-1', 3, 'NM'], ['uuid-1', 1, 'SP']], ['uuid-2', 'uuid-1', 'uuid-1']);
        expect(p.window.Backpack.sentPack()).toBe(2);
    });

    test('a re-price after a row was struck from results still knows the backpack sent', () => {
        const p = reprice([['uuid-2', 1, 'NM', true], ['uuid-1', 3, 'NM']], ['uuid-1']);
        expect(p.window.Backpack.sentPack()).toBe(2);
    });

    test('a send from the page showing a send keeps the new send', () => {
        const session = sent();
        const more = [...store, { id: 'uuid-2', pack: 2, qty: 1, t: 3, m: 3 }];
        const p = page({ store: more, tabs: 2, active: 2, tabList, session, ban: { canUpload: true, priced: ['uuid-1'] }, results: [['uuid-1', 3, 'NM']] });
        expect(p.window.Backpack.sentPack()).toBe(2);
        p.nav.click();
        ids['backpack-send'].click();
        p.firePagehide();
        expect(JSON.parse(session.mtgban_backpack_sent)).toEqual({ pack: 2, ids: ['uuid-2', 'uuid-1'] });
    });

    test('a page that is not the send leaves the send as it was', () => {
        const session = sent();
        const other = page({ store, tabs: 2, active: 1, tabList, session, ban: { canUpload: true, priced: ['uuid-9'] }, results: [['uuid-9', 1, 'NM']] });
        other.firePagehide();
        expect(JSON.parse(session.mtgban_backpack_sent).ids).toEqual(['uuid-1']);
    });

    test('a later upload of some of the cards sent is not the send', () => {
        const more = [...store, { id: 'uuid-2', pack: 2, qty: 1, t: 3, m: 3 }];
        const s = page({ store: more, tabs: 2, active: 2, tabList });
        s.nav.click();
        ids['backpack-send'].click();
        const p = page({ store: more, tabs: 2, active: 1, tabList, session: s.sm, ban: { canUpload: true, priced: ['uuid-1'] } });
        expect(p.window.Backpack.sentPack()).toBe(0);
    });

    test('an Upload page of other cards takes from the open backpack', () => {
        const session = sent();
        const p = page({ store, tabs: 2, active: 1, tabList, session, ban: { canUpload: true, priced: ['uuid-1', 'uuid-9'] }, sections: [[['uuid-1', 1, false, 'NM']]] });
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(live(p)).toEqual([[1, 'uuid-1', 1], [2, 'uuid-1', 3]]);
    });
});

describe('moving cards between backpacks', () => {
    function open(p) { p.nav.click(); return ids['backpack-panel']; }
    const live = (p) => p.stored().filter((e) => !e.del).map((e) => [e.pack, e.id, e.cond, e.qty]).sort();
    const rowsOf = () => ids['backpack-list'].children;
    const tabsOf = () => ids['backpack-tabs'].children.filter((b) => b.classes.has('backpack-tab'));
    const fire = (n, type, ev) => (n.listeners[type] || []).forEach((fn) => fn(ev));
    const pick = (sel, v) => { sel.value = v; fire(sel, 'change'); };
    const moves = (sel) => sel.children.filter((g) => g.tag === 'optgroup' && g.getAttribute('label') === 'Move to').flatMap((g) => g.children.map((o) => o.value + ':' + o.textContent));
    const transfer = (types = []) => ({ types, data: {}, setData(t, v) { this.data[t] = v; this.types = [t]; }, getData(t) { return this.data[t]; } });
    const dragEvent = (dt) => ({ dataTransfer: dt, prevented: false, preventDefault() { this.prevented = true; } });
    const tabList = [{ pack: 1 }, { pack: 2, name: 'Trades' }, { pack: 3 }];
    const store = [{ id: 'uuid-1', name: 'One', qty: 2, t: 2, m: 2 }, { id: 'uuid-2', name: 'Two', cond: 'SP', qty: 1, t: 1, m: 1 }, { id: 'uuid-1', name: 'One', pack: 2, qty: 3, t: 1, m: 1 }];

    test('one backpack has nothing to move to', () => {
        const p = page({ store: store.slice(0, 2) });
        open(p);
        expect(rowsOf()[0].querySelector('.backpack-row-art').getAttribute('draggable')).toBeNull();
        expect(moves(rowsOf()[0].querySelector('.backpack-cond'))).toEqual([]);
    });

    test('the dropdown moves every copy to another backpack, joining what is there', () => {
        const p = page({ store, tabs: 3, tabList });
        open(p);
        const sel = rowsOf()[0].querySelector('.backpack-cond');
        expect(moves(sel)).toEqual(['@2:Trades', '@3:Backpack 3']);
        pick(sel, '@2');
        expect(live(p)).toEqual([[1, 'uuid-2', 'SP', 1], [2, 'uuid-1', 'NM', 5]]);
        expect(ids['backpack-toast'].textContent).toBe('Moved to Trades');
        expect(tabsOf().map((b) => b.children[1].textContent)).toEqual(['1', '5', '0']);
        expect(p.m.mtgban_backpack_active).toBeUndefined();
        expect(p.document.activeElement).toBe(tabsOf()[0]);
    });

    test('a row dragged by its art onto another tab moves there', () => {
        const p = page({ store, tabs: 3, tabList });
        open(p);
        const row = rowsOf()[1];
        const art = row.querySelector('.backpack-row-art');
        expect(row.getAttribute('draggable')).toBeNull();
        expect(art.getAttribute('draggable')).toBe('true');
        const dt = transfer();
        fire(art, 'dragstart', dragEvent(dt));
        expect(row.classes.has('dragging')).toBe(true);
        const target = tabsOf()[2];
        const over = dragEvent(dt);
        fire(target, 'dragover', over);
        expect(over.prevented).toBe(true);
        expect(target.classes.has('drop-target')).toBe(true);
        fire(target, 'drop', dragEvent(dt));
        expect(live(p)).toEqual([[1, 'uuid-1', 'NM', 2], [2, 'uuid-1', 'NM', 3], [3, 'uuid-2', 'SP', 1]]);
        expect(ids['backpack-toast'].textContent).toBe('Moved to Backpack 3');
    });

    test('a tab takes no other drag, and the open tab takes none', () => {
        const p = page({ store, tabs: 3, tabList });
        open(p);
        const over = dragEvent(transfer(['text/plain']));
        fire(tabsOf()[1], 'dragover', over);
        expect(over.prevented).toBe(false);
        const dt = transfer();
        fire(rowsOf()[0].querySelector('.backpack-row-art'), 'dragstart', dragEvent(dt));
        const onOpen = dragEvent(dt);
        fire(tabsOf()[0], 'dragover', onOpen);
        expect(onOpen.prevented).toBe(false);
    });

    test('a tab dragged onto another takes its place, and the order is kept', () => {
        const p = page({ store, tabs: 3, tabList });
        open(p);
        const order = () => tabsOf().map((b) => b.getAttribute('data-pack'));
        const cards = p.m.mtgban_backpack;
        expect(tabsOf().every((b) => b.getAttribute('draggable') === 'true')).toBe(true);
        const dt = transfer();
        fire(tabsOf()[2], 'dragstart', dragEvent(dt));
        expect(tabsOf()[2].classes.has('dragging')).toBe(true);
        const over = dragEvent(dt);
        fire(tabsOf()[0], 'dragover', over);
        expect(over.prevented).toBe(true);
        expect(tabsOf()[0].classes.has('drop-before')).toBe(true);
        fire(tabsOf()[0], 'drop', dragEvent(dt));
        expect(order()).toEqual(['3', '1', '2']);
        expect(JSON.parse(p.m.mtgban_backpack_tabs).map((t) => t.pack + ':' + t.name)).toEqual(['3:Backpack 3', '1:Backpack 1', '2:Trades']);
        // Rightward it lands after the tab it was dropped on.
        fire(tabsOf()[0], 'dragstart', dragEvent(dt));
        fire(tabsOf()[1], 'dragover', dragEvent(dt));
        expect(tabsOf()[1].classes.has('drop-after')).toBe(true);
        fire(tabsOf()[1], 'drop', dragEvent(dt));
        expect(order()).toEqual(['1', '3', '2']);
        expect(JSON.parse(p.m.mtgban_backpack_tabs).every((t) => t.o > 0)).toBe(true);
        expect(p.m.mtgban_backpack).toBe(cards);
    });

    test('Alt+Arrow carries the focused tab along the strip, stopping at the ends', () => {
        const p = page({ store, tabs: 3, tabList });
        open(p);
        const order = () => tabsOf().map((b) => b.getAttribute('data-pack'));
        const press = (n, key) => { const ev = { key, altKey: true, prevented: false, preventDefault() { this.prevented = true; } }; fire(n, 'keydown', ev); return ev; };
        expect(press(tabsOf()[0], 'ArrowRight').prevented).toBe(true);
        expect(order()).toEqual(['2', '1', '3']);
        expect(p.document.activeElement).toBe(tabsOf()[1]);
        expect(tabsOf()[1].getAttribute('aria-selected')).toBe('true');
        press(tabsOf()[1], 'ArrowRight');
        press(tabsOf()[2], 'ArrowRight');
        expect(order()).toEqual(['2', '3', '1']);
        press(tabsOf()[2], 'ArrowLeft');
        expect(order()).toEqual(['2', '1', '3']);
        expect(JSON.parse(p.m.mtgban_backpack_tabs).map((t) => t.pack)).toEqual([2, 1, 3]);
    });

    test('a vertical wheel scrolls an overflowing strip sideways', () => {
        const p = page({ store, tabs: 3, tabList });
        open(p);
        const s = ids['backpack-tabs'];
        const wheel = (deltaY, deltaMode = 0, deltaX = 0) => { const ev = { deltaY, deltaX, deltaMode, prevented: false, preventDefault() { this.prevented = true; } }; fire(s, 'wheel', ev); return ev; };
        Object.assign(s, { scrollWidth: 400, clientWidth: 400, scrollLeft: 0 });
        expect(wheel(50).prevented).toBe(false);
        s.scrollWidth = 1200;
        expect(wheel(50).prevented).toBe(true);
        wheel(3, 1);
        expect(s.scrollLeft).toBe(98);
        expect(wheel(10, 0, 40).prevented).toBe(false);
        expect(s.scrollLeft).toBe(98);
    });

    test('a tab takes no drop of itself, a card drop does not reorder, one tab does not drag', () => {
        const p = page({ store, tabs: 3, tabList });
        open(p);
        const dt = transfer();
        fire(tabsOf()[1], 'dragstart', dragEvent(dt));
        const self = dragEvent(dt);
        fire(tabsOf()[1], 'dragover', self);
        expect(self.prevented).toBe(false);
        fire(tabsOf()[1], 'dragend', dragEvent(dt));
        fire(rowsOf()[0].querySelector('.backpack-row-art'), 'dragstart', dragEvent(dt));
        fire(tabsOf()[2], 'drop', dragEvent(dt));
        expect(tabsOf().map((b) => b.getAttribute('data-pack'))).toEqual(['1', '2', '3']);
        open(page({ store: store.slice(0, 2), tabs: 3 }));
        expect(tabsOf()[0].getAttribute('draggable')).toBeNull();
    });

    test('a tab drag that ended unseen does not reorder on a later card drop', () => {
        const p = page({ store, tabs: 3, tabList });
        open(p);
        const dt = transfer();
        // No dragend: a render removed the dragged tab mid-drag.
        fire(tabsOf()[2], 'dragstart', dragEvent(dt));
        fire(rowsOf()[1].querySelector('.backpack-row-art'), 'dragstart', dragEvent(dt));
        const over = dragEvent(dt);
        fire(tabsOf()[0], 'dragover', over);
        expect(over.prevented).toBe(false);
        fire(tabsOf()[1], 'drop', dragEvent(dt));
        expect(tabsOf().map((b) => b.getAttribute('data-pack'))).toEqual(['1', '2', '3']);
        expect(live(p)).toEqual([[1, 'uuid-1', 'NM', 2], [2, 'uuid-1', 'NM', 3], [2, 'uuid-2', 'SP', 1]]);
    });

    test('a full backpack refuses a new card but takes more copies of one it holds', () => {
        const full = [{ id: 'a', pack: 2, qty: 1, t: 1, m: 1 }, { id: 'uuid-1', pack: 2, qty: 997, t: 1, m: 1 }];
        const p = page({ store: [{ id: 'uuid-1', qty: 2, t: 2, m: 2 }, { id: 'uuid-2', qty: 1, t: 1, m: 1 }, ...full], max: 2, tabs: 2, tabList });
        expect(p.window.Backpack.moveTo('uuid-2', 2)).toBe(false);
        expect(ids['backpack-toast'].textContent).toBe('Trades is full (2 products)');
        expect(p.window.Backpack.moveTo('uuid-1', 2)).toBe(true);
        expect(live(p)).toEqual([[1, 'uuid-2', 'NM', 1], [2, 'a', 'NM', 1], [2, 'uuid-1', 'NM', 999]]);
    });

    test('a move that would pass 999 copies is refused with the ceiling', () => {
        const p = page({ store: [{ id: 'uuid-1', qty: 2, t: 2, m: 2 }, { id: 'uuid-1', pack: 2, qty: 998, t: 1, m: 1 }], tabs: 2, tabList });
        const before = p.m.mtgban_backpack;
        expect(p.window.Backpack.moveTo('uuid-1', 2)).toBe(false);
        expect(p.m.mtgban_backpack).toBe(before);
        expect(ids['backpack-toast'].textContent).toBe('999 copies is the most for one product');
    });

    test('a refused drop clears the tab\'s outline', () => {
        const p = page({ store: [{ id: 'uuid-1', qty: 2, t: 2, m: 2 }, { id: 'uuid-1', pack: 2, qty: 998, t: 1, m: 1 }], tabs: 2, tabList });
        open(p);
        const dt = transfer();
        fire(rowsOf()[0].querySelector('.backpack-row-art'), 'dragstart', dragEvent(dt));
        const target = tabsOf()[1];
        fire(target, 'dragover', dragEvent(dt));
        fire(target, 'drop', dragEvent(dt));
        expect(target.classes.has('drop-target')).toBe(false);
    });

    test('undo puts a moved card back where it was', () => {
        const p = page({ store, tabs: 3, tabList });
        p.window.Backpack.moveTo('uuid-2|SP', 3);
        p.window.Backpack.undo();
        expect(live(p)).toEqual([[1, 'uuid-1', 'NM', 2], [1, 'uuid-2', 'SP', 1], [2, 'uuid-1', 'NM', 3]]);
    });
});

describe('the condition dropdown', () => {
    function open(p) { p.nav.click(); return ids['backpack-panel']; }
    const live = (p) => p.stored().filter((e) => !e.del).map((e) => [e.id, e.cond, e.qty]).sort();
    const selects = (panel) => panel.querySelectorAll('.backpack-cond');
    const pick = (sel, v) => { sel.value = v; (sel.listeners.change || []).forEach((fn) => fn()); };
    const choices = (sel) => sel.children.filter((o) => o.tag === 'option').map((o) => o.value);
    const adds = (sel) => sel.children.filter((o) => o.tag === 'optgroup' && o.getAttribute('label') !== 'Price paid').flatMap((g) => g.children.map((o) => [o.value, o.textContent]));

    test('offers every grade, NM picked, and to add the card in the others', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        const sel = selects(open(p))[0];
        expect(sel.getAttribute('aria-label')).toBe('Condition');
        expect(sel.value).toBe('NM');
        expect(choices(sel)).toEqual(['NM', 'SP', 'MP', 'HP', 'PO']);
        expect(sel.children[0].getAttribute('title')).toBe('Near Mint');
        expect(sel.children.find((o) => o.tag === 'optgroup').getAttribute('label')).toBe('Add another condition');
        expect(adds(sel)).toEqual([['+SP', 'Also as SP'], ['+MP', 'Also as MP'], ['+HP', 'Also as HP'], ['+PO', 'Also as PO']]);
    });

    test('a grade another entry of the card holds is not offered', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }, { id: 'uuid-1', name: 'A', cond: 'MP', qty: 1, t: 1, m: 1 }, { id: 'uuid-2', name: 'B', cond: 'SP', qty: 1, t: 0, m: 0 }] });
        const [nm, mp] = selects(open(p));
        expect(mp.value).toBe('MP');
        expect(choices(nm)).toEqual(['NM', 'SP', 'HP', 'PO']);
        expect(choices(mp)).toEqual(['SP', 'MP', 'HP', 'PO']);
        expect(adds(nm).map((a) => a[0])).toEqual(['+SP', '+HP', '+PO']);
    });

    test('with every grade held there is nothing to add', () => {
        const store = ['NM', 'SP', 'MP', 'HP', 'PO'].map((cond) => ({ id: 'uuid-1', name: 'A', cond, qty: 1, t: 1, m: 1 }));
        const sel = selects(open(page({ store })))[0];
        expect(choices(sel)).toEqual(['NM']);
        expect(adds(sel)).toEqual([]);
    });

    test('picking a grade moves the entry with its copies and place, and keeps focus on it', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 3, t: 5, m: 5 }, { id: 'uuid-2', name: 'B', qty: 1, t: 1, m: 1 }] });
        const panel = open(p);
        pick(selects(panel)[0], 'HP');
        expect(live(p)).toEqual([['uuid-1', 'HP', 3], ['uuid-2', 'NM', 1]]);
        expect(p.stored().find((e) => e.id === 'uuid-1' && !e.del).t).toBe(5);
        expect(p.stored().find((e) => e.id === 'uuid-1' && e.del).cond).toBe('NM');
        expect(panel.querySelectorAll('.backpack-row-name').map((n) => n.textContent)).toEqual(['A', 'B']);
        expect(selects(panel)[0].value).toBe('HP');
        expect(p.document.activeElement).toBe(selects(panel)[0]);
        expect(p.rows[0].classes.has('active')).toBe(true);
        expect(p.minus[0].hidden).toBe(true);
    });

    test('cards added together keep their places through a grade change, an add, a removal, a Clear and their undo', () => {
        const store = ['A', 'B', 'C', 'D'].map((name, i) => ({ id: 'uuid-' + i, name, qty: 1, t: 7, m: 7 }));
        const p = page({ store });
        const panel = open(p);
        const list = ids['backpack-list'];
        const names = () => panel.querySelectorAll('.backpack-row-name').map((n) => n.textContent);
        list.scrollTop = 300;
        selects(panel)[1].focus();
        pick(selects(panel)[1], 'SP');
        expect(names()).toEqual(['A', 'B', 'C', 'D']);
        expect(selects(panel)[1].value).toBe('SP');
        expect(list.scrollTop).toBe(300);
        pick(selects(panel)[2], '+HP');
        expect(names()).toEqual(['A', 'B', 'C', 'C', 'D']);
        expect(selects(panel).map((s) => s.value)).toEqual(['NM', 'SP', 'NM', 'HP', 'NM']);
        pick(selects(panel)[0], 'PO');
        expect(names()).toEqual(['A', 'B', 'C', 'C', 'D']);
        for (let i = 0; i < 3; i++) ids['backpack-undo'].click();
        expect(names()).toEqual(['A', 'B', 'C', 'D']);
        panel.querySelectorAll('.backpack-minus')[2].click();
        panel.querySelectorAll('.backpack-minus')[2].click();
        expect(names()).toEqual(['A', 'B']);
        ids['backpack-undo'].click();
        expect(names()).toEqual(['A', 'B', 'D']);
        ids['backpack-undo'].click();
        expect(names()).toEqual(['A', 'B', 'C', 'D']);
        p.window.Backpack.clear();
        ids['backpack-undo'].click();
        expect(names()).toEqual(['A', 'B', 'C', 'D']);
        expect(selects(panel).map((s) => s.value)).toEqual(['NM', 'NM', 'NM', 'NM']);
    });

    test('picking an add puts one copy in that grade beside the entry', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 3, t: 5, m: 5 }, { id: 'uuid-2', name: 'B', qty: 1, t: 9, m: 9 }] });
        const panel = open(p);
        pick(selects(panel)[1], '+MP');
        expect(live(p)).toEqual([['uuid-1', 'MP', 1], ['uuid-1', 'NM', 3], ['uuid-2', 'NM', 1]]);
        const sels = selects(panel);
        expect(sels.map((x) => x.value)).toEqual(['NM', 'NM', 'MP']);
        expect(p.document.activeElement).toBe(sels[1]);
        expect(choices(sels[1])).toEqual(['NM', 'SP', 'HP', 'PO']);
        expect(ids['backpack-count'].textContent).toBe('5 copies of 3 products');
    });

    test('an add into a full backpack toasts and writes nothing', () => {
        const store = [];
        for (let i = 0; i < 100; i++) store.push({ id: i === 0 ? 'uuid-1' : 'c' + i, name: 'c', qty: 1, t: i, m: i });
        const p = page({ store });
        const before = p.m.mtgban_backpack;
        expect(p.window.Backpack.addCond('uuid-1', 'SP')).toBe(false);
        expect(p.m.mtgban_backpack).toBe(before);
        expect(ids['backpack-toast'].textContent).toBe('Backpack is full (100 products)');
    });

    test('a split leaves some copies and moves the rest to a grade, one undo step', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, paid: 7, t: 1, m: 1 }] });
        expect(p.window.Backpack.split('uuid-1', 1, 10, 'SP', 1, 4)).toBe(true);
        expect(live(p)).toEqual([['uuid-1', 'NM', 1], ['uuid-1', 'SP', 1]]);
        expect(p.stored().filter((e) => !e.del).map((e) => e.paid)).toEqual([10, 4]);
        p.window.Backpack.undo();
        expect(live(p)).toEqual([['uuid-1', 'NM', 2]]);
        expect(p.stored().filter((e) => !e.del).map((e) => e.paid)).toEqual([7]);
    });

    test('a split into a new grade of a full backpack toasts and writes nothing', () => {
        const store = [];
        for (let i = 0; i < 100; i++) store.push({ id: i === 0 ? 'uuid-1' : 'c' + i, name: 'c', qty: i === 0 ? 2 : 1, t: i, m: i });
        const p = page({ store });
        const before = p.m.mtgban_backpack;
        expect(p.window.Backpack.split('uuid-1', 1, '', 'SP', 1, '')).toBe(false);
        expect(p.m.mtgban_backpack).toBe(before);
        expect(ids['backpack-toast'].textContent).toBe('Backpack is full (100 products)');
    });

    test('NM to SP and back leaves one live NM entry, and undo walks it back', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        p.window.Backpack.setCond('uuid-1', 'SP');
        p.window.Backpack.setCond('uuid-1|SP', 'NM');
        expect(live(p)).toEqual([['uuid-1', 'NM', 2]]);
        expect(p.stored().filter((e) => e.cond === 'NM')).toHaveLength(1);
        p.window.Backpack.undo();
        expect(live(p)).toEqual([['uuid-1', 'SP', 2]]);
        p.window.Backpack.undo();
        expect(live(p)).toEqual([['uuid-1', 'NM', 2]]);
        expect(p.window.Backpack.undo()).toBe(false);
    });

    test('moving into a grade the card already holds adds the copies to it', () => {
        const p = page({ store: [{ id: 'uuid-1', qty: 2, t: 1, m: 1 }, { id: 'uuid-1', cond: 'SP', qty: 997, t: 1, m: 1 }] });
        p.window.Backpack.setCond('uuid-1', 'SP');
        expect(live(p)).toEqual([['uuid-1', 'SP', 999]]);
        p.window.Backpack.undo();
        expect(live(p)).toEqual([['uuid-1', 'NM', 2], ['uuid-1', 'SP', 997]]);
    });

    test('Tab moves through the dropdown inside the panel', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        const sel = selects(open(p))[0];
        sel.focus();
        expect(p.key('Tab')).toBe(false);
        expect(p.key('Tab', true)).toBe(false);
    });
});

describe('the price paid', () => {
    const open = (p) => { p.nav.click(); return ids['backpack-panel']; };
    const press = (n, key) => { const ev = { key, stopped: false, preventDefault() {}, stopPropagation() { this.stopped = true; } }; n.listeners.keydown.forEach((fn) => fn(ev)); return ev; };
    const leave = (n) => n.listeners.blur.forEach((fn) => fn());
    const paid = (p) => p.stored().filter((e) => !e.del).map((e) => [e.id, e.cond, e.qty, e.paid]).sort();
    const entry = (id, extra) => Object.assign({ id, name: id, cond: 'NM', pack: 1, qty: 1, t: 1, m: 1 }, extra);
    // edit opens the first row's price from its line and types v.
    const edit = (panel, v) => { panel.querySelector('.backpack-row-paid').click(); const f = panel.querySelector('.backpack-paid-field'); f.value = v; return f; };

    test('the line sets it on that entry, redrawing the row and keeping focus there', () => {
        const p = page({ store: [entry('uuid-1', { t: 5 }), entry('uuid-2')] });
        const panel = open(p);
        const other = panel.querySelectorAll('.backpack-row')[1];
        const line = panel.querySelector('.backpack-row-paid');
        expect([line.tag, line.getAttribute('class'), line.textContent]).toEqual(['button', 'backpack-row-paid none', 'Price n/a']);
        expect(panel.querySelector('.backpack-cond').children.some((o) => o.value === '$')).toBe(false);
        const field = edit(panel, '4.256');
        expect(p.document.activeElement).toBe(field);
        expect(panel.querySelector('.backpack-row').querySelector('.backpack-row-paid')).toBe(null);
        press(field, 'Enter');
        expect(paid(p)).toEqual([['uuid-1', 'NM', 1, 4.26], ['uuid-2', 'NM', 1, undefined]]);
        expect(p.stored()[0].m).toBeGreaterThan(1);
        expect(panel.querySelector('.backpack-row-paid').textContent).toBe('Price $ 4.26');
        expect([panel.querySelector('.backpack-row-paid').getAttribute('class'), panel.querySelector('.backpack-row-paid').getAttribute('aria-label')]).toEqual(['backpack-row-paid', null]);
        expect(p.document.activeElement).toBe(panel.querySelector('.backpack-row-paid'));
        expect(panel.querySelectorAll('.backpack-row')[1]).toBe(other);
        expect(p.tracked).toContainEqual(['ui.backpack.card', 'paid']);
        // The field starts from the price
        panel.querySelector('.backpack-row-paid').click();
        expect(panel.querySelector('.backpack-paid-field').value).toBe('4.26');
    });

    test.each([false, true])('it follows the grade and count, field and all (mobile %p)', (mobile) => {
        const p = page({ mobile, store: [entry('uuid-1', { paid: 2 })] });
        const panel = open(p);
        const ctl = panel.querySelector('.backpack-row-ctl');
        expect(ctl.children.map((n) => n.getAttribute('class'))).toEqual(['backpack-cond', 'backpack-minus', 'backpack-qty', 'backpack-plus', 'backpack-row-paid']);
        const field = edit(panel, '3');
        expect(field.parentNode.parentNode).toBe(ctl);
        press(field, 'Enter');
        expect(paid(p)[0][3]).toBe(3);
        expect(ctl.children[4].textContent).toBe('Price $ 3.00');
    });

    test('Escape keeps it, leaving the field saves it, a blank one takes it away and Undo brings it back', () => {
        const p = page({ store: [entry('uuid-1', { paid: 3 })] });
        const panel = open(p);
        expect(press(edit(panel, '9'), 'Escape').stopped).toBe(true);
        expect(paid(p)[0][3]).toBe(3);
        expect(ids['backpack-undo'].disabled).toBe(true);
        leave(edit(panel, '5'));
        expect(paid(p)[0][3]).toBe(5);
        expect(ids['backpack-undo'].disabled).toBe(false);
        leave(edit(panel, ''));
        expect(paid(p)[0][3]).toBe(undefined);
        expect(panel.querySelector('.backpack-row-paid').textContent).toBe('Price n/a');
        ids['backpack-undo'].click();
        expect(paid(p)[0][3]).toBe(5);
        expect(panel.querySelector('.backpack-row-paid').textContent).toBe('Price $ 5.00');
    });

    test('a redraw waits for the field, and the row keeps the control a click leaves it for', () => {
        const p = page({ store: [entry('uuid-1'), entry('uuid-2')] });
        const panel = open(p);
        const field = edit(panel, '1');
        p.window.Backpack.setQty('uuid-2', 4);
        p.window.renderBackpack();
        expect(panel.querySelector('.backpack-paid-field')).toBe(field);
        expect(paid(p)[0][3]).toBe(undefined);
        field.value = '15';
        press(field, 'Enter');
        expect(paid(p)).toEqual([['uuid-1', 'NM', 1, 15], ['uuid-2', 'NM', 4, undefined]]);
        expect(panel.querySelector('.backpack-row-paid').textContent).toBe('Price $ 15.00');
        expect(panel.querySelectorAll('.backpack-qty')[1].textContent).toBe('4');
        expect(p.document.activeElement).toBe(panel.querySelector('.backpack-row-paid'));

        const plus = panel.querySelector('.backpack-plus');
        leave(edit(panel, '20'));
        expect(panel.querySelector('.backpack-plus')).toBe(plus);
        plus.click();
        expect(paid(p)[0]).toEqual(['uuid-1', 'NM', 2, 20]);
    });

    test('a stored or typed price that is none counts as none', () => {
        const store = ['x', -2, 0, null, 1e9, '3.5m'].map((v, i) => entry('uuid-' + i, { paid: v }));
        expect(page({ store }).window.Backpack.read().map((e) => e.paid)).toEqual([undefined, undefined, undefined, undefined, undefined, undefined]);
        const p = page({ store: [entry('uuid-1', { paid: 3 })] });
        expect(p.window.Backpack.setPaid('uuid-1', '3')).toBe(false);
        for (const v of ['-1', '1500000', 'x']) expect(p.window.Backpack.setPaid('uuid-1', v)).toBe(false);
        expect(paid(p)[0][3]).toBe(3);
        expect(p.sm.mtgban_backpack_undo).toBe(undefined);
        const field = edit(open(p), '');
        field.validity = { badInput: true };
        press(field, 'Enter');
        expect(paid(p)[0][3]).toBe(3);
        expect(p.window.Backpack.setPaid('uuid-1', 0)).toBe(true);
        expect(paid(p)[0][3]).toBe(undefined);
    });

    test('a change of copies, grade or backpack keeps it, and copies joining an entry average in', () => {
        const p = page({ store: [entry('uuid-1', { qty: 3, paid: 2 }), entry('uuid-1', { cond: 'SP', paid: 6 }), entry('uuid-1', { pack: 2 })], tabs: 2 });
        p.window.Backpack.setQty('uuid-1', 2);
        p.window.Backpack.setCond('uuid-1', 'HP');
        expect(paid(p)).toEqual([['uuid-1', 'HP', 2, 2], ['uuid-1', 'NM', 1, undefined], ['uuid-1', 'SP', 1, 6]]);
        p.window.Backpack.setCond('uuid-1|HP', 'SP');
        expect(paid(p)).toEqual([['uuid-1', 'NM', 1, undefined], ['uuid-1', 'SP', 3, 3.33]]);
        // Copies without a price take the others'
        p.window.Backpack.setCond('uuid-1|SP', 'NM');
        p.window.Backpack.moveTo('uuid-1', 2);
        expect(paid(p)).toEqual([['uuid-1', 'NM', 4, 3.33]]);
    });

    test('adding Upload rows takes their loaded price, a market price aside', () => {
        const p = page({ results: [['uuid-1', 1, 'NM', false, '4'], ['uuid-1', 3, 'NM', false, '8'], ['uuid-2', 1, 'NM', false, '7m'], ['uuid-3', 1, 'SP', false, '0']] });
        p.window.addRowsToBackpack(p.res.add);
        expect(paid(p)).toEqual([['uuid-1', 'NM', 4, 7], ['uuid-2', 'NM', 1, undefined], ['uuid-3', 'SP', 1, undefined]]);
    });

    test('adding an Optimizer section averages into what the backpack holds', () => {
        const p = page({ store: [entry('uuid-1', { paid: 1 }), entry('uuid-2', { paid: 5 })], sections: [[['uuid-1', 1, false, 'NM', '3'], ['uuid-2', 2, false, 'NM', '2m'], ['uuid-3', 1, false, 'HP', '0.5']]] });
        p.window.addRowsToBackpack(p.optSections[0].add);
        expect(paid(p)).toEqual([['uuid-1', 'NM', 2, 2], ['uuid-2', 'NM', 3, 5], ['uuid-3', 'HP', 1, 0.5]]);
    });

    test('an Optimizer row with edited copies takes its own line\'s copies, not its card\'s', () => {
        // $10 x3 and $4 x1, the $10 line cut to 1
        const p = page({ results: [['uuid-1', 1, 'NM', false, '10'], ['uuid-1', 1, 'NM', false, '4']], sections: [[['uuid-1', 3, false, 'NM', '10'], ['uuid-1', 1, false, 'NM', '4']]] });
        p.optSections[0].rows.forEach((tr) => tr.setAttribute('data-qty-edited', ''));
        p.window.addRowsToBackpack(p.optSections[0].add);
        expect(paid(p)).toEqual([['uuid-1', 'NM', 2, 7]]);
    });

    test('an Optimizer section moved to another backpack carries it there', () => {
        const p = page({ store: [entry('uuid-1', { qty: 3, paid: 4 }), entry('uuid-1', { pack: 2, paid: 1 })], tabs: 2, sections: [[['uuid-1', 2, false, 'NM']]] });
        p.window.moveRowsToPack(p.optSections[0].move, 2);
        expect(paid(p)).toEqual([['uuid-1', 'NM', 1, 4], ['uuid-1', 'NM', 3, 3]]);
    });

    test('a send posts it beside each card', () => {
        const p = page({ store: [entry('uuid-1', { t: 3, paid: 4.5 }), entry('uuid-2', { t: 2 }), entry('uuid-3', { paid: 10 })] });
        const form = p.window.Backpack.sendForm('buylist');
        expect(form.children.filter((i) => i.name === 'hashesPrice').map((i) => i.value)).toEqual(['4.5', '', '10']);
    });
});

describe('the panel', () => {
    function open(p) { p.nav.click(); return ids['backpack-panel']; }

    test('opens with one row per live entry, newest first, and the count line', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'Old', qty: 2, t: 1, m: 1 }, { id: 'uuid-2', name: 'New', qty: 1, t: 5, m: 5 }] });
        const panel = open(p);
        expect(panel.classes.has('open')).toBe(true);
        expect(p.nav.getAttribute('aria-expanded')).toBe('true');
        const names = panel.querySelectorAll('.backpack-row-name').map((n) => n.textContent);
        expect(names).toEqual(['New', 'Old']);
        expect(ids['backpack-count'].textContent).toBe('3 copies of 2 products');
        expect(ids['backpack-send'].disabled).toBe(false);
    });

    test("a row's name links to the card's search and Tab reaches it", () => {
        const p = page({ store: [{ id: 'uuid 1', name: 'A', img: 'a.jpg', qty: 1, t: 1, m: 1 }, { id: 'uuid-2', name: 'B', qty: 1, t: 2, m: 2 }] });
        const panel = open(p);
        const [b, a] = panel.querySelectorAll('.backpack-row');
        expect(a.querySelector('.backpack-row-name').tag).toBe('a');
        expect(a.querySelector('.backpack-row-name').getAttribute('href')).toBe('/search?q=uuid%201');
        expect(a.querySelector('.backpack-row-name').getAttribute('draggable')).toBe('false');
        expect(a.querySelector('.backpack-row-art').querySelector('a')).toBeNull();
        expect(b.querySelector('.backpack-row-name').getAttribute('href')).toBe('/search?q=uuid-2');
        // Tab from a name goes on to the next control, not back to the top.
        b.querySelector('.backpack-row-name').focus();
        expect(p.key('Tab')).toBe(false);
        expect(b.querySelector('.backpack-row-name').getAttribute('target')).toBeNull();
    });

    test("on Upload a row's name opens its search in a new tab", () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 1, t: 1, m: 1 }], ban: { canUpload: true, priced: null } });
        const panel = open(p);
        expect(panel.querySelector('.backpack-row-name').getAttribute('target')).toBe('_blank');
    });

    test('plus and minus change the store; minus at 1 removes', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }, { id: 'uuid-2', name: 'B', qty: 1, t: 2, m: 2 }] });
        const panel = open(p);
        expect(panel.querySelectorAll('.backpack-remove')).toEqual([]);
        panel.querySelectorAll('.backpack-plus')[1].click();   // A (second row, older)
        expect(p.stored().find((e) => e.id === 'uuid-1').qty).toBe(3);
        panel.querySelectorAll('.backpack-minus')[0].click();  // B at 1
        expect(p.stored().find((e) => e.id === 'uuid-2').del).toBeDefined();
        for (let i = 0; i < 3; i++) panel.querySelectorAll('.backpack-minus')[0].click(); // A is the only row now
        expect(p.stored().filter((e) => !e.del).length).toBe(0);
        expect(ids['backpack-list'].querySelectorAll('.backpack-row').length).toBe(0);
        expect(ids['backpack-send'].disabled).toBe(true);
        expect(ids['backpack-empty'].textContent).toBe('Add products from any search with the backpack button.');
    });

    test('plus and minus keep the list scrolled and focus on the button pressed', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }, { id: 'uuid-2', name: 'B', qty: 2, t: 2, m: 2 }] });
        const panel = open(p);
        const list = ids['backpack-list'];
        list.scrollTop = 600;
        const plus = () => panel.querySelectorAll('.backpack-plus')[1];
        const minus = () => panel.querySelectorAll('.backpack-minus')[1];
        plus().focus();
        plus().click();
        expect(p.stored().find((e) => e.id === 'uuid-1').qty).toBe(3);
        expect(list.scrollTop).toBe(600);
        expect(p.document.activeElement).toBe(plus());
        minus().focus();
        minus().click();
        expect(list.scrollTop).toBe(600);
        expect(p.document.activeElement).toBe(minus());
    });

    test('the minus taking a row hands focus to the row in its place, then the one above, then Close', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 1, t: 3, m: 3 }, { id: 'uuid-2', name: 'B', qty: 1, t: 2, m: 2 }, { id: 'uuid-3', name: 'C', qty: 1, t: 1, m: 1 }] });
        const panel = open(p);
        const minus = () => panel.querySelectorAll('.backpack-minus');
        const names = () => panel.querySelectorAll('.backpack-row-name').map((n) => n.textContent);
        minus()[1].focus();
        minus()[1].click();
        expect(names()).toEqual(['A', 'C']);
        expect(p.document.activeElement).toBe(minus()[1]);
        minus()[1].click();
        expect(names()).toEqual(['A']);
        expect(p.document.activeElement).toBe(minus()[0]);
        minus()[0].click();
        expect(names()).toEqual([]);
        expect(p.document.activeElement).toBe(ids['backpack-close']);
    });

    test('a clicked minus or plus that had no focus takes none', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 2, m: 2 }, { id: 'uuid-2', name: 'B', qty: 1, t: 1, m: 1 }] });
        const panel = open(p);
        const field = el('input'); p.document.body.appendChild(field); field.focus();
        panel.querySelectorAll('.backpack-plus')[0].click();
        panel.querySelectorAll('.backpack-minus')[1].click();
        expect(p.document.activeElement).toBe(field);
    });

    test('the minus is named Remove when it would take the last copy', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        const panel = open(p);
        expect(panel.querySelectorAll('.backpack-minus')[0].getAttribute('aria-label')).toBe('One fewer');
        panel.querySelectorAll('.backpack-minus')[0].click();
        expect(panel.querySelectorAll('.backpack-minus')[0].getAttribute('aria-label')).toBe('Remove');
    });

    test('plus at the 999 ceiling toasts without writing', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 999, t: 1, m: 1 }] });
        const toast = el('div'); toast.setAttribute('id', 'desktop-fav-toast'); p.document.body.appendChild(toast);
        const panel = open(p);
        const before = p.m.mtgban_backpack;
        panel.querySelectorAll('.backpack-plus')[0].click();
        expect(p.m.mtgban_backpack).toBe(before);
        expect(toast.textContent).toBe('999 copies is the most for one product');
        expect(panel.querySelectorAll('.backpack-qty')[0].textContent).toBe('999');
    });

    test('Clear tombstones everything after a confirm', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        open(p);
        ids['backpack-clear'].click();
        expect(confirms).toEqual(['Empty the backpack?']);
        expect(p.stored().every((e) => e.del)).toBe(true);
        expect(p.navCount.hidden).toBe(true);
    });

    test('Clear is greyed out on an empty backpack', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        open(p);
        expect(ids['backpack-clear'].disabled).toBe(false);
        ids['backpack-clear'].click();
        expect(ids['backpack-clear'].disabled).toBe(true);
        const q = page();
        open(q);
        expect(ids['backpack-clear'].disabled).toBe(true);
    });

    test('a declined confirm leaves the store untouched', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        p.window.confirm = (msg) => { confirms.push(msg); return false; };
        open(p);
        const before = p.m.mtgban_backpack;
        ids['backpack-clear'].click();
        expect(confirms).toEqual(['Empty the backpack?']);
        expect(p.m.mtgban_backpack).toBe(before);
    });

    test('Clear asks through confirmDialog when the page has it', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        const asked = [];
        p.window.confirmDialog = (msg, onOk, opts) => { asked.push([msg, opts.anchor]); onOk(); };
        const panel = open(p);
        ids['backpack-clear'].click();
        expect(asked).toEqual([['Empty the backpack?', panel]]);
        expect(confirms).toEqual([]);
        expect(p.stored().every((e) => e.del)).toBe(true);
    });

    test('Escape closes only an open panel, gives focus back to the navbar button, and waits on the dialog', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        p.key('Escape');
        expect(p.document.activeElement).toBe(null);
        const panel = open(p);
        const dialog = el('div'); dialog.setAttribute('id', 'ban-confirm-dialog'); p.document.body.appendChild(dialog);
        p.key('Escape');
        expect(panel.classes.has('open')).toBe(true);
        dialog.hidden = true;
        p.key('Escape');
        expect(panel.classes.has('open')).toBe(false);
        expect(p.nav.getAttribute('aria-expanded')).toBe('false');
        expect(p.document.activeElement).toBe(p.nav);
    });

    test('a Clear of a full backpack keeps a tombstone for each card', () => {
        const store = [];
        for (let i = 0; i < 100; i++) store.push({ id: 'c' + i, name: 'c', qty: 1, t: i, m: i });
        const p = page({ store });
        open(p);
        ids['backpack-clear'].click();
        expect(p.stored()).toHaveLength(100);
        expect(p.stored().every((e) => e.del)).toBe(true);
    });

    test('a storage event from another tab re-renders', () => {
        const p = page({ store: [] });
        open(p);
        p.m.mtgban_backpack = JSON.stringify([{ id: 'uuid-1', name: 'A', qty: 5, t: 1, m: 1 }]);
        p.fireStorage();
        expect(p.navCount.textContent).toBe('5');
        expect(ids['backpack-list'].querySelectorAll('.backpack-row').length).toBe(1);
    });

    test('a storage event for another key does not re-render', () => {
        const p = page({ store: [] });
        p.m.mtgban_backpack = JSON.stringify([{ id: 'uuid-1', name: 'A', qty: 5, t: 1, m: 1 }]);
        p.fireStorage('something_else');
        expect(p.navCount.textContent).toBe('0');
    });

    test('the open panel is modal and Tab wraps inside it', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        const panel = open(p);
        expect(panel.getAttribute('aria-modal')).toBe('true');
        expect(p.document.activeElement).toBe(ids['backpack-close']);
        ids['backpack-send'].focus();
        expect(p.key('Tab')).toBe(true);
        expect(p.document.activeElement).toBe(ids['backpack-close']);
        expect(p.key('Tab', true)).toBe(true);
        expect(p.document.activeElement).toBe(ids['backpack-send']);
        ids['backpack-clear'].focus();
        expect(p.key('Tab')).toBe(false);
    });

    test('a hidden confirm dialog inside the panel stays out of the Tab trap', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        const panel = open(p);
        const dlg = p.document.createElement('div'); dlg.setAttribute('id', 'ban-confirm-dialog'); dlg.hidden = true;
        dlg.appendChild(p.document.createElement('button'));
        panel.appendChild(dlg);
        ids['backpack-send'].focus();
        expect(p.key('Tab')).toBe(true);
        expect(p.document.activeElement).toBe(ids['backpack-close']);
    });

    test('a closed panel leaves Tab alone', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        open(p);
        p.key('Escape');
        expect(p.key('Tab')).toBe(false);
    });

    test('the mobile body gets the sheet class', () => {
        const p = page({ mobile: true });
        const panel = open(p);
        expect(panel.classes.has('backpack-sheet')).toBe(true);
        expect(panel.classes.has('m-drawer')).toBe(false);
    });
});

describe('undo', () => {
    function open(p) { p.nav.click(); return ids['backpack-panel']; }
    const live = (p) => p.stored().filter((e) => !e.del);

    test('undoing a tap that added a card takes it out again', () => {
        const p = page();
        p.window.addToBackpack(p.rows[0]);
        expect(p.window.Backpack.undo()).toBe(true);
        expect(live(p)).toEqual([]);
        p.window.renderBackpack();
        expect(p.rows[0].classes.has('active')).toBe(false);
    });

    test('undoing a tap that added a copy takes just that copy out', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 4, t: 1, m: 1 }] });
        p.window.addToBackpack(p.rows[0]);
        p.window.Backpack.undo();
        expect(live(p).map((e) => [e.id, e.qty, e.t])).toEqual([['uuid-1', 4, 1]]);
    });

    test('undoing the minus that took the last copy brings the card back', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 1, t: 1, m: 1 }] });
        p.window.takeFromBackpack(p.minus[0]);
        p.window.Backpack.undo();
        expect(live(p).map((e) => [e.id, e.qty, e.t])).toEqual([['uuid-1', 1, 1]]);
    });

    test('quantity changes and removals step back one at a time', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        p.window.Backpack.setQty('uuid-1', 3);
        p.window.Backpack.remove('uuid-1');
        p.window.Backpack.undo();
        expect(live(p).map((e) => e.qty)).toEqual([3]);
        p.window.Backpack.undo();
        expect(live(p).map((e) => e.qty)).toEqual([2]);
        expect(p.window.Backpack.undo()).toBe(false);
    });

    test('a change that changes nothing leaves no step', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        p.window.Backpack.setQty('uuid-1', 2);
        p.window.Backpack.clear(['nope']);
        expect(p.window.Backpack.undo()).toBe(false);
    });

    test('undoing a Clear brings back every card', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 2, t: 3, m: 3 }, { id: 'b', name: 'B', qty: 1, t: 2, m: 2 }, { id: 'c', name: 'C', qty: 5, t: 1, m: 1 }] });
        p.window.Backpack.clear();
        p.window.Backpack.undo();
        expect(live(p).map((e) => [e.id, e.qty]).sort()).toEqual([['a', 2], ['b', 1], ['c', 5]]);
        expect(p.window.Backpack.read().filter((e) => !e.del).sort((x, y) => y.t - x.t).map((e) => e.id)).toEqual(['a', 'b', 'c']);
    });

    test('a restored card is stamped after the removal, so the sync merge keeps it', async () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 1, t: 1, m: 1 }] });
        p.window.takeFromBackpack(p.minus[0]);
        const removed = p.stored()[0].m;
        await new Promise((r) => setTimeout(r, 2));
        p.window.Backpack.undo();
        const e = p.stored()[0];
        expect(e.del).toBeUndefined();
        expect(e.m).toBeGreaterThan(removed);
    });

    test('the steps outlive a page load in the same tab', () => {
        const first = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        first.window.addToBackpack(first.rows[0]);
        const next = page({ store: first.stored(), session: first.sm });
        next.window.Backpack.undo();
        expect(live(next).map((e) => e.qty)).toEqual([2]);
    });

    test('only the last 20 steps are kept', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 1, t: 1, m: 1 }] });
        for (let q = 2; q <= 30; q++) p.window.Backpack.setQty('uuid-1', q);
        let n = 0;
        while (p.window.Backpack.undo()) n++;
        expect(n).toBe(20);
        expect(live(p)[0].qty).toBe(10);
    });

    test('the panel Undo button is off until there is a step, and takes it back', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 1, t: 1, m: 1 }] });
        const panel = open(p);
        expect(ids['backpack-undo'].disabled).toBe(true);
        panel.querySelectorAll('.backpack-minus')[0].click();
        expect(panel.querySelectorAll('.backpack-row')).toEqual([]);
        expect(ids['backpack-undo'].disabled).toBe(false);
        ids['backpack-undo'].click();
        expect(panel.querySelectorAll('.backpack-qty')[0].textContent).toBe('1');
        expect(p.navCount.textContent).toBe('1');
        expect(ids['backpack-undo'].disabled).toBe(true);
    });
});

describe('sending', () => {
    test('Optimize posts hashes and quantities in order as retail, keeping the backpack', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }, { id: 'uuid-2', name: 'B', qty: 1, t: 2, m: 2 }] });
        p.nav.click();
        ids['backpack-send'].click();
        expect(submitted.length).toBe(1);
        const form = submitted[0];
        expect(form.getAttribute('action')).toBe('/upload?from=backpack');
        const inputs = form.children.map((i) => [i.name, i.value]);
        expect(inputs).toEqual([['mode', 'false'], ['hashes', 'uuid-2'], ['hashesQtys', '1'], ['hashesCond', 'NM'], ['hashesPrice', ''], ['hashes', 'uuid-1'], ['hashesQtys', '2'], ['hashesCond', 'NM'], ['hashesPrice', '']]);
        expect(p.stored().filter((e) => !e.del).length).toBe(2);
    });

    test('Optimize after a buylist Upload, with the switch on, keeps the backpack and records the cards sent', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }, { id: 'uuid-2', name: 'B', qty: 1, t: 2, m: 2 }], uploadMode: 'buylist' });
        p.nav.click();
        ids['backpack-empty-after'].checked = true;
        let liveAtSubmit = null;
        submitHook = () => { liveAtSubmit = p.stored().filter((e) => !e.del).length; };
        ids['backpack-send'].click();
        expect(liveAtSubmit).toBe(2);
        expect(submitted[0].children[0].value).toBe('true');
        expect(submitted[0].children.length).toBe(9);
        expect(p.stored().filter((e) => !e.del).length).toBe(2);
        expect(p.pendingIds()).toEqual(['uuid-2', 'uuid-1']);
    });

    test('a send with the switch off drops an earlier request to empty', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }], pending: ['uuid-1'] });
        p.nav.click();
        ids['backpack-send'].click();
        expect(submitted.length).toBe(1);
        expect(p.pendingIds()).toBeUndefined();
    });

    test('a reader without Upload gets a disabled button and sends nothing', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }], ban: { canUpload: false } });
        p.nav.click();
        expect(ids['backpack-send'].disabled).toBe(true);
        expect(ids['backpack-send'].getAttribute('title')).toBe('Upload needs a higher tier');
        ids['backpack-send'].click();
        expect(ids['backpack-empty-after'].disabled).toBe(true);
        expect(submitted).toEqual([]);
        expect(p.stored().filter((e) => !e.del).length).toBe(1);
    });

    test('a reader with Upload sends as without BAN_BACKPACK', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }], ban: { canUpload: true } });
        p.nav.click();
        expect(ids['backpack-send'].disabled).toBe(false);
        expect(ids['backpack-send'].getAttribute('title')).toBe('Retail, as last picked on Upload');
        expect(ids['backpack-empty-after'].disabled).toBe(false);
        ids['backpack-send'].click();
        expect(submitted.length).toBe(1);
    });

    test('Optimize names and sends the buylist side when it was last picked on Upload', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }], uploadMode: 'buylist' });
        p.nav.click();
        expect(ids['backpack-send'].getAttribute('title')).toBe('Buylist, as last picked on Upload');
        ids['backpack-send'].click();
        expect(submitted.length).toBe(1);
        expect(submitted[0].children[0].value).toBe('true');
    });

    test('the switch opens unticked every time, whatever it was left at', () => {
        const p = page({ store: [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }] });
        p.nav.click();
        const sw = ids['backpack-empty-after'];
        expect(sw.checked).toBe(false);
        sw.checked = true;
        (sw.listeners.change || []).forEach((fn) => fn());
        ids['backpack-close'].click();
        p.nav.click();
        expect(sw.checked).toBe(false);
        ids['backpack-send'].click();
        expect(p.pendingIds()).toBeUndefined();
        expect(Object.keys(p.m).filter((k) => k.includes('empty'))).toEqual([]);
    });
});

describe('on the Upload page', () => {
    const store = [{ id: 'uuid-1', name: 'A', qty: 2, t: 1, m: 1 }, { id: 'uuid-2', name: 'B', qty: 1, t: 2, m: 2 }];

    test('results for the cards sent empty the backpack', () => {
        const p = page({ store, pending: ['uuid-2', 'uuid-1'], ban: { canUpload: true, priced: ['uuid-2', 'uuid-1'] } });
        expect(p.stored().every((e) => e.del)).toBe(true);
        expect(p.navCount.hidden).toBe(true);
        expect(p.pendingIds()).toBeUndefined();
    });

    test('a card added after the send stays', () => {
        const p = page({ store: [...store, { id: 'uuid-3', name: 'C', qty: 1, t: 3, m: 3 }], pending: ['uuid-2', 'uuid-1'], ban: { canUpload: true, priced: ['uuid-2', 'uuid-1'] } });
        expect(p.stored().filter((e) => !e.del).map((e) => e.id)).toEqual(['uuid-3']);
        expect(p.navCount.textContent).toBe('1');
    });

    test('a page without results keeps the backpack and drops the request', () => {
        const p = page({ store, pending: ['uuid-2', 'uuid-1'], ban: { canUpload: true, priced: null } });
        expect(p.stored().filter((e) => !e.del).length).toBe(2);
        expect(p.navCount.textContent).toBe('3');
        expect(p.pendingIds()).toBeUndefined();
    });

    test('results for other cards keep the backpack', () => {
        const p = page({ store, pending: ['uuid-2', 'uuid-1'], ban: { canUpload: true, priced: ['uuid-9'] } });
        expect(p.stored().filter((e) => !e.del).length).toBe(2);
        expect(p.pendingIds()).toBeUndefined();
    });

    test('results with no request to empty keep the backpack', () => {
        const p = page({ store, ban: { canUpload: true, priced: ['uuid-2', 'uuid-1'] } });
        expect(p.stored().filter((e) => !e.del).length).toBe(2);
    });

    test('the search page leaves the request for Upload', () => {
        const p = page({ store, pending: ['uuid-2', 'uuid-1'], ban: { canUpload: true } });
        expect(p.stored().filter((e) => !e.del).length).toBe(2);
        expect(p.pendingIds()).toEqual(['uuid-2', 'uuid-1']);
    });

    test('Back to a cached search page shows the backpack Upload emptied', () => {
        const p = page({ store });
        p.nav.click();
        ids['backpack-empty-after'].checked = true;
        ids['backpack-send'].click();
        // The Upload page empties the shared store while this one sits in the cache.
        p.m.mtgban_backpack = JSON.stringify(store.map((e) => ({ ...e, del: 9, m: 9 })));
        p.firePageshow(true);
        expect(p.navCount.hidden).toBe(true);
        expect(ids['backpack-list'].querySelectorAll('.backpack-row').length).toBe(0);
        expect(ids['backpack-send'].disabled).toBe(true);
    });
});

describe('taking an Upload store section out', () => {
    const live = (p) => p.stored().filter((e) => !e.del).map((e) => [e.id, e.qty]);

    test('shows only while a ticked row is a card in the backpack', () => {
        const p = page({
            store: [{ id: 'a', name: 'A', qty: 2, t: 1, m: 1 }],
            sections: [[['a', 1], ['b', 1]], [['b', 1]], [['a', 1, true]]],
        });
        expect(p.optSections.map((s) => s.take.hidden)).toEqual([false, true, true]);
    });

    test('ticking and unticking a row shows and hides it', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 1, t: 1, m: 1 }], sections: [[['a', 1]]] });
        const s = p.optSections[0];
        s.rows[0].classes.add('opt-removed');
        p.fireChange(s.rows[0]);
        expect(s.take.hidden).toBe(true);
        s.rows[0].classes.delete('opt-removed');
        p.fireChange(s.rows[0]);
        expect(s.take.hidden).toBe(false);
    });

    test('takes the ticked rows\' copies out and leaves the rest', () => {
        const p = page({
            store: [{ id: 'a', name: 'A', qty: 4, t: 3, m: 3 }, { id: 'b', name: 'B', qty: 1, t: 2, m: 2 }, { id: 'c', name: 'C', qty: 2, t: 1, m: 1 }],
            sections: [[['a', 1], ['a', 2], ['b', 3], ['c', 2, true], ['x', 1]]],
        });
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(confirms).toEqual(['Remove 4 items from the backpack?']);
        expect(live(p)).toEqual([['a', 1], ['c', 2]]);
        expect(ids['backpack-toast'].textContent).toBe('Removed 4 copies from the backpack');
    });

    test('hides every section once none of its cards is left', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 1, t: 1, m: 1 }], sections: [[['a', 1]], [['a', 1]]] });
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(p.optSections.map((s) => s.take.hidden)).toEqual([true, true]);
        expect(p.navCount.hidden).toBe(true);
    });

    test('taking the last with the button focused moves focus to the fold button', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 1, t: 1, m: 1 }], sections: [[['a', 1]]] });
        const s = p.optSections[0];
        s.take.focus();
        p.window.takeRowsFromBackpack(s.take);
        expect(p.document.activeElement).toBe(s.fold);
    });

    test('a take that leaves the button up keeps focus on it', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 3, t: 1, m: 1 }], sections: [[['a', 1]]] });
        const s = p.optSections[0];
        s.take.focus();
        p.window.takeRowsFromBackpack(s.take);
        expect(s.take.hidden).toBe(false);
        expect(p.document.activeElement).toBe(s.take);
    });

    test('one undo puts the whole section back', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 3, t: 2, m: 2 }, { id: 'b', name: 'B', qty: 1, t: 1, m: 1 }], sections: [[['a', 1], ['b', 1]]] });
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(p.window.Backpack.undo()).toBe(true);
        expect(live(p).sort()).toEqual([['a', 3], ['b', 1]]);
        expect(p.window.Backpack.undo()).toBe(false);
    });

    test('asks before taking, and a no takes nothing', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 1, t: 1, m: 1 }], sections: [[['a', 1]]] });
        const before = p.m.mtgban_backpack;
        p.window.confirm = (msg) => { confirms.push(msg); return false; };
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(confirms).toEqual(["Remove 1 item from the backpack?"]);
        expect(p.m.mtgban_backpack).toBe(before);
        expect(p.optSections[0].take.hidden).toBe(false);
    });

    test('asks through confirmDialog when the page has it', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 1, t: 1, m: 1 }], sections: [[['a', 1]]] });
        const asked = [];
        let ok = null;
        p.window.confirmDialog = (msg, onOk, opts) => { asked.push([msg, opts.confirmLabel]); ok = onOk; };
        const before = p.m.mtgban_backpack;
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(asked).toEqual([["Remove 1 item from the backpack?", 'Remove']]);
        expect(confirms).toEqual([]);
        expect(p.m.mtgban_backpack).toBe(before);
        ok();
        expect(live(p)).toEqual([]);
    });

    test('takes each row\'s copies from the grade it was sent in', () => {
        const p = page({
            store: [{ id: 'a', qty: 3, t: 2, m: 2 }, { id: 'a', cond: 'SP', qty: 2, t: 2, m: 2 }, { id: 'a', cond: 'HP', qty: 1, t: 2, m: 2 }],
            sections: [[['a', 1, false, 'NM'], ['a', 2, false, 'SP'], ['a', 1, true, 'HP']]],
        });
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(p.stored().filter((e) => !e.del).map((e) => [e.cond, e.qty]).sort()).toEqual([['HP', 1], ['NM', 2]]);
    });

    test('a row whose grade the pricing ignored takes from that grade', () => {
        const p = page({
            store: [{ id: 'a', qty: 2, t: 2, m: 2 }, { id: 'a', cond: 'SP', qty: 2, t: 2, m: 2 }],
            sections: [[['a', 1, false, '', '0', 'SP']]],
        });
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(p.stored().filter((e) => !e.del).map((e) => [e.cond, e.qty]).sort()).toEqual([['NM', 2], ['SP', 1]]);
    });

    test('rows without a grade take the card\'s copies in any grade, best first', () => {
        const p = page({
            store: [{ id: 'a', qty: 2, t: 2, m: 2 }, { id: 'a', cond: 'MP', qty: 1, t: 2, m: 2 }, { id: 'a', cond: 'SP', qty: 1, t: 2, m: 2 }, { id: 'b', cond: 'HP', qty: 1, t: 1, m: 1 }],
            sections: [[['a', 2], ['a', 1], ['b', 1], ['b', 1]]],
        });
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(p.stored().filter((e) => !e.del).map((e) => [e.id, e.cond, e.qty])).toEqual([['a', 'MP', 1]]);
        expect(ids['backpack-toast'].textContent).toBe('Removed 4 copies from the backpack');
    });

    test('rows without a grade leave what a graded row already took', () => {
        const p = page({
            store: [{ id: 'a', qty: 2, t: 2, m: 2 }, { id: 'a', cond: 'SP', qty: 2, t: 2, m: 2 }],
            sections: [[['a', 2, false, 'NM'], ['a', 1]]],
        });
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(p.stored().filter((e) => !e.del).map((e) => [e.cond, e.qty])).toEqual([['SP', 1]]);
    });

    test('a row without a grade shows the button for a card held in any grade', () => {
        const p = page({ store: [{ id: 'a', cond: 'SP', qty: 1, t: 1, m: 1 }], sections: [[['a', 1]]] });
        expect(p.optSections[0].take.hidden).toBe(false);
    });

    test('shows only while a ticked row is in a grade the backpack holds', () => {
        const p = page({ store: [{ id: 'a', cond: 'SP', qty: 1, t: 1, m: 1 }], sections: [[['a', 1, false, 'NM']], [['a', 1, false, 'SP']]] });
        expect(p.optSections.map((s) => s.take.hidden)).toEqual([true, false]);
    });

    test('a section with nothing in the backpack writes nothing', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 1, t: 1, m: 1 }], sections: [[['b', 1]]] });
        const before = p.m.mtgban_backpack;
        p.window.takeRowsFromBackpack(p.optSections[0].take);
        expect(p.m.mtgban_backpack).toBe(before);
        expect(p.window.Backpack.undo()).toBe(false);
    });
});

describe('moving an Upload store section to another backpack', () => {
    const live = (p) => p.stored().filter((e) => !e.del).map((e) => [e.pack || 1, e.id, e.cond || 'NM', e.qty]).sort();
    const tabList = [{ pack: 1 }, { pack: 2, name: 'Trades' }, { pack: 3 }];

    test('shows while a ticked row is in the open backpack and there is another', () => {
        const store = [{ id: 'a', name: 'A', qty: 2, t: 1, m: 1 }];
        const sections = [[['a', 1], ['b', 1]], [['b', 1]], [['a', 1, true]]];
        expect(page({ store, tabs: 3, tabList, sections }).optSections.map((s) => s.move.hidden)).toEqual([false, true, true]);
        expect(page({ store, sections }).optSections.map((s) => s.move.hidden)).toEqual([true, true, true]);
    });

    test('ticking and unticking a row shows and hides it', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 1, t: 1, m: 1 }], tabs: 3, tabList, sections: [[['a', 1]]] });
        const s = p.optSections[0];
        s.rows[0].classes.add('opt-removed');
        p.fireChange(s.rows[0]);
        expect(s.move.hidden).toBe(true);
        s.rows[0].classes.delete('opt-removed');
        p.fireChange(s.rows[0]);
        expect(s.move.hidden).toBe(false);
    });

    test('the menu lists the other backpacks', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 1, t: 1, m: 1 }], tabs: 3, tabList, sections: [[['a', 1]]] });
        const menu = p.document.createElement('div');
        p.window.fillPackMoveMenu(menu);
        expect(menu.children.map((b) => [b.getAttribute('data-pack'), b.textContent])).toEqual([[null, 'Move to backpack'], ['2', 'Trades'], ['3', 'Backpack 3']]);
    });

    test("moves the ticked rows' copies and leaves the rest, as one undo step", () => {
        const store = [{ id: 'a', name: 'A', qty: 4, t: 3, m: 3 }, { id: 'b', name: 'B', qty: 1, t: 2, m: 2 }, { id: 'c', name: 'C', qty: 2, t: 1, m: 1 }, { id: 'a', name: 'A', pack: 2, qty: 1, t: 1, m: 1 }];
        const p = page({ store, tabs: 3, tabList, sections: [[['a', 3], ['b', 1], ['c', 2, true], ['x', 1]]] });
        p.window.moveRowsToPack(p.optSections[0].move, 2);
        expect(live(p)).toEqual([[1, 'a', 'NM', 1], [1, 'c', 'NM', 2], [2, 'a', 'NM', 4], [2, 'b', 'NM', 1]]);
        expect(ids['backpack-toast'].textContent).toBe('Moved 4 copies to Trades');
        expect(p.tracked).toContainEqual(['ui.optimizer', 'pack_move']);
        p.window.Backpack.undo();
        expect(live(p)).toEqual([[1, 'a', 'NM', 4], [1, 'b', 'NM', 1], [1, 'c', 'NM', 2], [2, 'a', 'NM', 1]]);
    });

    test('rows without a grade take the card in its grades, best first', () => {
        const store = [{ id: 'a', name: 'A', cond: 'SP', qty: 2, t: 2, m: 2 }, { id: 'a', name: 'A', qty: 1, t: 2, m: 2 }];
        const p = page({ store, tabs: 3, tabList, sections: [[['a', 2]]] });
        p.window.moveRowsToPack(p.optSections[0].move, 3);
        expect(live(p)).toEqual([[1, 'a', 'SP', 1], [3, 'a', 'NM', 1], [3, 'a', 'SP', 1]]);
    });

    test('moving the last copy hides it', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 1, t: 1, m: 1 }], tabs: 3, tabList, sections: [[['a', 1]]] });
        p.window.moveRowsToPack(p.optSections[0].move, 2);
        expect(p.optSections[0].move.hidden).toBe(true);
    });

    test('a card that does not fit moves nothing', () => {
        const store = [{ id: 'a', name: 'A', qty: 1, t: 2, m: 2 }, { id: 'b', name: 'B', qty: 1, t: 2, m: 2 }, { id: 'b', name: 'B', pack: 2, qty: 999, t: 1, m: 1 }];
        const p = page({ store, tabs: 3, tabList, sections: [[['a', 1], ['b', 1]]] });
        p.window.moveRowsToPack(p.optSections[0].move, 2);
        expect(live(p)).toEqual([[1, 'a', 'NM', 1], [1, 'b', 'NM', 1], [2, 'b', 'NM', 999]]);
        expect(ids['backpack-toast'].textContent).toBe('999 copies is the most for one product');
    });

    test('a full backpack, or all of them, says which', () => {
        const store = [{ id: 'a', name: 'A', qty: 2, t: 2, m: 2 }, { id: 'b', name: 'B', pack: 2, qty: 1, t: 1, m: 1 }];
        const p = page({ store, max: 1, tabs: 3, tabList, sections: [[['a', 1]]] });
        p.window.moveRowsToPack(p.optSections[0].move, 2);
        expect(ids['backpack-toast'].textContent).toBe('Trades is full (1 products)');
        const q = page({ store: [store[0], { ...store[1], pack: 3 }], max: 1, tabs: 2, tabList, sections: [[['a', 1]]] });
        q.window.moveRowsToPack(q.optSections[0].move, 2);
        expect(live(q)).toEqual([[1, 'a', 'NM', 2], [3, 'b', 'NM', 1]]);
        expect(ids['backpack-toast'].textContent).toBe('Backpacks are full (2 products in all)');
    });
});

describe('moving an Upload row to another backpack', () => {
    const live = (p) => p.stored().filter((e) => !e.del).map((e) => [e.pack || 1, e.id, e.cond || 'NM', e.qty]).sort();
    const tabList = [{ pack: 1 }, { pack: 2, name: 'Trades' }, { pack: 3 }];
    // packOnly gives each row the Move to button a row with no other store has.
    const packOnly = (p) => p.optSections[0].rows.map((tr) => {
        const b = p.document.createElement('button'); b.classes.add('opt-move-btn'); b.setAttribute('data-pack-only', '');
        tr.appendChild(b);
        return b;
    });

    test('its menu lists the other backpacks while its card is in the open one', () => {
        const store = [{ id: 'a', name: 'A', qty: 2, t: 1, m: 1 }, { id: 'b', name: 'B', cond: 'SP', qty: 1, t: 1, m: 1 }];
        const p = page({ store, tabs: 3, tabList, active: 2, sections: [[['a', 1], ['b', 1, false, 'SP']]] });
        expect(p.optSections[0].rows.map((tr) => p.window.rowPackMoves(tr))).toEqual([[], []]);
        const q = page({ store, tabs: 3, tabList, sections: [[['a', 1], ['b', 1, false, 'SP'], ['b', 1, false, 'NM'], ['x', 1]]] });
        expect(q.optSections[0].rows.map((tr) => q.window.rowPackMoves(tr).map((t) => t.pack))).toEqual([[2, 3], [2, 3], [], []]);
        const one = page({ store, sections: [[['a', 1]]] });
        expect(one.window.rowPackMoves(one.optSections[0].rows[0])).toEqual([]);
    });

    test('a row with no other store shows its button only then', () => {
        const store = [{ id: 'a', name: 'A', qty: 2, t: 1, m: 1 }, { id: 'b', name: 'B', cond: 'SP', qty: 1, t: 1, m: 1 }];
        const p = page({ store, tabs: 3, tabList, sections: [[['a', 1], ['b', 1, false, 'SP'], ['b', 1, false, 'NM'], ['x', 1]]] });
        const btns = packOnly(p);
        p.window.renderBackpack();
        expect(btns.map((b) => b.hidden)).toEqual([false, false, true, true]);
        const one = page({ store, sections: [[['a', 1]]] });
        const lone = packOnly(one);
        one.window.renderBackpack();
        expect(lone[0].hidden).toBe(true);
    });

    test('a row edited down to no copies has nothing to move', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 2, t: 1, m: 1 }], tabs: 3, tabList, sections: [[['a', 1]]] });
        const [b] = packOnly(p);
        p.optSections[0].rows[0].setAttribute('data-qty-edited', '');
        p.window.renderBackpack();
        expect(b.hidden).toBe(true);
        expect(p.window.rowPackMoves(p.optSections[0].rows[0])).toEqual([]);
    });

    test("moves the row's copies alone, as one undo step", () => {
        const store = [{ id: 'a', name: 'A', qty: 4, t: 2, m: 2 }, { id: 'b', name: 'B', qty: 1, t: 1, m: 1 }];
        const p = page({ store, tabs: 3, tabList, sections: [[['a', 3], ['b', 1]]] });
        const btns = packOnly(p);
        p.window.moveRowToPack(p.optSections[0].rows[0], 2);
        expect(live(p)).toEqual([[1, 'a', 'NM', 1], [1, 'b', 'NM', 1], [2, 'a', 'NM', 3]]);
        expect(ids['backpack-toast'].textContent).toBe('Moved 3 copies to Trades');
        expect(p.tracked).toContainEqual(['ui.optimizer', 'row_pack_move']);
        p.window.moveRowToPack(p.optSections[0].rows[1], 3);
        expect(btns[1].hidden).toBe(true);
        p.window.Backpack.undo();
        p.window.Backpack.undo();
        expect(live(p)).toEqual([[1, 'a', 'NM', 4], [1, 'b', 'NM', 1]]);
    });
});

describe('adding an Upload store section', () => {
    const live = (p) => p.stored().filter((e) => !e.del).map((e) => [e.pack, e.id, e.cond, e.qty]);

    test('shows while the section has a ticked row', () => {
        const p = page({ sections: [[['a', 1], ['b', 1, true]], [['b', 1, true]]] });
        expect(p.optSections.map((s) => s.add.hidden)).toEqual([false, true]);
        const s = p.optSections[1];
        s.rows[0].classes.delete('opt-removed');
        p.fireChange(s.rows[0]);
        expect(s.add.hidden).toBe(false);
    });

    test('adds the ticked rows\' copies in their grades, in the section\'s order', () => {
        const p = page({ sections: [[['a', 2, false, 'NM'], ['b', 1, false, 'SP'], ['a', 1, false, 'NM'], ['c', 3, true], ['d', 1]]] });
        p.window.addRowsToBackpack(p.optSections[0].add);
        expect(live(p)).toEqual([[1, 'a', 'NM', 3], [1, 'b', 'SP', 1], [1, 'd', 'NM', 1]]);
        const a = p.stored()[0];
        expect([a.name, a.edition, a.set, a.number, a.img]).toEqual(['Card a', 'Set', 'S', '7', 'img/a']);
        expect(ids['backpack-toast'].textContent).toBe('Added 5 copies to the backpack');
        expect(p.optSections[0].take.hidden).toBe(false);
        expect(p.navCount.textContent).toBe('5');
    });

    test('shares copies edited on the page out over the ticked stores, so two add no more than the list', () => {
        // Bolt x5 shared 3 and 2, cut to 2: the first store takes both
        const p = page({ results: [['a', 2]], sections: [[['a', 3], ['c', 1]], [['a', 2]]] });
        p.optSections[0].rows[0].setAttribute('data-qty-edited', '');
        p.optSections[1].rows[0].setAttribute('data-qty-edited', '');
        p.window.addRowsToBackpack(p.optSections[0].add);
        expect(live(p).sort()).toEqual([[1, 'a', 'NM', 2], [1, 'c', 'NM', 1]]);
        // Nothing is left for the second, so its pair stays hidden
        expect([p.optSections[1].add.hidden, p.optSections[1].take.hidden]).toEqual([true, true]);
        p.window.addRowsToBackpack(p.optSections[1].add);
        expect(live(p).sort()).toEqual([[1, 'a', 'NM', 2], [1, 'c', 'NM', 1]]);
    });

    test('gives an unticked store\'s share of edited copies to the next', () => {
        const p = page({ results: [['a', 1]], sections: [[['a', 3, true]], [['a', 2]]] });
        p.optSections[0].rows[0].setAttribute('data-qty-edited', '');
        p.optSections[1].rows[0].setAttribute('data-qty-edited', '');
        p.window.addRowsToBackpack(p.optSections[1].add);
        expect(live(p)).toEqual([[1, 'a', 'NM', 1]]);
    });

    test('counts edited copies as the list stands when pressed, a line struck by the backpack kept', () => {
        const p = page({ results: [['a', 2], ['a', 4], ['a', 1]], sections: [[['a', 9]]] });
        p.optSections[0].rows[0].setAttribute('data-qty-edited', '');
        // Struck on the page after the edit, and struck as the card left the backpack
        p.res.rows[1].classList.add('ures-removed-row');
        p.res.rows[2].classList.add('ures-removed-row');
        p.res.rows[2].setAttribute('data-pack-struck', '');
        p.window.addRowsToBackpack(p.optSections[0].add);
        expect(live(p)).toEqual([[1, 'a', 'NM', 3]]);
    });

    test('joins the copies a card already has in that grade', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 2, t: 1, m: 1 }, { id: 'b', name: 'B', qty: 1, t: 1, m: 1, del: 1 }], sections: [[['a', 3], ['b', 2]]] });
        p.window.addRowsToBackpack(p.optSections[0].add);
        expect(live(p).sort()).toEqual([[1, 'a', 'NM', 5], [1, 'b', 'NM', 2]]);
        expect(p.stored().find((e) => e.id === 'a').name).toBe('A');
    });

    test('adds to the active backpack', () => {
        const p = page({ tabs: 3, active: 2, tabList: [{ pack: 1, name: 'Main' }, { pack: 2, name: 'Trade' }], sections: [[['a', 1]]] });
        p.window.addRowsToBackpack(p.optSections[0].add);
        expect(live(p)).toEqual([[2, 'a', 'NM', 1]]);
        expect(ids['backpack-toast'].textContent).toBe('Added 1 copy to Trade');
    });

    test('adds new cards only while there is room, and says what did not fit', () => {
        const p = page({ max: 2, store: [{ id: 'a', name: 'A', qty: 1, t: 1, m: 1 }], sections: [[['b', 2], ['c', 1], ['a', 1]]] });
        p.window.addRowsToBackpack(p.optSections[0].add);
        expect(live(p).sort()).toEqual([[1, 'a', 'NM', 2], [1, 'b', 'NM', 2]]);
        expect(ids['backpack-toast'].textContent).toBe('Added 3 copies to the backpack; 1 did not fit');
    });

    test('holds a card to 999 copies', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 998, t: 1, m: 1 }], sections: [[['a', 5]]] });
        p.window.addRowsToBackpack(p.optSections[0].add);
        expect(live(p)).toEqual([[1, 'a', 'NM', 999]]);
        expect(ids['backpack-toast'].textContent).toBe('Added 1 copy to the backpack; 4 did not fit');
        const before = p.m.mtgban_backpack;
        p.window.addRowsToBackpack(p.optSections[0].add);
        expect(p.m.mtgban_backpack).toBe(before);
        expect(ids['backpack-toast'].textContent).toBe('999 copies is the most for one product');
    });

    test('a full backpack writes nothing and says so', () => {
        const p = page({ max: 1, store: [{ id: 'a', name: 'A', qty: 1, t: 1, m: 1 }], sections: [[['b', 1]]] });
        const before = p.m.mtgban_backpack;
        p.window.addRowsToBackpack(p.optSections[0].add);
        expect(p.m.mtgban_backpack).toBe(before);
        expect(ids['backpack-toast'].textContent).toBe('Backpack is full (1 products)');
        expect(p.window.Backpack.undo()).toBe(false);
    });

    test('one undo takes the whole section back out', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 2, t: 1, m: 1 }], sections: [[['a', 1], ['b', 3]]] });
        p.window.addRowsToBackpack(p.optSections[0].add);
        expect(p.window.Backpack.undo()).toBe(true);
        expect(live(p)).toEqual([[1, 'a', 'NM', 2]]);
        expect(p.window.Backpack.undo()).toBe(false);
    });
});

describe('the Upload results\' backpack pair', () => {
    const live = (p) => p.stored().filter((e) => !e.del).map((e) => [e.id, e.cond, e.qty]);

    test('adds the tab\'s rows in their grades, the removed left out', () => {
        const p = page({ results: [['a', 2, 'NM'], ['b', 1, 'SP'], ['c', 3, 'NM', true], ['a', 1, 'NM']] });
        expect(p.res.add.hidden).toBe(false);
        expect(p.res.take.hidden).toBe(true);
        p.window.addRowsToBackpack(p.res.add);
        expect(live(p)).toEqual([['a', 'NM', 3], ['b', 'SP', 1]]);
        const a = p.stored()[0];
        expect([a.name, a.edition, a.set, a.number, a.img, a.finishTag, a.finishClass]).toEqual(['Card a', 'Set', 'S', '7', 'img/a', 'Foil', 'foil']);
        expect(ids['backpack-toast'].textContent).toBe('Added 4 copies to the backpack');
        expect(p.res.take.hidden).toBe(false);
    });

    test('a row goes in the grade it was loaded with, NM where it named none', () => {
        const p = page({ results: [['a', 2, '', false, '0', 'SP'], ['b', 1], ['a', 1, 'NM']] });
        p.window.addRowsToBackpack(p.res.add);
        expect(live(p)).toEqual([['a', 'SP', 2], ['b', 'NM', 1], ['a', 'NM', 1]]);
    });

    test('takes the tab\'s rows out once asked', () => {
        const p = page({ store: [{ id: 'a', qty: 3, t: 2, m: 2 }, { id: 'b', cond: 'SP', qty: 1, t: 1, m: 1 }], results: [['a', 2, 'NM'], ['b', 1, 'SP']] });
        p.window.takeRowsFromBackpack(p.res.take);
        expect(confirms).toEqual(['Remove 3 items from the backpack?']);
        expect(live(p)).toEqual([['a', 'NM', 1]]);
    });

    test('taking the last with the button focused moves focus to the add button', () => {
        const p = page({ store: [{ id: 'a', qty: 1, t: 1, m: 1 }], results: [['a', 1, 'NM']] });
        p.res.take.focus();
        p.window.takeRowsFromBackpack(p.res.take);
        expect(p.res.take.hidden).toBe(true);
        expect(p.document.activeElement).toBe(p.res.add);
    });

    test('add and take leave a struck row out', () => {
        const p = page({ results: [['a', 2, 'NM'], ['b', 1, 'NM']] });
        p.res.rows[0].classes.add('ures-removed-row');
        p.window.addRowsToBackpack(p.res.add);
        expect(live(p)).toEqual([['b', 'NM', 1]]);
        p.res.rows[0].classes.delete('ures-removed-row');
        p.window.addRowsToBackpack(p.res.add);
        p.res.rows[1].classes.add('ures-removed-row');
        p.window.takeRowsFromBackpack(p.res.take);
        expect(confirms).toEqual(['Remove 2 items from the backpack?']);
        expect(live(p)).toEqual([['b', 'NM', 2]]);
    });

    test('a removed row or a tab without rows hides the pair', () => {
        const p = page({ store: [{ id: 'a', qty: 1, t: 1, m: 1 }], results: [['a', 1, 'NM']] });
        expect([p.res.add.hidden, p.res.take.hidden]).toEqual([false, false]);
        p.res.rows[0].classes.add('ures-removed-row');
        p.fireClick(p.res.remove);
        expect([p.res.add.hidden, p.res.take.hidden]).toEqual([true, true]);
        p.res.rows[0].classes.delete('ures-removed-row');
        p.res.view = 'notfound';
        p.fireClick(p.res.remove);
        expect([p.res.add.hidden, p.res.take.hidden]).toEqual([true, true]);
    });

    test('a draw reads an unedited optimizer row\'s card once, for the take button', () => {
        const p = page({ store: [{ id: 'a', qty: 1, t: 1, m: 1 }], results: [['a', 3]], sections: [[['a', 3]]] });
        const tr = p.optSections[0].rows[0];
        const read = tr.getAttribute.bind(tr);
        let n = 0;
        tr.getAttribute = (name) => { if (name === 'data-load-name') n++; return read(name); };
        p.fireClick(p.res.remove);
        expect(n).toBe(1);
        expect([p.optSections[0].add.hidden, p.optSections[0].take.hidden]).toEqual([false, false]);
    });

    test('an empty backpack reads the rows for the add button only', () => {
        for (const [store, reads] of [[[], 1], [[{ id: 'a', qty: 1, t: 1, m: 1 }], 2]]) {
            const p = page({ store, results: [['a', 1, 'NM']] });
            const read = p.window.exportRows;
            let n = 0;
            p.window.exportRows = (view) => { n++; return read(view); };
            p.fireClick(p.res.remove);
            expect([store.length, n]).toEqual([store.length, reads]);
        }
    });
});

describe('a card leaving the backpack on Upload', () => {
    const ban = { canUpload: true, priced: null };
    const struck = (p) => p.res.rows.map((tr) => tr.classes.has('ures-removed-row'));
    // The panel draws after each change, as renderBackpack does here.
    const upload = (opts) => page({ ban, ...opts });

    test('strikes its result rows, the other cards\' left as they are', () => {
        const p = upload({ store: [{ id: 'a', qty: 2, t: 2, m: 2 }, { id: 'b', qty: 1, t: 1, m: 1 }], results: [['a', 1, 'NM'], ['b', 1, 'NM'], ['a', 1, 'SP'], ['c', 1, 'NM']] });
        p.window.Backpack.remove('a');
        p.window.renderBackpack();
        expect(struck(p)).toEqual([true, false, true, false]);
    });

    test('from another tab too', () => {
        const p = upload({ store: [{ id: 'a', qty: 1, t: 1, m: 1 }], results: [['a', 1, 'NM']] });
        p.m.mtgban_backpack = JSON.stringify([{ id: 'a', qty: 1, t: 1, m: 2, del: 2 }]);
        p.fireStorage();
        expect(struck(p)).toEqual([true]);
    });

    test('not while another backpack still holds it', () => {
        const p = upload({ store: [{ id: 'a', qty: 1, t: 2, m: 2 }, { id: 'a', pack: 2, qty: 1, t: 1, m: 1 }], tabs: 2, results: [['a', 1, 'NM']] });
        p.window.Backpack.remove('a');
        p.window.renderBackpack();
        expect(struck(p)).toEqual([false]);
    });

    test('on a send\'s page, when it moves to another backpack', () => {
        const session = { mtgban_backpack_sent: JSON.stringify({ pack: 1, ids: ['a', 'b'] }) };
        const store = [{ id: 'a', qty: 1, t: 2, m: 2 }, { id: 'b', qty: 1, t: 1, m: 1 }];
        const p = upload({ store, tabs: 2, session, ban: { canUpload: true, priced: ['a', 'b'] }, results: [['a', 1, 'NM'], ['b', 1, 'NM']] });
        expect(p.window.Backpack.sentPack()).toBe(1);
        expect(p.window.Backpack.moveTo('a', 2)).toBe(true);
        p.window.renderBackpack();
        expect(struck(p)).toEqual([true, false]);
        p.window.Backpack.undo();
        p.window.renderBackpack();
        expect(struck(p)).toEqual([false, false]);
    });

    test('undo puts back the rows it struck, not the ones the reader removed', () => {
        const p = upload({ store: [{ id: 'a', qty: 1, t: 1, m: 1 }], results: [['a', 1, 'NM'], ['a', 1, 'SP', true]] });
        p.window.Backpack.remove('a');
        p.window.renderBackpack();
        expect(struck(p)).toEqual([true, true]);
        p.window.Backpack.undo();
        p.window.renderBackpack();
        expect(struck(p)).toEqual([false, true]);
    });

    test('switching backpacks puts back the rows it struck, not the ones the reader removed', () => {
        const session = { mtgban_backpack_sent: JSON.stringify({ pack: 1, ids: ['a', 'b'] }) };
        const store = [{ id: 'a', qty: 1, t: 2, m: 2 }, { id: 'b', qty: 1, t: 1, m: 1 }];
        const p = upload({ store, tabs: 2, tabList: [{ pack: 1 }, { pack: 2 }], session, ban: { canUpload: true, priced: ['a', 'b'] }, results: [['a', 1, 'NM'], ['b', 1, 'NM', true]] });
        const to = (pack) => { p.m.mtgban_backpack_active = String(pack); p.window.renderBackpack(); };
        p.window.takeRowsFromBackpack(p.res.take);
        expect(struck(p)).toEqual([true, true]);
        to(2);
        expect(struck(p)).toEqual([false, true]);
        expect([p.res.add.hidden, p.res.take.hidden]).toEqual([false, true]);
        p.window.addRowsToBackpack(p.res.add);
        expect(p.stored().filter((e) => !e.del).map((e) => [e.pack || 1, e.id])).toEqual([[2, 'a'], [1, 'b']]);
        // Back again, the card still gone from there
        to(1);
        expect(struck(p)).toEqual([false, true]);
    });

    test('a send emptying the backpack as it asked strikes nothing', () => {
        const store = [{ id: 'a', qty: 1, t: 1, m: 1 }];
        const p = upload({ store, pending: ['a'], ban: { canUpload: true, priced: ['a'] }, results: [['a', 1, 'NM']] });
        expect(p.stored().filter((e) => !e.del)).toEqual([]);
        p.fireStorage();
        expect(struck(p)).toEqual([false]);
    });
});

describe('the store a Move to keeps', () => {
    const session = () => ({ mtgban_backpack_sent: JSON.stringify({ pack: 2, ids: ['a', 'a', 'b'] }) });
    const store = () => [
        { id: 'a', qty: 1, t: 3, m: 3, pack: 2 }, { id: 'a', cond: 'SP', qty: 1, t: 3, m: 3, pack: 2 },
        { id: 'b', qty: 1, t: 2, m: 2, pack: 2 }, { id: 'a', qty: 1, t: 1, m: 1 },
    ];
    const sendPage = (opts) => page({ store: store(), tabs: 2, tabList: [{ pack: 1 }, { pack: 2 }], session: session(), ban: { canUpload: true, priced: ['a', 'a', 'b'] }, ...opts });
    const pins = (p) => p.stored().filter((e) => !e.del && (e.retailStore || e.buylistStore)).map((e) => [e.pack || 1, e.id, e.cond || 'NM', e.retailStore, e.buylistStore]);

    test('goes on the sent backpack\'s entry of the row\'s card and grade, for the page\'s side', () => {
        const p = sendPage();
        expect(p.window.Backpack.pin('a', 'SP', 'retail', 'ABU')).toBe(true);
        expect(p.window.Backpack.pin('a', 'SP', 'buylist', '-')).toBe(true);
        expect(pins(p)).toEqual([[2, 'a', 'SP', 'ABU', '-']]);
        expect(p.window.Backpack.pinned('a', 'SP', 'retail')).toBe('ABU');
        expect(p.window.Backpack.pinned('a', 'NM', 'retail')).toBe('');
        expect(p.window.Backpack.pinned('a', '', 'buylist')).toBe('-');
    });

    test('goes on every grade of the card when the row has none, as with grades ignored', () => {
        const p = sendPage();
        p.window.Backpack.pin('a', '', 'retail', 'ABU');
        expect(pins(p)).toEqual([[2, 'a', 'NM', 'ABU', undefined], [2, 'a', 'SP', 'ABU', undefined]]);
    });

    test('stamps the entry, writes nothing when unchanged, and takes no undo step', () => {
        const p = sendPage();
        p.window.Backpack.pin('b', 'NM', 'retail', 'CK');
        const m = p.stored().find((e) => e.id === 'b').m;
        expect(m).toBeGreaterThan(2);
        expect(p.window.Backpack.pin('b', 'NM', 'retail', 'CK')).toBe(false);
        expect(p.window.Backpack.undo()).toBe(false);
        expect(p.window.Backpack.pin('b', 'NM', 'retail', '')).toBe(true);
        expect(pins(p)).toEqual([]);
        expect('retailStore' in p.stored().find((e) => e.id === 'b')).toBe(false);
    });

    test('is not kept on a page the backpack did not send, or for a card it no longer holds', () => {
        const p = page({ store: store(), tabs: 2, ban: { canUpload: true, priced: ['a'] } });
        expect(p.window.Backpack.pin('a', 'NM', 'retail', 'ABU')).toBe(false);
        const q = sendPage();
        expect(q.window.Backpack.pin('c', 'NM', 'retail', 'ABU')).toBe(false);
        expect(pins(p).concat(pins(q))).toEqual([]);
    });

    test('rides the next send as the moves for its side alone', () => {
        const p = page({ store: [{ id: 'a', qty: 1, t: 3, m: 3, retailStore: 'ABU', buylistStore: 'CK' }, { id: 'b', cond: 'SP', qty: 1, t: 2, m: 2, buylistStore: '-' }, { id: 'c', qty: 1, t: 1, m: 1 }] });
        const moves = (mode) => p.window.Backpack.sendForm(mode).children.filter((i) => i.name === 'opt_moves').map((i) => i.value);
        expect(moves('retail')).toEqual(['retail\na\tNM\tABU']);
        expect(moves('buylist')).toEqual(['buylist\na\tNM\tCK\nb\tSP\t-']);
        const q = page({ store: [{ id: 'c', qty: 1, t: 1, m: 1 }] });
        expect(q.window.Backpack.sendForm('retail').children.filter((i) => i.name === 'opt_moves')).toEqual([]);
    });

    test('moves with its card, and copies joining an entry keep that entry\'s, taking the rest', () => {
        const p = page({ store: [{ id: 'a', qty: 1, t: 2, m: 2, retailStore: 'ABU', buylistStore: 'CK' }, { id: 'a', cond: 'SP', qty: 1, t: 1, m: 1, retailStore: 'SCG' }, { id: 'b', qty: 1, t: 1, m: 1, retailStore: 'CK' }], tabs: 2 });
        p.window.Backpack.setCond('a', 'SP');
        p.window.Backpack.moveTo('b', 2);
        expect(pins(p)).toEqual([[1, 'a', 'SP', 'SCG', 'CK'], [2, 'b', 'NM', 'CK', undefined]]);
    });

    test('shows in the panel for the side Upload last priced, and a click clears it as an undo step', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 1, t: 2, m: 2, retailStore: 'ABU', buylistStore: '-' }, { id: 'b', name: 'B', qty: 1, t: 1, m: 1, buylistStore: 'CK' }], uploadMode: 'buylist' });
        p.nav.click();
        const tags = () => ids['backpack-list'].querySelectorAll('.backpack-row-pin');
        expect(tags().map((t) => t.textContent)).toEqual(['Not bought', 'CK']);
        expect(tags()[1].getAttribute('title')).toBe('Goes to CK on buylist, click to clear');
        tags()[1].click();
        expect(tags().map((t) => t.textContent)).toEqual(['Not bought']);
        expect(p.tracked).toContainEqual(['ui.backpack.card', 'unpin']);
        expect(pins(p)).toEqual([[1, 'a', 'NM', 'ABU', '-']]);
        p.window.Backpack.undo();
        expect(pins(p)).toEqual([[1, 'a', 'NM', 'ABU', '-'], [1, 'b', 'NM', undefined, 'CK']]);
    });
});

describe('the stores an Exclude keeps a card from', () => {
    const session = () => ({ mtgban_backpack_sent: JSON.stringify({ pack: 2, ids: ['a', 'a', 'b'] }) });
    const store = () => [
        { id: 'a', qty: 1, t: 3, m: 3, pack: 2, retailStore: 'CK' }, { id: 'a', cond: 'SP', qty: 1, t: 3, m: 3, pack: 2 },
        { id: 'b', qty: 1, t: 2, m: 2, pack: 2 },
    ];
    const sendPage = () => page({ store: store(), tabs: 2, tabList: [{ pack: 1 }, { pack: 2 }], session: session(), ban: { canUpload: true, priced: ['a', 'a', 'b'] } });
    const kept = (p) => p.stored().filter((e) => !e.del).map((e) => [e.id, e.cond || 'NM', e.retailStore, e.retailExcluded, e.buylistExcluded]);

    test('go on the sent entries of the card, each once, lifting a move to the store', () => {
        const p = sendPage();
        expect(p.window.Backpack.exclude('a', '', 'retail', 'CK')).toBe(true);
        expect(p.window.Backpack.exclude('a', 'SP', 'retail', 'ABU')).toBe(true);
        expect(p.window.Backpack.exclude('a', 'SP', 'retail', 'ABU')).toBe(false);
        expect(p.window.Backpack.exclude('b', 'NM', 'buylist', 'SCG')).toBe(true);
        expect(kept(p)).toEqual([['a', 'NM', undefined, ['CK'], undefined], ['a', 'SP', undefined, ['CK', 'ABU'], undefined], ['b', 'NM', undefined, undefined, ['SCG']]]);
    });

    test('are lifted by a move to the store, and every one by the way back', () => {
        const p = sendPage();
        p.window.Backpack.exclude('a', 'SP', 'retail', 'ABU');
        p.window.Backpack.exclude('a', 'SP', 'retail', 'SCG');
        expect(p.window.Backpack.pin('a', 'SP', 'retail', 'ABU')).toBe(true);
        expect(kept(p)[1]).toEqual(['a', 'SP', 'ABU', ['SCG'], undefined]);
        expect(p.window.Backpack.pin('a', 'SP', 'retail', '')).toBe(true);
        expect('retailExcluded' in p.stored()[1]).toBe(false);
    });

    test('ride the next send among the moves for their side', () => {
        const p = page({ store: [{ id: 'a', qty: 1, t: 3, m: 3, retailStore: 'ABU', buylistExcluded: ['CK', 'SCG'] }, { id: 'b', cond: 'SP', qty: 1, t: 2, m: 2, retailExcluded: ['CK'] }] });
        const moves = (mode) => p.window.Backpack.sendForm(mode).children.filter((i) => i.name === 'opt_moves').map((i) => i.value);
        expect(moves('retail')).toEqual(['retail\na\tNM\tABU\nb\tSP\t!CK']);
        expect(moves('buylist')).toEqual(['buylist\na\tNM\t!CK\na\tNM\t!SCG']);
    });

    test('join when copies join an entry', () => {
        const p = page({ store: [{ id: 'a', qty: 1, t: 2, m: 2, retailExcluded: ['CK'] }, { id: 'a', cond: 'SP', qty: 1, t: 1, m: 1, retailExcluded: ['SCG', 'CK'] }] });
        p.window.Backpack.setCond('a', 'SP');
        expect(kept(p)).toEqual([['a', 'SP', undefined, ['SCG', 'CK'], undefined]]);
    });

    test('give way to a move to the store when copies join an entry', () => {
        const p = page({ store: [{ id: 'a', qty: 1, t: 2, m: 2, retailStore: 'CK' }, { id: 'a', cond: 'SP', qty: 1, t: 1, m: 1, retailExcluded: ['CK', 'SCG'] }] });
        p.window.Backpack.setCond('a', 'SP');
        expect(kept(p)).toEqual([['a', 'SP', 'CK', ['SCG'], undefined]]);
    });

    test('lift a move to the store already excluded', () => {
        const both = store();
        both[0].retailExcluded = ['CK'];
        const p = page({ store: both, tabs: 2, tabList: [{ pack: 1 }, { pack: 2 }], session: session(), ban: { canUpload: true, priced: ['a', 'a', 'b'] } });
        expect(p.window.Backpack.exclude('a', 'NM', 'retail', 'CK')).toBe(true);
        expect(p.window.Backpack.exclude('a', 'NM', 'retail', 'CK')).toBe(false);
        expect(kept(p)[0]).toEqual(['a', 'NM', undefined, ['CK'], undefined]);
    });

    test('show struck through in the panel, and a click clears one as an undo step', () => {
        const p = page({ store: [{ id: 'a', name: 'A', qty: 1, t: 2, m: 2, buylistStore: '-', buylistExcluded: ['CK', 'SCG'], retailExcluded: ['ABU'] }], uploadMode: 'buylist' });
        p.nav.click();
        const tags = () => ids['backpack-list'].querySelectorAll('.backpack-row-excl');
        expect(tags().map((t) => t.textContent)).toEqual(['CK', 'SCG']);
        expect(tags()[0].getAttribute('title')).toBe('Never goes to CK on buylist, click to clear');
        tags()[0].click();
        expect(tags().map((t) => t.textContent)).toEqual(['SCG']);
        expect(p.tracked).toContainEqual(['ui.backpack.card', 'unexclude']);
        p.window.Backpack.undo();
        expect(kept(p)).toEqual([['a', 'NM', undefined, ['ABU'], ['CK', 'SCG']]]);
    });
});

describe('the navbar switcher', () => {
    const menu = () => ids['nav-backpack-menu'];
    const picks = () => menu().children.map((b) => b.children[0].textContent + ':' + b.children[1].textContent + (b.getAttribute('aria-pressed') === 'true' ? '*' : ''));
    const two = [{ id: 'uuid-1', name: 'One', qty: 2, t: 1, m: 1 }, { id: 'uuid-2', name: 'Two', pack: 2, qty: 3, t: 2, m: 2 }];

    test('one backpack shows no switcher and keeps the title', () => {
        const p = page({ store: two.slice(0, 1), tabs: 3, navMenu: true });
        expect(menu().hidden).toBe(true);
        expect(menu().children).toEqual([]);
        expect(p.nav.getAttribute('title')).toBe('Backpack');
    });

    test('two backpacks list each with its copies, the active one pressed', () => {
        const p = page({ store: two, tabs: 2, navMenu: true, tabList: [{ pack: 1, name: 'Trades' }, { pack: 2 }] });
        expect(menu().hidden).toBe(false);
        expect(picks()).toEqual(['Trades:2*', 'Backpack 2:3']);
        expect(p.nav.getAttribute('title')).toBe(null);
        expect(p.nav.getAttribute('aria-label')).toBe('Backpack, 2 copies');
    });

    test('picking one sends the search buttons there without opening the panel', () => {
        const p = page({ store: two, tabs: 2, navMenu: true });
        expect(p.rows[0].classes.has('active')).toBe(true);
        menu().children[1].focus();
        menu().children[1].click();
        expect(p.m.mtgban_backpack_active).toBe('2');
        expect(picks()).toEqual(['Backpack 1:2', 'Backpack 2:3*']);
        expect(p.rows[0].classes.has('active')).toBe(false);
        expect(p.rows[1].classes.has('active')).toBe(true);
        expect(p.navCount.textContent).toBe('3');
        expect(ids['backpack-panel']).toBe(undefined);
        expect(p.document.activeElement).toBe(menu().children[1]);
        p.window.addToBackpack(p.rows[0]);
        expect(p.stored().find((e) => e.id === 'uuid-1' && e.pack === 2).qty).toBe(1);
    });

    test('picking the active one opens the panel on it', () => {
        const p = page({ store: two, tabs: 2, navMenu: true });
        menu().children[0].click();
        expect(p.m.mtgban_backpack_active).toBe(undefined);
        expect(picks()).toEqual(['Backpack 1:2*', 'Backpack 2:3']);
        expect(ids['backpack-panel'].classes.has('open')).toBe(true);
        expect(p.nav.getAttribute('aria-expanded')).toBe('true');
        expect(p.document.activeElement).toBe(ids['backpack-close']);
    });

    test('picking the active one leaves an open panel as it is', () => {
        const p = page({ store: two, tabs: 2, navMenu: true });
        menu().children[0].click();
        ids['backpack-empty-after'].checked = true;
        menu().children[0].click();
        expect(ids['backpack-panel'].classes.has('open')).toBe(true);
        expect(ids['backpack-empty-after'].checked).toBe(true);
        expect(p.tracked.filter((t) => t[0] === 'ui.backpack.panel')).toEqual([['ui.backpack.panel', 'open']]);
    });

    test('a re-render from another tab keeps the focused pick focused', () => {
        const p = page({ store: two, tabs: 2, navMenu: true });
        menu().children[1].focus();
        const before = menu().children[1];
        p.m.mtgban_backpack_active = '2';
        p.fireStorage('mtgban_backpack_active');
        expect(menu().children[1]).not.toBe(before);
        expect(p.document.activeElement).toBe(menu().children[1]);
        expect(picks()).toEqual(['Backpack 1:2', 'Backpack 2:3*']);
    });

    test('a backpack added in the panel joins the switcher', () => {
        const p = page({ store: two.slice(0, 1), tabs: 3, navMenu: true });
        p.window.Backpack.addTab();
        p.window.renderBackpack();
        expect(picks()).toEqual(['Backpack 1:2', 'Backpack 2:0*']);
    });
});

describe("a result row's grade list", () => {
    const two = [{ id: 'uuid-1', name: 'One', qty: 1, t: 1, m: 1 }, { id: 'uuid-1', name: 'One', cond: 'SP', qty: 2, t: 2, m: 2 }];
    const listOf = (p, i) => p.rows[i].parentNode.querySelector('.pack-grades');
    // shown reads a list as the grades it shows, each with its copies and a
    // minus when held, and a v when Show more is there.
    const shown = (list) => {
        const next = list.querySelector('.pack-grade-all');
        return list.querySelectorAll('.pack-grade').filter((r) => !r.hidden).map((r) => (r.children[0].hidden ? '' : '-') + r.getAttribute('data-cond') + r.children[1].children[0].textContent).concat(next && !next.hidden ? ['v'] : []);
    };
    const over = (p, i) => { p.fireOver(p.rows[i]); return listOf(p, i); };
    const leave = (p, i) => p.rows[i].parentNode.listeners.mouseleave.forEach((fn) => fn({}));
    const more = (list) => list.querySelector('.pack-grade-all');

    test('nothing is built until the pointer reaches the button', () => {
        const p = page({ store: two });
        expect(listOf(p, 0)).toBe(null);
        expect(shown(over(p, 0))).toEqual(['-NM1', '-SP2', 'v']);
        expect(listOf(p, 1)).toBe(null);
        expect(shown(over(p, 1))).toEqual(['NM', 'v']);
        p.fireOver(p.rows[0]);
        expect(p.rows[0].parentNode.querySelectorAll('.pack-grades').length).toBe(1);
    });

    test('the list is NM and the grades held, and Show more adds the rest', () => {
        const p = page({ store: [two[0], { id: 'uuid-1', name: 'One', cond: 'HP', qty: 2, t: 2, m: 2 }] });
        const list = over(p, 0);
        expect(shown(list)).toEqual(['-NM1', '-HP2', 'v']);
        expect(more(list).textContent).toBe('Show more');
        more(list).click();
        expect(shown(list)).toEqual(['-NM1', 'SP', 'MP', '-HP2', 'PO']);
    });

    test('Show more shows every grade at once and adds nothing; leaving folds them', () => {
        const p = page({ store: two });
        const list = over(p, 0);
        more(list).click();
        expect(shown(list)).toEqual(['-NM1', '-SP2', 'MP', 'HP', 'PO']);
        expect(p.stored().length).toBe(2);
        leave(p, 0);
        expect(shown(list)).toEqual(['-NM1', '-SP2', 'v']);
    });

    test('a plus adds a copy in its grade, a first one too', () => {
        const p = page({ store: two });
        const list = over(p, 0);
        more(list).click();
        list.children[1].children[2].click();
        list.children[3].children[2].click();
        expect(shown(list)).toEqual(['-NM1', '-SP3', 'MP', '-HP1', 'PO']);
        const hp = p.stored().find((e) => e.cond === 'HP');
        expect([hp.id, hp.name, hp.qty, hp.pack || 1]).toEqual(['uuid-1', 'Card uuid-1', 1, 1]);
        expect(p.rows[0].children[0].textContent).toBe('1');
        expect(p.navCount.textContent).toBe('5');
        leave(p, 0);
        expect(shown(list)).toEqual(['-NM1', '-SP3', '-HP1', 'v']);
    });

    test('a plus on a card not held adds it in that grade only', () => {
        const p = page();
        const list = over(p, 1);
        more(list).click();
        list.children[2].children[2].click();
        expect(shown(list)).toEqual(['NM', 'SP', '-MP1', 'HP', 'PO']);
        expect(p.rows[1].classes.has('active')).toBe(true);
        expect(p.rows[1].children[0].hidden).toBe(true);
    });

    test('a grade emptied stays listed until the pointer leaves', () => {
        const p = page({ store: two });
        const list = over(p, 0);
        const less = list.children[1].children[0];
        less.click();
        expect(shown(list)).toEqual(['-NM1', '-SP1', 'v']);
        less.click();
        expect(shown(list)).toEqual(['-NM1', 'SP', 'v']);
        expect(p.stored().filter((e) => !e.del).map((e) => e.cond || 'NM')).toEqual(['NM']);
        leave(p, 0);
        expect(shown(list)).toEqual(['-NM1', 'v']);
    });

    test('a sealed product lists the one grade and has no Show more', () => {
        const p = page({ store: two });
        p.rows[0].parentNode.setAttribute('data-sealed', '');
        const list = over(p, 0);
        expect(shown(list)).toEqual(['-NM1']);
        expect(more(list)).toBe(null);
    });

    test('Show more counts, and a plus and a minus when a copy moved', () => {
        const p = page({ store: two });
        const list = over(p, 0);
        more(list).click();
        list.children[2].children[0].click(); // MP holds nothing to take
        list.children[2].children[2].click();
        list.children[2].children[0].click();
        expect(p.tracked.filter((t) => t[0] === 'ui.result.icon')).toEqual([['ui.result.icon', 'pack_grade_show', 'header'], ['ui.result.icon', 'pack_grade_add', 'header'], ['ui.result.icon', 'pack_grade_take', 'header']]);
    });

    test('the buttons act on the active backpack and name it', () => {
        const p = page({ store: two, tabs: 2, navMenu: true, tabList: [{ pack: 1, name: 'Trades' }, { pack: 2 }] });
        const list = over(p, 0);
        expect(list.children[1].children[0].getAttribute('title')).toBe('Remove one SP: Trades');
        expect(list.children[1].children[2].getAttribute('title')).toBe('Add one SP: Trades');
        ids['nav-backpack-menu'].children[1].click();
        expect(shown(list)).toEqual(['NM', 'v']);
        more(list).click();
        list.children[1].children[2].click();
        expect(shown(list)).toEqual(['NM', '-SP1', 'MP', 'HP', 'PO']);
        expect(p.stored().find((e) => e.pack === 2).cond).toBe('SP');
    });

    test('a change from another tab reaches a built list', () => {
        const p = page({ store: two });
        const list = over(p, 0);
        p.m.mtgban_backpack = JSON.stringify([{ id: 'uuid-1', name: 'One', cond: 'PO', qty: 4, t: 3, m: 3 }]);
        p.fireStorage();
        expect(shown(list)).toEqual(['NM', '-PO4', 'v']);
    });
});

describe('sorting the panel', () => {
    const store = [
        { id: 'uuid-1', name: 'Bolt', edition: 'Magic 2010', number: '146', qty: 1, t: 3, m: 3 },
        { id: 'uuid-2', name: 'Arc', edition: 'Alpha', number: '10', qty: 1, t: 1, m: 1 },
        { id: 'uuid-3', name: 'Cut', edition: 'Alpha', number: '9', qty: 1, t: 2, m: 2 },
        { id: 'uuid-1', name: 'Bolt', edition: 'Magic 2010', number: '146', cond: 'SP', qty: 1, t: 3, m: 3 },
    ];
    const names = () => ids['backpack-list'].querySelectorAll('.backpack-row').map((r) => r.querySelector('.backpack-row-name').textContent + (r.getAttribute('data-key').includes('|') ? ' ' + r.getAttribute('data-key').split('|')[1] : ''));
    const pick = (by) => { const sel = ids['backpack-sort-by']; sel.value = by; sel.listeners.change.forEach((fn) => fn()); };
    const reverse = () => ids['backpack-sort-dir'].click();
    const tick = () => new Promise((r) => setTimeout(r, 0));
    const json = (data, status = 200) => Promise.resolve({ ok: status === 200, status, json: () => Promise.resolve(data) });
    // Runs the page's timeouts as they come, returning how long each asked for.
    const runTimers = async (timers) => {
        const waits = [];
        while (timers.length) {
            const { fn, ms } = timers.shift();
            waits.push(ms);
            fn();
            await tick(); await tick();
        }
        return waits;
    };

    test('the panel opens newest first, as before', () => {
        const p = page({ store });
        p.nav.click();
        expect(names()).toEqual(['Bolt', 'Bolt SP', 'Cut', 'Arc']);
        expect(ids['backpack-sort-by'].value).toBe('added');
        expect(ids['backpack-sort-dir'].getAttribute('title')).toBe('Newest first');
    });

    test('name runs A to Z, a card\'s grades together best first, and reverses', () => {
        const p = page({ store });
        p.nav.click();
        pick('name');
        expect(names()).toEqual(['Arc', 'Bolt', 'Bolt SP', 'Cut']);
        expect(JSON.parse(p.m.mtgban_backpack_sort)).toEqual({ by: 'name', dir: 'asc' });
        reverse();
        expect(names()).toEqual(['Cut', 'Bolt', 'Bolt SP', 'Arc']);
        expect(ids['backpack-sort-dir'].getAttribute('title')).toBe('Z–A');
    });

    test('edition orders by edition, then collector number as a number', () => {
        const p = page({ store });
        p.nav.click();
        pick('edition');
        expect(names()).toEqual(['Cut', 'Arc', 'Bolt', 'Bolt SP']);
    });

    test('the sort orders the panel only; a send keeps the backpack\'s order', () => {
        const p = page({ store, sort: { by: 'name', dir: 'asc' } });
        p.nav.click();
        expect(names()[0]).toBe('Arc');
        const form = p.window.Backpack.sendForm('retail');
        expect(form.children.filter((i) => i.name === 'hashes').map((i) => i.value)).toEqual(['uuid-1', 'uuid-1', 'uuid-3', 'uuid-2']);
    });

    test('a price sort fetches the open backpack\'s cards once each and orders by price, priceless last', async () => {
        const calls = [];
        const fetch = (url) => { calls.push(url); return json({ 'uuid-1': { sellPrice: 2, sellVendor: 'TCG Low', buyPrice: 1 }, 'uuid-2': { sellPrice: 5, sellVendor: 'Card Kingdom' }, 'uuid-3': { sellPrice: null } }); };
        const p = page({ store, fetch });
        p.nav.click();
        expect(calls).toEqual([]);
        pick('retail');
        expect(ids['backpack-sort-note'].textContent).toBe('Loading prices…');
        await tick(); await tick(); await tick();
        expect(calls).toEqual(['/data/prices/' + encodeURIComponent('uuid-1,uuid-2,uuid-3')]);
        expect(names()).toEqual(['Arc', 'Bolt', 'Bolt SP', 'Cut']);
        const lines = ids['backpack-list'].querySelectorAll('.backpack-row-price').map((n) => n.textContent);
        expect(lines).toEqual(['NM $ 5.00 · Card Kingdom', 'NM $ 2.00 · TCG Low', 'NM $ 2.00 · TCG Low', 'No NM price']);
        expect(ids['backpack-sort-note'].hidden).toBe(true);
        reverse();
        expect(names()).toEqual(['Bolt', 'Bolt SP', 'Arc', 'Cut']);
        pick('buylist');
        expect(names()).toEqual(['Bolt', 'Bolt SP', 'Arc', 'Cut']);
        expect(calls.length).toBe(1);
    });

    test('prices fetched once serve the tab until they age out', async () => {
        const calls = [];
        const fetch = (url) => { calls.push(url); return json({}); };
        const p = page({ store, fetch, sort: { by: 'retail', dir: 'desc' } });
        p.nav.click();
        await tick(); await tick(); await tick();
        expect(calls.length).toBe(1);
        p.window.Backpack.close();
        p.nav.click();
        await tick();
        expect(calls.length).toBe(1);
        expect(Object.keys(JSON.parse(p.sm.mtgban_backpack_prices)).sort()).toEqual(['uuid-1', 'uuid-2', 'uuid-3']);
    });

    test('prices a tab cannot store are kept for the page, not fetched again', async () => {
        const calls = [];
        const fetch = (url) => { calls.push(url); return json({ 'uuid-1': { sellPrice: 2, sellVendor: 'TCG Low' } }); };
        page({ store, fetch, sort: { by: 'retail', dir: 'desc' }, session: Object.freeze({}) }).nav.click();
        await tick(); await tick(); await tick(); await tick();
        expect(calls.length).toBe(1);
        expect(ids['backpack-list'].querySelectorAll('.backpack-row-price')[0].textContent).toBe('NM $ 2.00 · TCG Low');
    });

    test('a refusal says why and stops until the sort is picked again', async () => {
        const calls = [];
        const fetch = (url) => { calls.push(url); return json({}, 401); };
        const p = page({ store, fetch, sort: { by: 'retail', dir: 'desc' } });
        p.nav.click();
        await tick(); await tick();
        expect(ids['backpack-sort-note'].textContent).toBe('Log in to sort by price');
        p.window.renderBackpack();
        await tick();
        expect(calls.length).toBe(1);
        pick('retail');
        await tick(); await tick();
        expect(calls.length).toBe(2);
    });

    test('more than 50 cards go in paced calls of 50, a 429 retried once', async () => {
        const many = Array.from({ length: 60 }, (_, i) => ({ id: 'id-' + i, name: 'C' + i, qty: 1, t: i, m: i }));
        const calls = [];
        let limited = false;
        const fetch = (url) => {
            calls.push(decodeURIComponent(url.slice('/data/prices/'.length)).split(',').length);
            if (calls.length === 2 && !limited) { limited = true; return json({}, 429); }
            return json({});
        };
        const timers = [];
        const p = page({ store: many, fetch, sort: { by: 'buylist', dir: 'desc' }, timers });
        p.nav.click();
        await tick(); await tick();
        expect(ids['backpack-sort-note'].textContent).toBe('Loading prices 1/2…');
        const waits = await runTimers(timers);
        expect(waits).toEqual([400, 1200, 0]);
        expect(calls).toEqual([50, 10, 10]);
        expect(ids['backpack-sort-note'].hidden).toBe(true);
    });

    test('closing the panel stops the load after the call in flight, and reopening picks it up', async () => {
        const many = Array.from({ length: 60 }, (_, i) => ({ id: 'id-' + i, name: 'C' + i, qty: 1, t: i, m: i }));
        const calls = [];
        const fetch = (url) => { calls.push(decodeURIComponent(url.slice('/data/prices/'.length)).split(',').length); return json({}); };
        const timers = [];
        const p = page({ store: many, fetch, sort: { by: 'retail', dir: 'desc' }, timers });
        p.nav.click();
        p.window.Backpack.close();
        await tick(); await tick();
        await runTimers(timers);
        expect(calls).toEqual([50]);
        p.nav.click();
        await tick(); await tick(); await tick();
        expect(calls).toEqual([50, 10]);
    });

    test('a closed panel fetches nothing', () => {
        const calls = [];
        const p = page({ store, fetch: (url) => { calls.push(url); return json({}); }, sort: { by: 'retail', dir: 'desc' } });
        p.window.renderBackpack();
        expect(calls).toEqual([]);
    });

    test('one entry under a price sort fetches nothing and shows no note', async () => {
        const calls = [];
        const p = page({ store: store.slice(0, 1), fetch: (url) => { calls.push(url); return json({}); }, sort: { by: 'retail', dir: 'desc' } });
        p.nav.click();
        await tick();
        expect(calls).toEqual([]);
        expect(ids['backpack-sort-note'].hidden).toBe(true);
    });

    test('an empty backpack or one entry shows the sort disabled', () => {
        for (const n of [0, 1, 2]) {
            const p = page({ store: store.slice(0, n) });
            p.nav.click();
            expect(ids['backpack-sort'].hidden).toBe(false);
            expect(ids['backpack-sort-by'].disabled).toBe(n < 2);
            expect(ids['backpack-sort-dir'].disabled).toBe(n < 2);
        }
    });
});

describe('searching the backpack', () => {
    function open(p) { p.nav.click(); return ids['backpack-search']; }
    const one = [{ id: 'uuid-1', name: 'One', qty: 2, t: 1, m: 1 }];
    // sync stands in for user-state.js, counting flushes and settling each
    // when the test says.
    function sync(p) {
        const s = { flushes: 0, settle: null };
        p.window.UserStateSync = { flush: () => { s.flushes++; return new Promise((r) => { s.settle = r; }); } };
        return s;
    }
    const turn = () => new Promise((r) => setTimeout(r, 0));

    test('a reader who is not signed in has no synced backpack to search', () => {
        expect(open(page({ store: one })).hidden).toBe(true);
    });

    test('it searches the one backpack once the sync has saved it', async () => {
        const p = page({ store: one, signedIn: true });
        const btn = open(p);
        expect(btn.hidden).toBe(false);
        expect(btn.disabled).toBe(false);
        const s = sync(p);
        btn.click();
        await turn();
        expect(s.flushes).toBe(1);
        expect(p.window.location.href).toBeUndefined();
        s.settle();
        await turn();
        expect(p.window.location.href).toBe('/search?q=' + encodeURIComponent('on:backpack'));
    });

    test('with more than one backpack it names the open one, without quotes or commas, and goes at once without sync', async () => {
        const p = page({ store: [...one, { id: 'uuid-2', name: 'Two', pack: 2, qty: 1, t: 2, m: 2 }], signedIn: true, tabs: 2, active: 2,
            tabList: [{ pack: 1, name: 'Trade' }, { pack: 2, name: 'My "Deck", v2' }] });
        const btn = open(p);
        btn.click();
        await turn();
        expect(p.window.location.href).toBe('/search?q=' + encodeURIComponent('on:"My Deck v2"'));
    });

    test('an empty backpack has nothing to search', () => {
        expect(open(page({ signedIn: true })).disabled).toBe(true);
    });
});

describe('the backpack keys and drags are counted', () => {
    const tabsOf = () => ids['backpack-tabs'].children.filter((b) => b.classes.has('backpack-tab'));
    const rowsOf = () => ids['backpack-list'].children;
    const fire = (n, type, ev) => (n.listeners[type] || []).forEach((fn) => fn(ev));
    const press = (n, key, altKey, repeat) => fire(n, 'keydown', { key, altKey: !!altKey, repeat: !!repeat, preventDefault() {} });
    const transfer = (types = []) => ({ types, data: {}, setData(t, v) { this.data[t] = v; this.types = [t]; }, getData(t) { return this.data[t]; } });
    const dragEvent = (dt) => ({ dataTransfer: dt, preventDefault() {} });
    const tabList = [{ pack: 1 }, { pack: 2, name: 'Trades' }, { pack: 3 }];
    const store = [{ id: 'uuid-1', name: 'One', qty: 2, t: 2, m: 2 }, { id: 'uuid-2', name: 'Two', cond: 'SP', qty: 1, t: 1, m: 1 }];
    const keys = (p) => p.tracked.filter((t) => t[0] === 'ui.key');
    const drags = (p) => p.tracked.filter((t) => t[0] === 'ui.backpack.drag');

    test('an arrow switches tabs, Alt+arrow moves one, and a move the strip refuses is not counted', () => {
        const p = page({ store, tabs: 3, tabList });
        p.nav.click();
        press(tabsOf()[0], 'ArrowRight');
        press(tabsOf()[1], 'ArrowRight', true);
        press(tabsOf()[2], 'ArrowRight', true); // at the end already
        press(tabsOf()[2], 'Enter');
        expect(keys(p)).toEqual([['ui.key', 'backpack_tab_switch'], ['ui.key', 'backpack_tab_move']]);
    });

    test('a held arrow switches and moves on every repeat but counts only the first press', () => {
        const p = page({ store, tabs: 3, tabList });
        p.nav.click();
        press(tabsOf()[0], 'ArrowRight');
        press(tabsOf()[1], 'ArrowRight', false, true);
        expect(tabsOf()[2].getAttribute('aria-selected')).toBe('true');
        press(tabsOf()[2], 'ArrowLeft', true);
        press(tabsOf()[1], 'ArrowLeft', true, true);
        expect(tabsOf().map((b) => b.getAttribute('data-pack'))).toEqual(['3', '1', '2']);
        expect(keys(p)).toEqual([['ui.key', 'backpack_tab_switch'], ['ui.key', 'backpack_tab_move']]);
    });

    test('an arrow on the only tab switches nothing and is not counted', () => {
        const p = page({ store, tabs: 3, tabList: [{ pack: 1 }] });
        p.nav.click();
        expect(tabsOf()).toHaveLength(1);
        press(tabsOf()[0], 'ArrowRight');
        press(tabsOf()[0], 'ArrowLeft');
        expect(keys(p)).toEqual([]);
    });

    test('a card dropped on a full backpack moves nothing and is not counted', () => {
        const p = page({ store: [{ id: 'uuid-1', qty: 2, t: 2, m: 2 }, { id: 'a', pack: 2, qty: 1, t: 1, m: 1 }], max: 1, tabs: 2, tabList });
        p.nav.click();
        const dt = transfer();
        fire(rowsOf()[0].querySelector('.backpack-row-art'), 'dragstart', dragEvent(dt));
        fire(tabsOf()[1], 'drop', dragEvent(dt));
        expect(ids['backpack-toast'].textContent).toBe('Trades is full (1 products)');
        expect(drags(p)).toEqual([]);
    });

    test('a card dropped on a tab and a tab dropped on a tab are counted; a foreign drag is not', () => {
        const p = page({ store, tabs: 3, tabList });
        p.nav.click();
        fire(tabsOf()[1], 'drop', dragEvent(transfer(['text/plain'])));
        expect(drags(p)).toEqual([]);
        const dt = transfer();
        fire(rowsOf()[0].querySelector('.backpack-row-art'), 'dragstart', dragEvent(dt));
        fire(tabsOf()[2], 'drop', dragEvent(dt));
        const tab = transfer();
        fire(tabsOf()[2], 'dragstart', dragEvent(tab));
        fire(tabsOf()[0], 'drop', dragEvent(tab));
        expect(drags(p)).toEqual([['ui.backpack.drag', 'card_to_tab'], ['ui.backpack.drag', 'tab_reorder']]);
    });
});

describe('closing the panel', () => {
    test('hands focus back to the navbar button', () => {
        const p = page();
        p.nav.click();
        p.window.Backpack.close();
        expect(p.document.activeElement).toBe(p.nav);
        expect(p.nav.attrs['aria-expanded']).toBe('false');
    });

    test('hands focus to the hamburger while the button is in its shut menu', () => {
        const p = page({ narrowBar: true });
        p.nav.click();
        p.window.Backpack.close();
        expect(p.document.activeElement).toBe(p.hamburger);
        expect(p.nav.attrs['aria-expanded']).toBe('false');
    });
});

describe('a reload with the panel open', () => {
    const one = [{ id: 'uuid-1', name: 'One', qty: 2, t: 1, m: 1 }];
    // left opens the panel on a page, scrolls its list and leaves the page.
    function left(opts = {}) {
        const p = page({ store: one, ...opts });
        p.nav.click();
        ids['backpack-list'].scrollTop = 420;
        p.firePagehide();
        return p.sm;
    }

    test('opens it again, scrolled where it was, without sliding in or counting an open', () => {
        const p = page({ store: one, session: left({ query: '?q=x' }), query: '?q=x' });
        expect(ids['backpack-panel'].classes.has('open')).toBe(true);
        expect(ids['backpack-panel'].style.transition).toBe('none');
        expect(ids['backpack-list'].scrollTop).toBe(420);
        expect(p.nav.getAttribute('aria-expanded')).toBe('true');
        expect(p.tracked.filter((t) => t[0] === 'ui.backpack.panel')).toEqual([]);
    });

    test('a later close slides out again', () => {
        const p = page({ store: one, session: left() });
        p.window.Backpack.close();
        expect(ids['backpack-panel'].style.transition).toBe('');
    });

    test('another page, or another search on the same page, starts with it shut', () => {
        page({ store: one, session: left(), path: '/upload' });
        expect(ids['backpack-panel']).toBeUndefined();
        page({ store: one, session: left({ query: '?q=x' }), query: '?q=y' });
        expect(ids['backpack-panel']).toBeUndefined();
    });

    test('is put back once, and not after the panel was shut', () => {
        const session = left();
        page({ store: one, session });
        expect(session.mtgban_backpack_panel).toBeUndefined();
        const p = page({ store: one, session });
        expect(ids['backpack-panel']).toBeUndefined();
        p.nav.click();
        p.window.Backpack.close();
        p.firePagehide();
        expect(session.mtgban_backpack_panel).toBeUndefined();
    });

    test('the panel\'s own send and search leave it shut on the page they open', async () => {
        const s = page({ store: one, query: '?from=backpack', path: '/upload' });
        s.nav.click();
        ids['backpack-send'].click();
        s.firePagehide();
        expect(s.sm.mtgban_backpack_panel).toBeUndefined();
        const q = page({ store: one, signedIn: true });
        q.nav.click();
        ids['backpack-search'].click();
        await new Promise((r) => setTimeout(r, 0));
        q.firePagehide();
        expect(q.sm.mtgban_backpack_panel).toBeUndefined();
    });

    test('a page back from the cache after a send keeps it again on a reload', () => {
        const s = page({ store: one, path: '/upload', query: '?from=backpack' });
        s.nav.click();
        ids['backpack-send'].click();
        s.firePageshow(true);
        s.firePagehide();
        expect(JSON.parse(s.sm.mtgban_backpack_panel).url).toBe('/upload?from=backpack');
    });
});

test('where the rows reach the edge, a row grade list hangs back from it', () => {
    // From the button's centre rightwards it runs 30px past a 744 iPad mini.
    // The override follows the rule it overrides, which would win a tie;
    // hung from the right, the list sizes to the button unless told not to.
    const css = readFileSync(new URL('../css/search.css', import.meta.url), 'utf8');
    const base = css.indexOf('.result-quick-icons .pack-wrap > .pack-grades {\n    display: none;');
    const narrow = css.slice(base).match(/@media \(max-width: 768px\) \{\s*\.result-quick-icons \.pack-wrap > \.pack-grades \{ left: auto; right: 0; margin-left: 0; width: max-content; \}/);
    expect(base).toBeGreaterThan(-1);
    expect(narrow).not.toBeNull();
});
