import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';

const source = readFileSync(new URL('../js/user-state.js', import.meta.url), 'utf8');
const listStorage = readFileSync(new URL('../js/list-storage.js', import.meta.url), 'utf8');

function realListStorage() {
    const window = {};
    new Function('window', listStorage + '; window.ListStorage = ListStorage;')(window);
    return window.ListStorage;
}

// Runs user-state.js signed in with a local backpack against a server copy,
// and returns the backpack the reconcile PUT pushes; clean leaves the dirty
// flag unset; max stands in for the tier's backpack size; renamed is the
// server's answer to a page of a new build asking about its card ids, or a
// list of its answers in turn.
async function reconcileBackpack(local, server, clean, max, tabs, extra, renamed) {
    const m = Object.assign(clean ? {} : { mtgban_userstate_dirty: '1' }, extra);
    if (local) m.mtgban_backpack = JSON.stringify(local);
    const storage = { getItem: (k) => (k in m ? m[k] : null), setItem: (k, v) => { m[k] = String(v); }, removeItem: (k) => { delete m[k]; } };
    const session = { getItem: () => null, setItem() {}, removeItem() {} };
    const rendered = [];
    const window = { addEventListener() {}, renderBackpack: () => rendered.push(m.mtgban_backpack) };
    if (max) window.BAN_BACKPACK_MAX = max;
    if (tabs) window.BAN_BACKPACK_TABS = tabs;
    const document = { documentElement: { dataset: { signedIn: 'true' } }, readyState: 'complete', addEventListener() {} };
    if (renamed) document.currentScript = { src: 'https://mtgban.com/js/user-state.js?hash=abc123' };
    const asked = [];
    const state = { version: 3, favorites: [], recents: [], preferences: {}, backpack: server };
    const puts = [];
    const writes = [];
    const encodings = [];
    const fetch = async (url, opts) => {
        if (url === '/api/card-ids') {
            asked.push(JSON.parse(opts.body));
            const answer = Array.isArray(renamed) ? renamed.shift() : renamed;
            return answer === 'down' ? { ok: false, status: 503 } : { ok: true, status: 200, json: () => Promise.resolve(answer) };
        }
        if (opts && (opts.method === 'PUT' || opts.method === 'PATCH')) writes.push(opts.method);
        if (opts && opts.method === 'PUT') {
            const gzipped = opts.headers['Content-Encoding'] === 'gzip';
            encodings.push(gzipped ? 'gzip' : 'plain');
            const text = gzipped ? await new Response(opts.body.stream().pipeThrough(new DecompressionStream('gzip'))).text() : opts.body;
            puts.push(JSON.parse(text));
        }
        return { status: 200, ok: true, json: () => Promise.resolve(state) };
    };
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', source)(
        window, document, storage, session, fetch, realListStorage());
    // A big body is compressed first, which takes a few turns of the loop.
    for (let i = 0; i < 10; i++) await new Promise((r) => setTimeout(r, 0));
    return { pushed: puts.length ? puts[0].backpack : null, prefs: puts.length ? puts[0].preferences : null, stored: JSON.parse(m.mtgban_backpack), rendered, writes, encodings, asked, m };
}

const entry = (id, qty, m, extra) => Object.assign({ id, name: 'N ' + id, edition: 'E', set: 'S', number: '1', finishTag: '', finishClass: '', img: '', cw: false, qty, t: m, m }, extra);

test('the key maps to the backpack section and the merge keeps the newer quantity', async () => {
    const { pushed } = await reconcileBackpack(
        [entry('a', 3, 10), entry('b', 1, 2)],
        [entry('a', 1, 5), entry('c', 2, 7)]);
    expect(pushed.filter((e) => !e.del).map((e) => [e.id, e.qty]).sort()).toEqual([['a', 3], ['b', 1], ['c', 2]]);
});

test('a newer removal beats an older quantity', async () => {
    const now = Date.now(); // tombstones older than 30 days are dropped
    const { pushed } = await reconcileBackpack(
        [entry('a', 2, now - 5), entry('b', 1, now - 1, { del: now - 1 })],
        [entry('a', 4, now - 2, { del: now - 2 }), entry('b', 1, now - 6)]);
    const live = pushed.filter((e) => !e.del).map((e) => e.id);
    expect(live).toEqual([]);
    expect(pushed.find((e) => e.id === 'a').del).toBe(now - 2);
});

test('a newer add beats an older removal', async () => {
    const now = Date.now();
    const { pushed } = await reconcileBackpack(
        [entry('a', 2, now - 1)],
        [entry('a', 4, now - 5, { del: now - 5 })]);
    const a = pushed.find((e) => e.id === 'a');
    expect(a.del).toBeUndefined();
    expect(a.qty).toBe(2);
});

test('the pushed entries carry only the synced fields', async () => {
    const { pushed } = await reconcileBackpack([entry('a', 1, 10, { cond: 'SP', pack: 2, paid: 4.5, retailStore: 'ABU', buylistStore: '-', retailExcluded: ['CK'], buylistExcluded: ['SCG'], sellPrice: 5, query: 'x' })], []);
    expect(Object.keys(pushed[0]).sort()).toEqual(['cond', 'pack', 'cw', 'edition', 'finishClass', 'finishTag', 'id', 'img', 'm', 'name', 'number', 'paid', 'qty', 'set', 't', 'retailStore', 'buylistStore', 'retailExcluded', 'buylistExcluded'].sort());
    expect(pushed[0].sellPrice).toBeUndefined();
});

test('the merge keeps every live card past the default size, newest first', async () => {
    const local = [];
    for (let i = 0; i < 150; i++) local.push(entry('l' + i, 1, 1000 + i));
    const server = [];
    for (let i = 0; i < 60; i++) server.push(entry('s' + i, 1, 2000 + i));
    const { pushed, stored } = await reconcileBackpack(local, server);
    const live = pushed.filter((e) => !e.del);
    expect(live).toHaveLength(210);
    expect(live[0].id).toBe('s59');
    expect(stored.filter((e) => !e.del)).toHaveLength(210);
});

test('a larger tier size keeps every card through the merge', async () => {
    const local = [];
    for (let i = 0; i < 150; i++) local.push(entry('l' + i, 1, 1000 + i));
    const server = [];
    for (let i = 0; i < 100; i++) server.push(entry('s' + i, 1, 2000 + i));
    const { pushed } = await reconcileBackpack(local, server, false, 500);
    expect(pushed.filter((e) => !e.del)).toHaveLength(250);
});

test('a reconcile adopts the server backpack', async () => {
    const { stored, rendered } = await reconcileBackpack([], [entry('z', 2, 3)]);
    expect(stored.map((e) => e.id)).toEqual(['z']);
    expect(rendered.length).toBeGreaterThan(0);
});

test('a clean hydrate stores the server backpack, re-renders and pushes nothing', async () => {
    const now = Date.now();
    const { stored, rendered, writes, m } = await reconcileBackpack(null, [entry('z', 2, now - 3)], true);
    expect(stored.map((e) => e.id)).toEqual(['z']);
    expect(rendered.length).toBeGreaterThan(0);
    expect(writes).toEqual([]);
    expect(m.mtgban_userstate_dirty).toBeUndefined();
});

test('a Clear of more than 50 cards stays cleared through a reconcile', async () => {
    const now = Date.now();
    const local = [], server = [];
    for (let i = 0; i < 100; i++) {
        local.push(entry('c' + i, 1, now - 1000, { del: now - 10 - i, m: now - 10 - i }));
        server.push(entry('c' + i, 1, now - 1000));
    }
    const { pushed, stored } = await reconcileBackpack(local, server);
    expect(pushed.filter((e) => !e.del)).toHaveLength(0);
    // Every tombstone stays local, so a failed push cannot bring cards back.
    expect(stored).toHaveLength(100);
    expect(stored.filter((e) => !e.del)).toHaveLength(0);
});

test('a backpack built signed out survives the first sign-in', async () => {
    const now = Date.now();
    const { pushed, stored } = await reconcileBackpack([entry('a', 2, now - 5)], [], true);
    expect(stored.filter((e) => !e.del).map((e) => [e.id, e.qty])).toEqual([['a', 2]]);
    expect(pushed.filter((e) => !e.del).map((e) => e.id)).toEqual(['a']);
});

test('the merge keeps a card\'s grades apart', async () => {
    const { pushed } = await reconcileBackpack(
        [entry('a', 3, 10, { cond: 'SP' }), entry('a', 1, 4)],
        [entry('a', 2, 5, { cond: 'SP' }), entry('a', 5, 7, { cond: 'HP' })]);
    expect(pushed.filter((e) => !e.del).map((e) => [e.cond || 'NM', e.qty]).sort()).toEqual([['HP', 5], ['NM', 1], ['SP', 3]]);
});

test('an entry without a grade merges with the NM one', async () => {
    const { pushed } = await reconcileBackpack([entry('a', 3, 10, { cond: 'NM' })], [entry('a', 2, 5)]);
    expect(pushed.map((e) => [e.id, e.qty])).toEqual([['a', 3]]);
});

test('the merge keeps a card in two backpacks apart', async () => {
    const { pushed } = await reconcileBackpack([entry('a', 3, 10, { pack: 2 })], [entry('a', 2, 5)]);
    expect(pushed.filter((e) => !e.del).map((e) => [e.pack || 1, e.qty]).sort()).toEqual([[1, 2], [2, 3]]);
});

// A page that misreads the tier must not cut what the server holds.
test('the merge keeps every card in each backpack whatever the size', async () => {
    const local = [], server = [];
    for (let i = 0; i < 5; i++) local.push(entry('l' + i, 1, 1000 + i, { pack: 2 }));
    for (let i = 0; i < 4; i++) server.push(entry('s' + i, 1, 2000 + i));
    const { pushed } = await reconcileBackpack(local, server, false, 3, 2);
    const live = pushed.filter((e) => !e.del).map((e) => e.id).sort();
    expect(live).toEqual(['l0', 'l1', 'l2', 'l3', 'l4', 's0', 's1', 's2', 's3']);
});

test('the merge keeps a tombstone for every card a Clear removed past the size', async () => {
    const now = Date.now();
    const local = [], server = [];
    for (let i = 0; i < 4; i++) local.push(entry('c' + i, 1, now - 10, { del: now - 1, m: now - 1 }));
    for (let i = 0; i < 4; i++) server.push(entry('c' + i, 1, now - 10));
    const { pushed } = await reconcileBackpack(local, server, false, 1, 1);
    expect(pushed.filter((e) => e.del).map((e) => e.id).sort()).toEqual(['c0', 'c1', 'c2', 'c3']);
});

test('the backpack names sync as a preference', async () => {
    const tabs = JSON.stringify([{ pack: 1, name: 'Trades' }, { pack: 2 }]);
    const { prefs } = await reconcileBackpack([entry('a', 1, 10)], [], false, 0, 0, { mtgban_backpack_tabs: tabs });
    expect(prefs.mtgban_backpack_tabs).toBe(tabs);
});

// Runs user-state.js signed in on a device with unsynced writes holding the
// local backpack tabs, and returns the tab list reconcile pushes.
async function reconcileTabs(local, server) {
    const m = { mtgban_userstate_dirty: '1', mtgban_backpack_tabs: JSON.stringify(local) };
    const storage = { getItem: (k) => (k in m ? m[k] : null), setItem: (k, v) => { m[k] = String(v); }, removeItem: (k) => { delete m[k]; } };
    const session = { getItem: () => null, setItem() {}, removeItem() {} };
    const document = { documentElement: { dataset: { signedIn: 'true' } }, readyState: 'complete', addEventListener() {} };
    const state = { version: 3, favorites: [], recents: [], backpack: [], preferences: { mtgban_backpack_tabs: JSON.stringify(server) } };
    const puts = [];
    const fetch = async (url, opts) => {
        if (opts && opts.method === 'PUT') puts.push(JSON.parse(opts.body));
        return { status: 200, ok: true, json: () => Promise.resolve(state) };
    };
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', source)(
        { addEventListener() {} }, document, storage, session, fetch, realListStorage());
    for (let i = 0; i < 10; i++) await new Promise((r) => setTimeout(r, 0));
    expect(puts.length).toBe(1);
    return JSON.parse(puts[0].preferences.mtgban_backpack_tabs);
}
const shown = (list) => list.map((t) => t.pack + (t.del ? ' deleted' : ':' + t.name));

test('a stale device keeps the backpacks another renamed, added and deleted', async () => {
    const pushed = await reconcileTabs(
        [{ pack: 1, name: 'Main' }, { pack: 2, name: 'Backpack 2' }, { pack: 3, name: 'Old' }],
        [{ pack: 1, name: 'Main', m: 1 }, { pack: 2, name: 'Trades', m: 5 }, { pack: 4, name: 'Backpack 4', m: 6 }, { pack: 3, del: true, m: 7 }]);
    expect(shown(pushed)).toEqual(['1:Main', '2:Trades', '3 deleted', '4:Backpack 4']);
});

test('the newer rename wins on either side, and so does the newer order', async () => {
    const local = [{ pack: 2, name: 'Trades', m: 9, o: 8 }, { pack: 1, name: 'Main', m: 1, o: 8 }, { pack: 5, name: 'New', m: 9, o: 8 }];
    const server = [{ pack: 1, name: 'Binder', m: 4, o: 3 }, { pack: 3, name: 'Cube', m: 4, o: 3 }, { pack: 2, name: 'B', m: 4, o: 3 }];
    expect(shown(await reconcileTabs(local, server))).toEqual(['2:Trades', '1:Binder', '5:New', '3:Cube']);
    server.forEach((t) => { t.o = 10; });
    expect(shown(await reconcileTabs(local, server))).toEqual(['1:Binder', '3:Cube', '2:Trades', '5:New']);
});

test('a big backpack is pushed gzipped and a small one plain', async () => {
    const big = [];
    for (let i = 0; i < 300; i++) big.push(entry('b' + i, 1, 1000 + i, { img: 'https://cards.scryfall.io/normal/front/a/b/' + i + '.jpg' }));
    const gz = await reconcileBackpack(big, [], false, 1000);
    expect(gz.encodings).toEqual(['gzip']);
    expect(gz.pushed.filter((e) => !e.del)).toHaveLength(300);
    const plain = await reconcileBackpack([entry('a', 1, 10)], []);
    expect(plain.encodings).toEqual(['plain']);
});

test('a removed entry is pushed and kept with only what names and orders it', async () => {
    const now = Date.now();
    const gone = entry('a', 2, now - 5, { cond: 'SP', pack: 2, retailStore: 'ABU', del: now - 5 });
    const { pushed, stored } = await reconcileBackpack([gone, entry('b', 1, now - 1)], []);
    const want = { id: 'a', cond: 'SP', pack: 2, t: now - 5, m: now - 5, del: now - 5 };
    expect(pushed.find((e) => e.id === 'a')).toEqual(want);
    expect(stored.find((e) => e.id === 'a')).toEqual(want);
});

test('a grade changed on another device keeps the card\'s place among cards added with it', async () => {
    const now = Date.now();
    const at = (id, extra) => entry(id, 1, now - 10, extra);
    const { stored } = await reconcileBackpack(
        [at('a'), at('b'), at('c'), at('d')],
        [at('a'), at('b', { cond: 'SP', m: now - 1 }), at('c'), at('d'), at('b', { m: now - 1, del: now - 1 })]);
    expect(stored.filter((e) => !e.del).map((e) => e.id + (e.cond || ''))).toEqual(['a', 'bSP', 'c', 'd']);
});

const names = (list) => list.map((e) => e.id + (e.del ? ' gone' : '')).sort();

test('a new build renames the saved cards before the first merge, so none doubles', async () => {
    const now = Date.now();
    const { stored, asked, m, writes } = await reconcileBackpack(
        [entry('a', 2, now - 9), entry('b', 1, now - 5, { del: now - 5 }), entry('foil_f', 1, now - 7)],
        [entry('a_n', 2, now - 9), entry('b_n', 1, now - 8), entry('foil_f', 1, now - 7)],
        false, 100, 1, { mtgban_favorites: JSON.stringify([{ id: 'c', t: 1 }]) },
        { a: 'a_n', b: 'b_n', c: 'c_n' });
    expect(asked).toEqual([['c', 'a', 'b', 'foil_f']]);
    expect(names(stored)).toEqual(['a_n', 'b_n gone', 'foil_f']);
    expect(JSON.parse(m.mtgban_favorites).map((f) => f.id)).toEqual(['c_n']);
    expect(m.mtgban_card_ids_build).toBe('abc123');
    expect(writes).toEqual(['PUT']);
});

test('a list already holding both spellings keeps the newer entry of each card', async () => {
    const now = Date.now();
    const { stored } = await reconcileBackpack(
        [entry('a', 1, now - 9), entry('b', 1, now - 8), entry('a_n', 4, now - 3)], [entry('a_n', 4, now - 3)],
        false, 100, 1, null, { a: 'a_n', b: 'b_n' });
    expect(stored.map((e) => [e.id, e.qty]).sort()).toEqual([['a_n', 4], ['b_n', 1]]);
});

test('the same build asks once, and a server that cannot answer is asked again', async () => {
    const again = await reconcileBackpack([entry('a', 1, 1)], [], false, 100, 1, { mtgban_card_ids_build: 'abc123' }, { a: 'a_n' });
    expect(again.asked).toEqual([]);
    const down = await reconcileBackpack([entry('a', 1, 1)], [], false, 100, 1, null, 'down');
    expect(down.asked).toHaveLength(1);
    expect(down.m.mtgban_card_ids_build).toBeUndefined();
    expect(names(down.stored)).toEqual(['a']);
});

test('a card the server holds under a new id is not merged until its name is settled', async () => {
    const now = Date.now();
    const local = [entry('a', 2, now - 9)], server = [entry('a_n', 2, now - 9), entry('z', 1, now - 4)];
    const down = await reconcileBackpack(local, server, false, 100, 1, null, 'down');
    expect(names(down.stored)).toEqual(['a']);
    expect(down.writes).toEqual([]);
    const late = await reconcileBackpack(local, server, false, 100, 1, null, ['down', { a: 'a_n' }]);
    expect(late.asked).toHaveLength(2);
    expect(names(late.stored)).toEqual(['a_n', 'z']);
});

test('a card held in two finishes merges after asking', async () => {
    const now = Date.now();
    const { stored } = await reconcileBackpack(
        [entry('a', 1, now - 9), entry('a_f', 1, now - 2)], [entry('a', 1, now - 9)],
        false, 100, 1, { mtgban_card_ids_build: 'abc123' }, {});
    expect(names(stored)).toEqual(['a', 'a_f']);
});
