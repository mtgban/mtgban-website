import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';

const source = readFileSync(new URL('../js/user-state.js', import.meta.url), 'utf8');
const listStorage = readFileSync(new URL('../js/list-storage.js', import.meta.url), 'utf8');

function realListStorage() {
    const window = {};
    new Function('window', listStorage + '; window.ListStorage = ListStorage;')(window);
    return window.ListStorage;
}

// Runs user-state.js signed in, with the sync shim on a Storage of its own
// and the debounce timer in the test's hands, and returns what a flush
// after one write sends.
async function flushAfterWrite(key, value) {
    const m = {};
    class Storage {
        getItem(k) { return k in m ? m[k] : null; }
        setItem(k, v) { m[k] = String(v); }
        removeItem(k) { delete m[k]; }
    }
    const storage = new Storage();
    const session = { getItem: () => null, setItem() {}, removeItem() {} };
    const window = { addEventListener() {}, Storage, localStorage: storage };
    const document = { documentElement: { dataset: { signedIn: 'true' } }, readyState: 'complete', addEventListener() {} };
    const writes = [];
    // The GET answers as for a visitor, so nothing hydrates; a PATCH lands.
    const fetch = async (url, opts) => {
        if (opts && opts.method === 'PATCH') {
            const gzipped = opts.headers['Content-Encoding'] === 'gzip';
            const text = gzipped ? await new Response(opts.body.stream().pipeThrough(new DecompressionStream('gzip'))).text() : opts.body;
            writes.push({ url, gzipped, body: JSON.parse(text) });
            return { status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve({ version: 1 }) };
        }
        return Promise.resolve({ status: 401, ok: false, headers: { get: () => null }, json: () => Promise.resolve(null) });
    };
    const timers = [];
    const setTimeout = (fn) => { timers.push(fn); return timers.length; };
    const clearTimeout = () => {};
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', 'setTimeout', 'clearTimeout', source)(
        window, document, storage, session, fetch, realListStorage(), setTimeout, clearTimeout);
    for (let i = 0; i < 10; i++) await Promise.resolve();
    storage.setItem(key, value);
    expect(timers.length).toBe(1);
    timers[0]();
    // A big body is compressed first, which takes a few turns of the loop.
    for (let i = 0; i < 10; i++) await turn();
    return { writes, m };
}

// turn waits one turn of the event loop, past the script's stubbed timers.
const turn = () => new Promise((r) => globalThis.setTimeout(r, 0));

test('a favorites value that does not parse is not sent, and the flush settles', async () => {
    const { writes, m } = await flushAfterWrite('mtgban_favorites', '{not json');
    expect(writes).toEqual([]);
    expect(m.mtgban_userstate_dirty).toBe('0');
});

test('a recents value that does not parse is not sent either', async () => {
    const { writes } = await flushAfterWrite('mtgban_recent_searches', '[1,');
    expect(writes).toEqual([]);
});

test('a readable favorites value is sent trimmed', async () => {
    const { writes } = await flushAfterWrite('mtgban_favorites', JSON.stringify([{ id: 'x', name: 'X', query: 'q', extra: 1 }]));
    expect(writes.length).toBe(1);
    expect(writes[0].url).toBe('/api/userstate/favorites');
    expect(writes[0].body.data.length).toBe(1);
    expect(writes[0].body.data[0].extra).toBeUndefined();
});

// Hides the page after writing each value, and returns the keepalive flag of
// every PATCH the hide-time flush sends, by section. Each of later hides the
// page again after its own writes; hold keeps every request in flight.
async function keepaliveOnHide(values, later = [], hold = false) {
    const m = {};
    class Storage {
        getItem(k) { return k in m ? m[k] : null; }
        setItem(k, v) { m[k] = String(v); }
        removeItem(k) { delete m[k]; }
    }
    const storage = new Storage();
    const session = { getItem: () => null, setItem() {}, removeItem() {} };
    const window = { addEventListener() {}, Storage, localStorage: storage };
    const listeners = {};
    const document = {
        documentElement: { dataset: { signedIn: 'true' } }, readyState: 'complete', visibilityState: 'visible',
        addEventListener: (type, fn) => { listeners[type] = fn; },
    };
    const sent = {};
    const fetch = (url, opts) => {
        if (opts && opts.method === 'PATCH') {
            sent[url.split('/').pop()] = opts.keepalive;
            // A held request stays in flight, its body counted.
            if (hold) return new Promise(() => {});
            return Promise.resolve({ status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve({ version: 1 }) });
        }
        return Promise.resolve({ status: 401, ok: false, headers: { get: () => null }, json: () => Promise.resolve(null) });
    };
    const setTimeout = () => 1;
    const clearTimeout = () => {};
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', 'setTimeout', 'clearTimeout', source)(
        window, document, storage, session, fetch, realListStorage(), setTimeout, clearTimeout);
    for (let i = 0; i < 10; i++) await Promise.resolve();
    for (const next of [values, ...later]) {
        for (const [key, value] of Object.entries(next)) storage.setItem(key, value);
        document.visibilityState = 'hidden';
        listeners.visibilitychange();
        for (let i = 0; i < 10; i++) await turn();
    }
    return sent;
}

test('a hide-time flush sends keepalive only within the browser\'s 64 KiB', async () => {
    const sent = await keepaliveOnHide({
        mtgban_favorites: JSON.stringify([{ id: 'x', name: 'X', query: 'q' }]),
        mtgban_backpack: JSON.stringify(backpackOf(400)),
    });
    expect(sent).toEqual({ favorites: true, backpack: false });
});

test('a later hide counts the keepalive bodies still in flight', async () => {
    const sent = await keepaliveOnHide(
        { mtgban_backpack: JSON.stringify(backpackOf(200)) },
        [{ mtgban_favorites: JSON.stringify(backpackOf(200)) }],
        true);
    expect(sent).toEqual({ backpack: true, favorites: false });
});

// backpackOf is n entries of about 200 bytes each.
function backpackOf(n) {
    const pack = [];
    for (let i = 0; i < n; i++) {
        pack.push({ id: 'uuid-' + i, name: 'Card ' + i, edition: 'Edition', set: 'SET', number: String(i), qty: 1, t: i, m: i,
            img: 'https://cards.scryfall.io/normal/front/0/0/' + 'x'.repeat(60) + i + '.jpg' });
    }
    return pack;
}

test('a big backpack goes gzipped, a small one plain', async () => {
    const big = await flushAfterWrite('mtgban_backpack', JSON.stringify(backpackOf(400)));
    expect(big.writes.map((w) => [w.url, w.gzipped, w.body.data.length])).toEqual([['/api/userstate/backpack', true, 400]]);
    const small = await flushAfterWrite('mtgban_backpack', JSON.stringify(backpackOf(2)));
    expect(small.writes.map((w) => w.gzipped)).toEqual([false]);
});

test('a write refused as too large tells the backpack once until a backpack write lands, a 400 not at all', async () => {
    const m = {};
    class Storage {
        getItem(k) { return k in m ? m[k] : null; }
        setItem(k, v) { m[k] = String(v); }
        removeItem(k) { delete m[k]; }
    }
    const storage = new Storage();
    const session = { getItem: () => null, setItem() {}, removeItem() {} };
    let told = 0;
    const window = { addEventListener() {}, Storage, localStorage: storage, syncTooLarge: () => { told++; } };
    const document = { documentElement: { dataset: { signedIn: 'true' } }, readyState: 'complete', addEventListener() {} };
    let status = 400;
    const fetch = (url, opts) => {
        if (opts && opts.method === 'PATCH') {
            const ok = status === 200 || (status === 413 && !url.endsWith('/backpack'));
            return Promise.resolve({ status: ok ? 200 : status, ok, headers: { get: () => null }, json: () => Promise.resolve({ version: 1 }) });
        }
        return Promise.resolve({ status: 401, ok: false, headers: { get: () => null }, json: () => Promise.resolve(null) });
    };
    let timers = [];
    const setTimeout = (fn) => { timers.push(fn); return timers.length; };
    const clearTimeout = () => {};
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', 'setTimeout', 'clearTimeout', source)(
        window, document, storage, session, fetch, realListStorage(), setTimeout, clearTimeout);
    for (let i = 0; i < 10; i++) await Promise.resolve();
    const write = async (n, key = 'mtgban_backpack') => {
        storage.setItem(key, JSON.stringify(key === 'mtgban_backpack' ? backpackOf(n) : [{ id: 'f' + n, name: 'F', query: 'q' }]));
        const due = timers;
        timers = [];
        due.forEach((fn) => fn());
        for (let i = 0; i < 10; i++) await turn();
    };
    await write(1);
    expect(told).toBe(0);
    status = 413;
    await write(2);
    await write(3);
    expect(told).toBe(1);
    // Favorites landing while the backpack is refused does not re-arm it.
    await write(4, 'mtgban_favorites');
    await write(5);
    expect(told).toBe(1);
    status = 200;
    await write(6);
    status = 413;
    await write(7);
    expect(told).toBe(2);
});

test('UserStateSync.flush sends what is queued without waiting, and settles once it lands', async () => {
    const m = {};
    class Storage {
        getItem(k) { return k in m ? m[k] : null; }
        setItem(k, v) { m[k] = String(v); }
        removeItem(k) { delete m[k]; }
    }
    const storage = new Storage();
    const session = { getItem: () => null, setItem() {}, removeItem() {} };
    const window = { addEventListener() {}, Storage, localStorage: storage };
    const document = { documentElement: { dataset: { signedIn: 'true' } }, readyState: 'complete', addEventListener() {} };
    let land;
    const sent = [];
    const fetch = (url, opts) => {
        if (opts && opts.method === 'PATCH') {
            sent.push(url);
            return new Promise((r) => { land = () => r({ status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve({ version: 1 }) }); });
        }
        return Promise.resolve({ status: 401, ok: false, headers: { get: () => null }, json: () => Promise.resolve(null) });
    };
    const timers = [];
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', 'setTimeout', 'clearTimeout', source)(
        window, document, storage, session, fetch, realListStorage(), (fn) => timers.push(fn), () => {});
    for (let i = 0; i < 10; i++) await Promise.resolve();
    storage.setItem('mtgban_backpack', JSON.stringify([{ id: 'a', qty: 1, t: 1, m: 1 }]));
    let settled = false;
    window.UserStateSync.flush().then(() => { settled = true; });
    for (let i = 0; i < 10; i++) await turn();
    expect(sent).toEqual(['/api/userstate/backpack']);
    expect(settled).toBe(false);
    land();
    for (let i = 0; i < 10; i++) await turn();
    expect(settled).toBe(true);
});

test('UserStateSync.flush also waits for a write the debounce already sent', async () => {
    const m = {};
    class Storage {
        getItem(k) { return k in m ? m[k] : null; }
        setItem(k, v) { m[k] = String(v); }
        removeItem(k) { delete m[k]; }
    }
    const storage = new Storage();
    const session = { getItem: () => null, setItem() {}, removeItem() {} };
    const window = { addEventListener() {}, Storage, localStorage: storage };
    const document = { documentElement: { dataset: { signedIn: 'true' } }, readyState: 'complete', addEventListener() {} };
    let land;
    const sent = [];
    const fetch = (url, opts) => {
        if (opts && opts.method === 'PATCH') {
            sent.push(url);
            return new Promise((r) => { land = () => r({ status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve({ version: 1 }) }); });
        }
        return Promise.resolve({ status: 401, ok: false, headers: { get: () => null }, json: () => Promise.resolve(null) });
    };
    const timers = [];
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', 'setTimeout', 'clearTimeout', source)(
        window, document, storage, session, fetch, realListStorage(), (fn) => timers.push(fn), () => {});
    for (let i = 0; i < 10; i++) await Promise.resolve();
    storage.setItem('mtgban_backpack', JSON.stringify([{ id: 'a', qty: 1, t: 1, m: 1 }]));
    timers[timers.length - 1]();
    for (let i = 0; i < 10; i++) await turn();
    expect(sent).toEqual(['/api/userstate/backpack']);
    let settled = false;
    window.UserStateSync.flush().then(() => { settled = true; });
    for (let i = 0; i < 10; i++) await turn();
    expect(sent.length).toBe(1);
    expect(settled).toBe(false);
    land();
    for (let i = 0; i < 10; i++) await turn();
    expect(settled).toBe(true);
});

test('UserStateSync.flush with nothing queued keeps dirty until the write in flight lands', async () => {
    const m = {};
    class Storage {
        getItem(k) { return k in m ? m[k] : null; }
        setItem(k, v) { m[k] = String(v); }
        removeItem(k) { delete m[k]; }
    }
    const storage = new Storage();
    const session = { getItem: () => null, setItem() {}, removeItem() {} };
    const window = { addEventListener() {}, Storage, localStorage: storage };
    const document = { documentElement: { dataset: { signedIn: 'true' } }, readyState: 'complete', addEventListener() {} };
    let fail;
    const fetch = (url, opts) => {
        if (opts && opts.method === 'PATCH') {
            return new Promise((r) => { fail = () => r({ status: 500, ok: false, headers: { get: () => null }, json: () => Promise.resolve(null) }); });
        }
        return Promise.resolve({ status: 401, ok: false, headers: { get: () => null }, json: () => Promise.resolve(null) });
    };
    const timers = [];
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', 'setTimeout', 'clearTimeout', 'console', source)(
        window, document, storage, session, fetch, realListStorage(), (fn) => timers.push(fn), () => {}, { warn() {} });
    for (let i = 0; i < 10; i++) await Promise.resolve();
    storage.setItem('mtgban_backpack', JSON.stringify([{ id: 'a', qty: 1, t: 1, m: 1 }]));
    expect(m.mtgban_userstate_dirty).toBe('1');
    timers[timers.length - 1]();
    for (let i = 0; i < 10; i++) await turn();
    let settled = false;
    window.UserStateSync.flush().then(() => { settled = true; });
    for (let i = 0; i < 10; i++) await turn();
    expect(settled).toBe(false);
    expect(m.mtgban_userstate_dirty).toBe('1');
    fail();
    for (let i = 0; i < 10; i++) await turn();
    expect(settled).toBe(true);
    expect(m.mtgban_userstate_dirty).toBe('1');
});

test('a write that lands keeps dirty while a flush chained after it is still to send', async () => {
    const m = {};
    class Storage {
        getItem(k) { return k in m ? m[k] : null; }
        setItem(k, v) { m[k] = String(v); }
        removeItem(k) { delete m[k]; }
    }
    const storage = new Storage();
    const session = { getItem: () => null, setItem() {}, removeItem() {} };
    const window = { addEventListener() {}, Storage, localStorage: storage };
    const document = { documentElement: { dataset: { signedIn: 'true' } }, readyState: 'complete', addEventListener() {} };
    const lands = [];
    const fetch = (url, opts) => {
        if (opts && opts.method === 'PATCH') {
            return new Promise((r) => { lands.push(() => r({ status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve({ version: 1 }) })); });
        }
        return Promise.resolve({ status: 401, ok: false, headers: { get: () => null }, json: () => Promise.resolve(null) });
    };
    const timers = [];
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', 'setTimeout', 'clearTimeout', source)(
        window, document, storage, session, fetch, realListStorage(), (fn) => timers.push(fn), () => {});
    for (let i = 0; i < 10; i++) await Promise.resolve();
    storage.setItem('mtgban_favorites', JSON.stringify([{ id: 'x', name: 'X', query: 'q' }]));
    timers[timers.length - 1]();
    for (let i = 0; i < 10; i++) await turn();
    // The next debounce fires with the first write still in flight.
    storage.setItem('mtgban_recent_searches', JSON.stringify([{ q: 'bolt', t: 1 }]));
    timers[timers.length - 1]();
    for (let i = 0; i < 10; i++) await turn();
    expect(lands.length).toBe(1);
    lands[0]();
    for (let i = 0; i < 10; i++) await turn();
    expect(lands.length).toBe(2);
    expect(m.mtgban_userstate_dirty).toBe('1');
    lands[1]();
    for (let i = 0; i < 10; i++) await turn();
    expect(m.mtgban_userstate_dirty).toBe('0');
});

test('a flush that throws does not stop the next one from sending', async () => {
    const m = {};
    class Storage {
        getItem(k) { return k in m ? m[k] : null; }
        setItem(k, v) { m[k] = String(v); }
        removeItem(k) { delete m[k]; }
    }
    const storage = new Storage();
    const session = { getItem: () => null, setItem() {}, removeItem() {} };
    const window = { addEventListener() {}, Storage, localStorage: storage };
    const document = { documentElement: { dataset: { signedIn: 'true' } }, readyState: 'complete', addEventListener() {} };
    const sent = [];
    const fetch = (url, opts) => {
        if (opts && opts.method === 'PATCH') {
            sent.push(url);
            return Promise.resolve({ status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve({ version: 1 }) });
        }
        return Promise.resolve({ status: 401, ok: false, headers: { get: () => null }, json: () => Promise.resolve(null) });
    };
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', 'setTimeout', 'clearTimeout', source)(
        window, document, storage, session, fetch, realListStorage(), () => 1, () => {});
    for (let i = 0; i < 10; i++) await Promise.resolve();
    // A null entry throws in trimBackpack, before the write's own catch.
    storage.setItem('mtgban_backpack', '[null]');
    await window.UserStateSync.flush().catch(() => {});
    expect(sent).toEqual([]);
    expect(m.mtgban_userstate_dirty).toBe('1');
    storage.setItem('mtgban_favorites', JSON.stringify([{ id: 'x', name: 'X', query: 'q' }]));
    await window.UserStateSync.flush();
    expect(sent).toEqual(['/api/userstate/favorites']);
    // The backpack that threw never landed, so the state stays dirty.
    expect(m.mtgban_userstate_dirty).toBe('1');
});

test('UserStateSync.flush resolves whether its writes landed, and false signed out', async () => {
    const start = (signedIn, status) => {
        const m = {};
        class Storage {
            getItem(k) { return k in m ? m[k] : null; }
            setItem(k, v) { m[k] = String(v); }
            removeItem(k) { delete m[k]; }
        }
        const storage = new Storage();
        const session = { getItem: () => null, setItem() {}, removeItem() {} };
        const window = { addEventListener() {}, Storage, localStorage: storage };
        const document = { documentElement: { dataset: { signedIn: String(signedIn) } }, readyState: 'complete', addEventListener() {} };
        const sent = [];
        const fetch = (url, opts) => {
            if (opts && opts.method === 'PATCH') {
                sent.push(url);
                return Promise.resolve({ status: status.shift(), ok: false, headers: { get: () => null }, json: () => Promise.resolve({ version: 1 }) })
                    .then((r) => ({ ...r, ok: r.status === 200 }));
            }
            return Promise.resolve({ status: 401, ok: false, headers: { get: () => null }, json: () => Promise.resolve(null) });
        };
        new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', 'setTimeout', 'clearTimeout', source)(
            window, document, storage, session, fetch, realListStorage(), () => 1, () => {});
        return { window, storage, sent };
    };
    const on = start(true, [500, 200]);
    for (let i = 0; i < 10; i++) await Promise.resolve();
    on.storage.setItem('SleepersEditionList', 'LEA,');
    expect(await on.window.UserStateSync.flush()).toBe(false);
    expect(await on.window.UserStateSync.flush()).toBe(true);
    expect(on.sent).toEqual(['/api/userstate/preferences', '/api/userstate/preferences']);

    const off = start(false, []);
    off.storage.setItem('SleepersEditionList', 'LEA,');
    expect(await off.window.UserStateSync.flush()).toBe(false);
    expect(off.sent).toEqual([]);
});

test('a keepalive write that fails is sent again by the next flush', async () => {
    const m = {};
    class Storage {
        getItem(k) { return k in m ? m[k] : null; }
        setItem(k, v) { m[k] = String(v); }
        removeItem(k) { delete m[k]; }
    }
    const storage = new Storage();
    const session = { getItem: () => null, setItem() {}, removeItem() {} };
    const listeners = {};
    const window = { addEventListener(type, fn) { listeners[type] = fn; }, Storage, localStorage: storage };
    const document = { documentElement: { dataset: { signedIn: 'true' } }, readyState: 'complete', addEventListener() {} };
    const sent = [];
    let failing = true;
    const fetch = (url, opts) => {
        if (opts && opts.method === 'PATCH') {
            sent.push(url);
            const ok = !failing;
            return Promise.resolve({ status: ok ? 200 : 500, ok, headers: { get: () => null }, json: () => Promise.resolve({ version: 1 }) });
        }
        return Promise.resolve({ status: 401, ok: false, headers: { get: () => null }, json: () => Promise.resolve(null) });
    };
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', 'setTimeout', 'clearTimeout', source)(
        window, document, storage, session, fetch, realListStorage(), () => 1, () => {});
    for (let i = 0; i < 10; i++) await Promise.resolve();
    // The tab is hidden with a favorite queued, and its keepalive write fails.
    storage.setItem('mtgban_favorites', JSON.stringify([{ id: 'x', name: 'X', query: 'q' }]));
    listeners.pagehide();
    for (let i = 0; i < 10; i++) await Promise.resolve();
    expect(sent).toEqual(['/api/userstate/favorites']);
    failing = false;
    // Back on the page, an edit elsewhere flushes the favorite again with it.
    storage.setItem('mtgban_recent_searches', JSON.stringify([{ query: 'bolt' }]));
    await window.UserStateSync.flush();
    expect(sent.filter((u) => u.endsWith('/favorites')).length).toBe(2);
    expect(m.mtgban_userstate_dirty).toBe('0');
});

test('a keepalive write that throws leaves the other sections sent and itself queued', async () => {
    const m = {};
    class Storage {
        getItem(k) { return k in m ? m[k] : null; }
        setItem(k, v) { m[k] = String(v); }
        removeItem(k) { delete m[k]; }
    }
    const storage = new Storage();
    const session = { getItem: () => null, setItem() {}, removeItem() {} };
    const listeners = {};
    const window = { addEventListener(type, fn) { listeners[type] = fn; }, Storage, localStorage: storage };
    const document = { documentElement: { dataset: { signedIn: 'true' } }, readyState: 'complete', addEventListener() {} };
    const sent = [];
    const fetch = (url, opts) => {
        if (opts && opts.method === 'PATCH') {
            sent.push(url);
            return Promise.resolve({ status: 200, ok: true, headers: { get: () => null }, json: () => Promise.resolve({ version: 1 }) });
        }
        return Promise.resolve({ status: 401, ok: false, headers: { get: () => null }, json: () => Promise.resolve(null) });
    };
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', 'setTimeout', 'clearTimeout', source)(
        window, document, storage, session, fetch, realListStorage(), () => 1, () => {});
    for (let i = 0; i < 10; i++) await Promise.resolve();
    // The backpack is queued first, and its null entry throws in trimBackpack.
    storage.setItem('mtgban_backpack', '[null]');
    storage.setItem('mtgban_favorites', JSON.stringify([{ id: 'x', name: 'X', query: 'q' }]));
    listeners.pagehide();
    for (let i = 0; i < 10; i++) await turn();
    expect(sent).toEqual(['/api/userstate/favorites']);
    expect(m.mtgban_userstate_dirty).toBe('1');
    // Once it reads, the next flush sends the backpack, and only it.
    storage.setItem('mtgban_backpack', JSON.stringify([{ id: 'a', qty: 1, t: 1, m: 1 }]));
    await window.UserStateSync.flush();
    expect(sent).toEqual(['/api/userstate/favorites', '/api/userstate/backpack']);
    expect(m.mtgban_userstate_dirty).toBe('0');
});

const favorite = (id, t, extra) => Object.assign({ id, name: 'N ' + id, t, m: t }, extra);
const card = (id, t, extra) => Object.assign({ id, qty: 1, t, m: t }, extra);
const live = (list) => list.filter((e) => !e.del).map((e) => e.id);

// fakeServer keeps one account's state and answers as userstate/api.go does:
// 304 on the version it holds, 409 with its state on another one, and 400
// for a backpack that grows past max. down fails every write.
function fakeServer(state, max = 100) {
    const s = { state: Object.assign({ version: 1, favorites: [], recents: [], preferences: {}, backpack: [] }, state), calls: [], down: false };
    const answer = (status, v) => ({ status, ok: status === 200, headers: { get: () => null }, json: () => Promise.resolve(structuredClone(v)) });
    s.fetch = async (url, o) => {
        const section = url.replace('/api/userstate/', '');
        s.calls.push((o.method + ' ' + section).trim());
        if (o.method === 'GET') return o.headers['If-None-Match'] === '"' + s.state.version + '"' ? answer(304) : answer(200, s.state);
        if (s.down) throw new Error('down');
        const body = JSON.parse(o.body);
        const sent = section ? { [section]: body.data } : { favorites: body.favorites, recents: body.recents, preferences: body.preferences, backpack: body.backpack };
        const count = live(sent.backpack || []).length;
        if (count > max && count > live(s.state.backpack).length) return answer(400, { error: 'backpack is full' });
        if (body.version !== s.state.version) return answer(409, s.state);
        Object.assign(s.state, sent, { version: s.state.version + 1 });
        return answer(200, { version: s.state.version });
    };
    s.writes = () => s.calls.filter((c) => !c.startsWith('GET'));
    return s;
}

// openTab loads user-state.js on a page over the browser's localStorage, the
// plain object m; fire runs the debounced flush, as often as one is queued.
// cookies collects the ones the script writes.
async function openTab(m, server, { signedIn = true, session = {}, user, cookies = [], build } = {}) {
    class Storage {
        getItem(k) { return k in m ? m[k] : null; }
        setItem(k, v) { m[k] = String(v); }
        removeItem(k) { delete m[k]; }
    }
    const storage = new Storage();
    const sessionStorage = { getItem: (k) => (k in session ? session[k] : null), setItem: (k, v) => { session[k] = String(v); }, removeItem: (k) => { delete session[k]; } };
    const window = { addEventListener() {}, Storage, localStorage: storage };
    const dataset = { signedIn: String(signedIn) };
    const listeners = {};
    if (user) dataset.user = user;
    const document = { documentElement: { dataset }, readyState: 'complete', addEventListener: (type, fn) => { listeners[type] = fn; }, set cookie(c) { cookies.push(c.split(';')[0]); } };
    if (build) document.currentScript = { src: 'https://mtgban.com/js/user-state.js?hash=' + build };
    let timer = null;
    new Function('window', 'document', 'localStorage', 'sessionStorage', 'fetch', 'ListStorage', 'setTimeout', 'clearTimeout', source)(
        window, document, storage, sessionStorage, server.fetch, realListStorage(), (fn) => { timer = fn; return 1; }, () => { timer = null; });
    const settle = async () => { for (let i = 0; i < 10; i++) await turn(); };
    await settle();
    return {
        save: (key, v) => storage.setItem(key, typeof v === 'string' ? v : JSON.stringify(v)),
        read: (key) => JSON.parse(m[key]),
        fire: async () => { for (let i = 0; timer && i < 5; i++) { const fn = timer; timer = null; fn(); await settle(); } },
        settle, window, listeners,
    };
}

// The tab that signed out and back in still holds its marker of a fresh sync.
test.each([['a new tab', false], ['the same tab', true]])('favorites, recents and backpack cards added signed out reach the account at the next sign-in, in %s', async (_, same) => {
    const now = Date.now(), m = {}, session = {};
    const server = fakeServer({ favorites: [favorite('old', 5)], backpack: [card('kept', 5)], recents: [{ q: 'lotus', t: 5, m: 5 }] });
    await openTab(m, server, { session });
    const out = await openTab(m, server, { signedIn: false, session });
    out.save('mtgban_favorites', [favorite('new', now), favorite('old', 5)]);
    out.save('mtgban_backpack', [card('added', now), card('kept', 5)]);
    out.save('mtgban_recent_searches', [{ q: 'mox', t: now, m: now }, { q: 'lotus', t: 5, m: 5 }]);
    const tab = await openTab(m, server, same ? { session } : {});
    await tab.fire();
    expect(live(tab.read('mtgban_favorites'))).toEqual(['new', 'old']);
    expect(live(tab.read('mtgban_backpack'))).toEqual(['added', 'kept']);
    expect(live(server.state.favorites)).toEqual(['new', 'old']);
    expect(live(server.state.backpack)).toEqual(['added', 'kept']);
    expect(server.state.recents.map((s) => s.q)).toEqual(['mox', 'lotus']);
});

test('a list untouched since the last sync takes the server\'s, removals and all', async () => {
    const m = {};
    const server = fakeServer({ favorites: [favorite('a', 5), favorite('b', 4)], backpack: [card('c', 5)] });
    await openTab(m, server);
    Object.assign(server.state, { favorites: [favorite('b', 4)], backpack: [], version: 2 });
    await openTab(m, server, { signedIn: false });
    const tab = await openTab(m, server);
    expect(live(tab.read('mtgban_favorites'))).toEqual(['b']);
    expect(tab.read('mtgban_backpack')).toEqual([]);
    expect(server.writes()).toEqual([]);
});

test('a removal made signed out stands over the server\'s copy, and a newer one there over it', async () => {
    const now = Date.now(), m = {};
    const server = fakeServer({ favorites: [favorite('gone', now - 90), favorite('again', now - 90)] });
    await openTab(m, server);
    const out = await openTab(m, server, { signedIn: false });
    out.save('mtgban_favorites', ['gone', 'again'].map((id) => favorite(id, now - 90, { del: now - 50, m: now - 50 })));
    Object.assign(server.state, { favorites: [favorite('gone', now - 90), favorite('again', now - 10)], version: 2 });
    await openTab(m, server);
    expect(live(server.state.favorites)).toEqual(['again']);
});

test('a write in another tab does not hide what this one left unsent', async () => {
    const now = Date.now(), m = {};
    const server = fakeServer({});
    const session = {};
    const one = await openTab(m, server);
    const two = await openTab(m, server, { session });
    one.save('mtgban_favorites', [favorite('unsent', now)]);
    two.save('theme', 'dark');
    await two.fire();
    expect(m.mtgban_userstate_dirty).toBe('0');
    server.state.version++; // another device's write
    const next = await openTab(m, server);
    expect(live(next.read('mtgban_favorites'))).toEqual(['unsent']);
    expect(live(server.state.favorites)).toEqual(['unsent']);
});

test('a merged backpack over the tier\'s cap stays here whole, and the other lists still sync', async () => {
    const now = Date.now(), m = {};
    const server = fakeServer({ backpack: [card('s1', 1), card('s2', 2)] }, 2);
    await openTab(m, server);
    const out = await openTab(m, server, { signedIn: false });
    out.save('mtgban_backpack', [card('l1', now), card('s2', 2), card('s1', 1)]);
    out.save('mtgban_favorites', [favorite('f', now)]);
    server.state.version++;
    const tab = await openTab(m, server);
    await tab.fire();
    expect(live(tab.read('mtgban_backpack'))).toEqual(['l1', 's2', 's1']);
    expect(live(server.state.backpack)).toEqual(['s1', 's2']);
    expect(live(server.state.favorites)).toEqual(['f']);
    const next = await openTab(m, server);
    expect(live(next.read('mtgban_backpack'))).toEqual(['l1', 's2', 's1']);
});

test('a search recorded here leaves the preferences another device changed', async () => {
    const now = Date.now(), m = {};
    const mine = { theme: 'light', mtgban_store_factors: '{"CK":{"r":0}}', UploadCustomEditions: 'old' };
    const theirs = { theme: 'dark', mtgban_store_factors: '{"CK":{"r":10}}', UploadCustomEditions: 'new' };
    const server = fakeServer({ preferences: mine });
    const tab = await openTab(m, server);
    Object.assign(server.state, { preferences: theirs, version: 2 });
    tab.save('mtgban_recent_searches', [{ q: 'lotus', t: now, m: now }]);
    await tab.fire(); // on version 1, so a 409 and a reconcile
    expect(server.state.preferences).toEqual(theirs);
    expect(m.theme).toBe('dark');
    expect(server.state.recents.map((s) => s.q)).toEqual(['lotus']);
});

test('a preference changed here since the last sync wins, alone', async () => {
    const m = {};
    const server = fakeServer({ preferences: { theme: 'light', chartDateRange: '30' } });
    const tab = await openTab(m, server);
    Object.assign(server.state, { preferences: { theme: 'dark', chartDateRange: '60' }, version: 2 });
    tab.save('chartDateRange', '90');
    await tab.fire();
    expect(server.state.preferences).toEqual({ theme: 'dark', chartDateRange: '90' });
});

test('a preference change whose write failed still wins at the next merge, and one taken in it does not', async () => {
    const m = {};
    const server = fakeServer({ preferences: { theme: 'light', chartDateRange: '30' } });
    const tab = await openTab(m, server);
    Object.assign(server.state, { preferences: { theme: 'dark', chartDateRange: '30' }, version: 2 });
    server.down = true;
    tab.save('chartDateRange', '90');
    await openTab(m, server); // merges, and its write fails
    expect(m.theme).toBe('dark');
    server.down = false;
    Object.assign(server.state, { preferences: { theme: 'light', chartDateRange: '60' }, version: 3 });
    await openTab(m, server);
    expect(server.state.preferences).toEqual({ theme: 'light', chartDateRange: '90' });
});

test('a recent search keeps its label and link here and on another device, its art only here', async () => {
    const now = Date.now(), m = {}, other = {};
    const server = fakeServer({});
    const tab = await openTab(m, server);
    tab.save('mtgban_recent_searches', [{ q: '0a1b-uuid', d: 'Black Lotus LEA 232', u: '/sealed?q=0a1b-uuid', img: 'https://x/i.jpg', t: now, m: now }]);
    await tab.fire();
    server.state.version++;
    const again = await openTab(m, server);
    expect(again.read('mtgban_recent_searches')[0]).toEqual({ q: '0a1b-uuid', d: 'Black Lotus LEA 232', u: '/sealed?q=0a1b-uuid', img: 'https://x/i.jpg', t: now, m: now });
    const far = await openTab(other, server);
    expect(far.read('mtgban_recent_searches')[0]).toEqual({ q: '0a1b-uuid', d: 'Black Lotus LEA 232', u: '/sealed?q=0a1b-uuid', t: now, m: now });
});

// twoAccounts signs A in on a browser with A's lists, and gives B's server.
async function twoAccounts() {
    const m = {}, session = {};
    const a = fakeServer({ version: 40, favorites: [favorite('a-fav', 5)], recents: [{ q: 'a search', t: 5, m: 5 }], backpack: [card('a-card', 5)],
        preferences: { theme: 'dark', mtgban_arbit_filters: '{"arbit":{"q":"a","t":5}}' } });
    const b = fakeServer({ version: 3, favorites: [favorite('b-fav', 4)], preferences: { theme: 'light' } });
    const tab = await openTab(m, a, { user: 'aaa', session });
    return { m, session, a, b, tab };
}

test('another account in the same tab starts from its own lists', async () => {
    const { m, session, a, b } = await twoAccounts();
    const cookies = [];
    await openTab(m, a, { signedIn: false, session, cookies });
    expect(cookies).toEqual([]);
    const tab = await openTab(m, b, { user: 'bbb', session, cookies });
    expect(cookies).toEqual(['ArbitFilters=', 'GlobalFilters=']);
    expect(live(tab.read('mtgban_favorites'))).toEqual(['b-fav']);
    tab.save('mtgban_recent_searches', [{ q: 'b search', t: Date.now(), m: Date.now() }]);
    await tab.fire();
    expect(live(b.state.favorites)).toEqual(['b-fav']);
    expect(b.state.recents.map((s) => s.q)).toEqual(['b search']);
    expect(b.state.backpack).toEqual([]);
    expect(b.state.preferences.theme).toBe('light');
    expect(b.state.preferences.mtgban_arbit_filters).toBeUndefined();
    // A finds everything back
    await openTab(m, b, { signedIn: false, session });
    const back = await openTab(m, a, { user: 'aaa', session });
    expect([live(back.read('mtgban_favorites')), live(back.read('mtgban_backpack')), m.theme]).toEqual([['a-fav'], ['a-card'], 'dark']);
    expect(a.writes()).toEqual([]);
});

test('a Log out waits for a change not saved yet, and only then', async () => {
    for (const everywhere of [false, true]) {
        const { m, a } = await twoAccounts();
        const tab = await openTab(m, a, { user: 'aaa' });
        const went = [];
        tab.window.location = { set href(url) { went.push([url, live(a.state.favorites)]); } };
        const logout = () => {
            let held = false;
            const link = { href: '/?errmsg=logout' };
            const target = everywhere
                ? { querySelector: () => ({}), submit: () => went.push(['submit', live(a.state.favorites)]) }
                : { closest: () => link };
            tab.listeners[everywhere ? 'submit' : 'click']({ target, preventDefault: () => { held = true; } });
            return held;
        };
        expect(logout()).toBe(false); // nothing to save: the browser goes on
        tab.save('mtgban_favorites', [favorite('late', Date.now()), favorite('a-fav', 5)]);
        expect(logout()).toBe(true);
        expect(went).toEqual([]);
        await tab.settle();
        expect(went).toEqual([[everywhere ? 'submit' : '/?errmsg=logout', ['late', 'a-fav']]]);
    }
});

test('a login renewed under a new email, with no signed-out page between, takes the lists along', async () => {
    const { m, session } = await twoAccounts();
    const renamed = fakeServer({});
    const tab = await openTab(m, renamed, { user: 'bbb', session });
    await tab.fire();
    expect(live(tab.read('mtgban_favorites'))).toEqual(['a-fav']);
    expect([live(renamed.state.favorites), live(renamed.state.backpack), renamed.state.preferences.theme]).toEqual([['a-fav'], ['a-card'], 'dark']);
    expect(m.mtgban_userstate_synced).toBe('bbb');
});

test('what was added signed out goes to whoever signs in next, the last account\'s lists only to it', async () => {
    for (const user of ['aaa', 'bbb']) {
        const { m, a, b } = await twoAccounts();
        const out = await openTab(m, a, { signedIn: false });
        const now = Date.now() + 1; // past the millisecond the page opened in
        out.save('mtgban_favorites', [favorite('new', now), favorite('a-fav', 5)]);
        out.save('mtgban_backpack', [card('new-card', now), card('a-card', 5, { del: now, m: now })]);
        await openTab(m, a, { signedIn: false }); // a second signed-out page
        const server = user === 'aaa' ? a : b;
        const tab = await openTab(m, server, { user });
        expect(live(server.state.favorites)).toEqual(user === 'aaa' ? ['new', 'a-fav'] : ['b-fav', 'new']);
        expect(server.state.backpack.map((e) => e.id)).toEqual(user === 'aaa' ? ['new-card', 'a-card'] : ['new-card']);
        expect(live(tab.read('mtgban_backpack'))).toEqual(['new-card']);
        expect(server.state.preferences.theme).toBe(user === 'aaa' ? 'dark' : 'light');
    }
});

test('what an account added after a signed-out page does not go to the next one', async () => {
    const { m, a, b } = await twoAccounts();
    await openTab(m, a, { signedIn: false });
    const tab = await openTab(m, a, { user: 'aaa' });
    tab.save('mtgban_favorites', [favorite('late', Date.now()), favorite('a-fav', 5)]);
    await tab.fire();
    await openTab(m, a, { signedIn: false });
    await openTab(m, b, { user: 'bbb' });
    expect(live(JSON.parse(m.mtgban_favorites))).toEqual(['b-fav']);
    expect(b.writes()).toEqual([]);
});

test('back on the first account after a login that could not sync, a new favorite joins its list', async () => {
    const { m, session, a } = await twoAccounts();
    await openTab(m, { fetch: async () => { throw new Error('down'); } }, { user: 'bbb', session });
    const tab = await openTab(m, a, { user: 'aaa', session });
    tab.save('mtgban_favorites', [favorite('new', Date.now())].concat(tab.read('mtgban_favorites')));
    await tab.fire();
    expect(live(a.state.favorites)).toEqual(['new', 'a-fav']);
});

// What a browser holds whose last sync kept no base and took the recents'
// fingerprint without their label and link.
async function syncedWithNoBase(server) {
    const m = {};
    await openTab(m, server);
    const f = JSON.parse(m.mtgban_userstate_fp);
    delete f.base;
    f.recents = 'over fewer fields';
    m.mtgban_userstate_fp = JSON.stringify(f);
    return m;
}

test('fingerprints with no base take the server\'s state once, and tell a change apart from then on', async () => {
    const now = Date.now(), recents = [{ q: 'lotus', d: 'Black Lotus', u: '/search?q=lotus', t: 5, m: 5 }];
    const server = fakeServer({ favorites: [favorite('a', 5), favorite('gone', 4)], recents, preferences: { theme: 'light' } });
    const m = await syncedWithNoBase(server);
    Object.assign(server.state, { favorites: [favorite('a', 5)], preferences: { theme: 'dark' }, version: 2 });
    const tab = await openTab(m, server);
    expect([m.theme, live(tab.read('mtgban_favorites'))]).toEqual(['dark', ['a']]);
    expect(server.writes()).toEqual([]);
    const out = await openTab(m, server, { signedIn: false });
    out.save('mtgban_favorites', [favorite('new', now), favorite('a', 5)]);
    await openTab(m, server);
    expect(live(server.state.favorites)).toEqual(['new', 'a']);
});

test('lists synced with no base and no account noted do not reach another account', async () => {
    const m = await syncedWithNoBase(fakeServer({ favorites: [favorite('a-fav', 5)], recents: [{ q: 'a search', d: 'A', t: 5, m: 5 }], backpack: [card('a-card', 5)] }));
    const b = fakeServer({ favorites: [favorite('b-fav', 4)] });
    await openTab(m, b, { signedIn: false });
    const tab = await openTab(m, b, { user: 'bbb' });
    await tab.fire();
    expect([live(tab.read('mtgban_favorites')), tab.read('mtgban_backpack'), tab.read('mtgban_recent_searches')]).toEqual([['b-fav'], [], []]);
    expect(b.writes()).toEqual([]);
});

test('a browser that did not note its account keeps its lists, and notes it', async () => {
    const m = { mtgban_userstate_synced: '1', mtgban_favorites: JSON.stringify([favorite('mine', Date.now())]) };
    const server = fakeServer({});
    await openTab(m, server, { user: 'aaa' });
    expect(live(server.state.favorites)).toEqual(['mine']);
    expect(m.mtgban_userstate_synced).toBe('aaa');
});

test('a merge keeps the dragged order of favorites, the server\'s unless they changed here', async () => {
    const [a, b, c, d] = [favorite('a', 1), favorite('b', 3), favorite('c', 2), favorite('d', 9)];
    const search = [{ q: 'lotus', t: 1, m: 1 }];
    // dragged here, dragged on the server, a search recorded; the order both end on
    for (const [here, there, searched, want] of [
        [[a, b, c], [a, b, c], true, ['a', 'b', 'c']],
        [[a, b, c], [c, d, a, b], true, ['c', 'd', 'a', 'b']],
        [[c, a, b], [a, b, c], false, ['c', 'a', 'b']],
        [[c, a, b], [a, d, b, c], false, ['c', 'a', 'd', 'b']],
    ]) {
        const m = {};
        const server = fakeServer({ favorites: [a, b, c] });
        const tab = await openTab(m, server);
        if (here[0] !== a) tab.save('mtgban_favorites', here);
        if (searched) tab.save('mtgban_recent_searches', search);
        Object.assign(server.state, { favorites: there, version: 2 });
        const next = await openTab(m, server); // the last page left before its write
        await next.fire();
        expect(live(next.read('mtgban_favorites'))).toEqual(want);
        expect(live(server.state.favorites)).toEqual(want);
    }
});

test('past the cap a merge keeps the newest favorites, in their order', async () => {
    const m = {};
    const old = Array.from({ length: 50 }, (_, i) => favorite('f' + i, 10 + i));
    const server = fakeServer({ favorites: old });
    const tab = await openTab(m, server);
    Object.assign(server.state, { favorites: [favorite('far', 100)].concat(old.slice(0, 49)), version: 2 });
    tab.save('mtgban_favorites', old.slice(1).concat(old[0]));
    await tab.fire();
    expect(live(server.state.favorites)).toEqual(['far'].concat(old.slice(1).map((f) => f.id)));
});

test('a change whose write failed is sent by the next page, the server unchanged', async () => {
    const now = Date.now(), m = {}, session = {};
    const server = fakeServer({ backpack: [card('kept', 5)], preferences: { theme: 'light' } });
    const tab = await openTab(m, server, { session });
    server.down = true;
    tab.save('mtgban_backpack', [card('unsent', now), card('kept', 5)]);
    await tab.fire();
    server.down = false;
    server.calls.length = 0;
    const next = await openTab(m, server, { session });
    await next.fire();
    expect(server.calls).toEqual(['GET', 'PATCH backpack']);
    expect(live(server.state.backpack)).toEqual(['unsent', 'kept']);
    expect(server.state.preferences).toEqual({ theme: 'light' });
    expect(m.mtgban_userstate_dirty).toBe('0');
});

test('a tab from before another build checked the saved ids has them checked again once it saves one', async () => {
    const m = { mtgban_card_ids_build: 'newer' };
    const tab = await openTab(m, fakeServer({}), { build: 'older' });
    tab.save('theme', 'dark');
    expect(m.mtgban_card_ids_build).toBe('newer');
    tab.save('mtgban_backpack', [card('a', 1)]);
    expect(m.mtgban_card_ids_build).toBeUndefined();
});
