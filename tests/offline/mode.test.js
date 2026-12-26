import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';

// Load the shipped module with stubbed window/document; DOM/network wiring stays inert.
function loadOfflineMode(offlineMode = 'false', win = {}, globals = {}, page = {}) {
    const src = readFileSync(join(import.meta.dir, '..', '..', 'js', 'offline', 'offline-mode.js'), 'utf8');
    const doc = {
        documentElement: { dataset: { offlineMode } },
        readyState: 'complete',
        addEventListener: () => {},
        dispatchEvent: () => {},
        getElementById: () => null,
        ...page,
    };
    const names = Object.keys(globals);
    new Function('window', 'document', ...names, src)(win, doc, ...names.map((n) => globals[n]));
    return win.OfflineMode;
}

const OfflineMode = loadOfflineMode();

// The server renders the SearchOfflineMode ACL flag on <html>.
test('available reads the flag the server rendered on the html element', () => {
    expect(loadOfflineMode('true').available()).toBe(true);
    expect(loadOfflineMode('false').available()).toBe(false);
    expect(loadOfflineMode('').available()).toBe(false);
});

// A Storage over a Map, for the pref the shell reads back.
function memoryStorage(initial = {}) {
    const values = new Map(Object.entries(initial));
    return {
        values,
        getItem: (k) => (values.has(k) ? values.get(k) : null),
        setItem: (k, v) => { values.set(k, String(v)); },
        removeItem: (k) => { values.delete(k); },
    };
}

const shell = { getElementById: (id) => (id === 'offline-banner' ? {} : null) };

// The cached /offline shell is rendered without credentials, so it carries a
// false flag whoever opens it.
test('the shell is available to a reader whose last ordinary page had the flag', () => {
    const offline = (stored) => loadOfflineMode('false', {}, {
        localStorage: memoryStorage(stored === undefined ? {} : { offline_available: stored }),
    }, shell).available();
    expect(offline('true')).toBe(true);
    expect(offline('false')).toBe(false);
    expect(offline(undefined)).toBe(false);
});

test('an ordinary page ignores the remembered flag', () => {
    const localStorage = memoryStorage({ offline_available: 'true' });
    expect(loadOfflineMode('false', {}, { localStorage }).available()).toBe(false);
});

test('an ordinary page remembers the flag it was rendered with, the shell does not', () => {
    const localStorage = memoryStorage();
    loadOfflineMode('true', {}, { localStorage });
    expect(localStorage.getItem('offline_available')).toBe('true');
    // The shell reads it and leaves it, whatever its own flag says
    loadOfflineMode('false', {}, { localStorage }, shell);
    expect(localStorage.getItem('offline_available')).toBe('true');
    // A reader who lost the flag has it overwritten by the next ordinary page
    loadOfflineMode('false', {}, { localStorage });
    expect(localStorage.getItem('offline_available')).toBe('false');
    loadOfflineMode('true', {}, { localStorage }, shell);
    expect(localStorage.getItem('offline_available')).toBe('false');
});

// --- Navbar toggle ---

// The navbar's own button, as the template renders it: hidden, unwired.
function navToggle() {
    const listeners = [];
    const classes = new Set();
    return {
        listeners,
        hidden: true,
        dataset: {},
        classList: { toggle: (c, on) => { if (on) classes.add(c); else classes.delete(c); } },
        setAttribute: () => {},
        addEventListener: (type) => { listeners.push(type); },
    };
}

// Loads the module on a page carrying the button; loading runs initNavToggle.
function loadWithToggle(offlineMode, stored) {
    const btn = navToggle();
    const localStorage = memoryStorage(stored);
    const win = { addEventListener: () => {} };
    const OfflineMode = loadOfflineMode(offlineMode, win, { localStorage }, {
        getElementById: (id) => (id === 'nav-offline-toggle' ? btn : null),
    });
    return { btn, localStorage, OfflineMode };
}

test('the navbar toggle shows only to an entitled reader with offline mode on', () => {
    expect(loadWithToggle('true', { offline_mode: 'true' }).btn.hidden).toBe(false);
    expect(loadWithToggle('true', {}).btn.hidden).toBe(true);
    expect(loadWithToggle('false', { offline_mode: 'true' }).btn.hidden).toBe(true);
});

test('the navbar toggle hides when offline mode goes off and is wired once', () => {
    const { btn, localStorage, OfflineMode } = loadWithToggle('true', { offline_mode: 'true' });
    expect(btn.listeners).toEqual(['click']);

    localStorage.removeItem('offline_mode');
    OfflineMode.initNavToggle();
    expect(btn.hidden).toBe(true);

    localStorage.setItem('offline_mode', 'true');
    OfflineMode.initNavToggle();
    expect(btn.hidden).toBe(false);
    expect(btn.listeners).toEqual(['click']);
});

// Where a click on the toggle sends the page, with offline mode preferred or not.
function toggledHref(pathname, search, preferred) {
    let click;
    let prefer = preferred;
    const btn = { ...navToggle(), addEventListener: (type, fn) => { click = fn; } };
    const location = { pathname, search, href: '' };
    const OfflinePrefer = { KEY: 'offline_prefer', get: () => prefer, set: (on) => { prefer = on; } };
    loadOfflineMode('true', { addEventListener: () => {}, OfflinePrefer }, {
        localStorage: memoryStorage({ offline_mode: 'true' }), location, OfflinePrefer,
    }, {
        getElementById: (id) => (id === 'nav-offline-toggle' ? btn : null),
    });
    click();
    return location.href;
}

test('the navbar toggle leaves offline mode for the page the shell stands in for', () => {
    for (const [pathname, search, href] of [
        ['/search', '?q=box', '/search?q=box'],
        ['/sealed', '?q=box', '/sealed?q=box'],
        ['/graded', '?q=box', '/graded?q=box'],
        ['/offline', '?q=box&sealed=1', '/sealed?q=box'],
        ['/offline', '?q=box&graded=1', '/graded?q=box'],
    ]) {
        expect(toggledHref(pathname, search, true)).toBe(href);
    }
});

test('the navbar toggle enters offline mode with the query and the sealed or graded mode', () => {
    expect(toggledHref('/sealed', '?q=box', false)).toBe('/offline?q=box&sealed=1');
    expect(toggledHref('/graded', '?q=box', false)).toBe('/offline?q=box&graded=1');
});

// --- Storage line sync-status text ---

test('syncStatusText reports last sync date when present', () => {
    const iso = '2026-07-11T12:00:00Z';
    expect(OfflineMode.syncStatusText({ lastSync: iso, syncing: false }))
        .toBe('Last sync ' + new Date(iso).toLocaleString());
});

test('syncStatusText reports the first sync in progress', () => {
    expect(OfflineMode.syncStatusText({ lastSync: null, syncing: true })).toBe('First sync in progress');
});

test('syncStatusText reports not synced yet when idle with no prior sync', () => {
    expect(OfflineMode.syncStatusText({ lastSync: null, syncing: false })).toBe('Not synced yet');
});

test('syncStatusText prefers last sync date even while a later sync is running', () => {
    const iso = '2026-07-11T12:00:00Z';
    expect(OfflineMode.syncStatusText({ lastSync: iso, syncing: true }))
        .toBe('Last sync ' + new Date(iso).toLocaleString());
});

test('usageText names the size as stored and the quota as the browser limit', () => {
    expect(OfflineMode.usageText({ bytes: 4300, quota: 241300000000, lastSync: null, syncing: true }))
        .toBe('Stored on this device: 4.2 KB (browser limit 224.7 GB).\nFirst sync in progress.');
});

test('usageText leaves the limit out when the browser reports no quota', () => {
    expect(OfflineMode.usageText({ bytes: 0, quota: 0, lastSync: null, syncing: false }))
        .toBe('Stored on this device: 0 B.\nNot synced yet.');
});

// --- Finished-sync status line ---

test('doneStatusText reads the first sync as setup, later ones as updates', () => {
    const first = { lastSync: null };
    const later = { lastSync: '2026-07-11T12:00:00Z' };
    expect(OfflineMode.doneStatusText({ changedSets: 42 }, first, true)).toBe('Ready offline - sync images to display pictures while offline');
    expect(OfflineMode.doneStatusText({ changedSets: 42 }, first, false)).toBe('Ready offline');
    expect(OfflineMode.doneStatusText({ changedSets: 0 }, later, true)).toBe('Up to date');
    expect(OfflineMode.doneStatusText({ changedSets: 1 }, later, true)).toBe('Updated 1 set');
    expect(OfflineMode.doneStatusText({ changedSets: 912, failedSets: 4 }, later, true))
        .toBe('Updated 912 sets (4 sets failed, retried on the next sync)');
});

// --- Leave-site guard ---

// Runs one sync and reports whether it left a beforeunload listener behind.
async function guardedDuring(opts) {
    const listeners = new Set();
    const win = {
        addEventListener: (type, fn) => { if (type === 'beforeunload') listeners.add(fn); },
        removeEventListener: (type, fn) => { if (type === 'beforeunload') listeners.delete(fn); },
    };
    const posted = [];
    const OfflineMode = loadOfflineMode('false', win, {
        localStorage: { getItem: (k) => (k === 'offline_mode' ? 'true' : null) },
        OfflineDB: { getMeta: () => Promise.resolve([]) },
        Worker: class { postMessage(m) { posted.push(m); } },
    });
    OfflineMode.sync(opts);
    await Promise.resolve();
    await Promise.resolve();
    expect(posted.length).toBe(1);
    return listeners.size > 0;
}

// The sync worker starts at the build of the page's own script, so a deploy
// reaches it at once rather than when the browser's cached copy expires.
test('the sync worker starts at the page script\'s build', async () => {
    let url;
    const OfflineMode = loadOfflineMode('false', { addEventListener: () => {}, removeEventListener: () => {} }, {
        localStorage: { getItem: (k) => (k === 'offline_mode' ? 'true' : null) },
        OfflineDB: { getMeta: () => Promise.resolve([]) },
        Worker: class { constructor(u) { url = u; } postMessage() {} },
    }, { currentScript: { src: 'https://example.test/js/offline/offline-mode.js?hash=abc' } });
    OfflineMode.sync();
    await Promise.resolve();
    await Promise.resolve();
    expect(url).toBe('/js/offline/offline-sync.js?hash=abc');
});

test('the page-load sync does not ask before leaving the page', async () => {
    expect(await guardedDuring()).toBe(false);
});

test('an image sync asks before leaving the page', async () => {
    expect(await guardedDuring({ images: true })).toBe(true);
});

// --- Image sync asked for mid-refresh ---

// Sync Images Now pressed while the page-load refresh runs used to be dropped,
// and the refresh's done then read as the image sync finishing.
test('an image sync asked for during a price refresh runs after it', async () => {
    const posted = [];
    const listeners = new Set();
    let worker;
    const anyDB = new Proxy({}, { get: () => () => Promise.resolve([]) });
    const win = {
        addEventListener: (type, fn) => { if (type === 'beforeunload') listeners.add(fn); },
        removeEventListener: (type, fn) => { if (type === 'beforeunload') listeners.delete(fn); },
    };
    const OfflineMode = loadOfflineMode('false', win, {
        localStorage: { getItem: (k) => (k === 'offline_mode' ? 'true' : null) },
        OfflineDB: anyDB,
        Worker: class { constructor() { worker = this; } postMessage(m) { posted.push(m); } },
        CustomEvent: class { constructor(type, init) { this.detail = init && init.detail; } },
    });
    const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
    OfflineMode.sync();
    await settle();
    OfflineMode.sync({ images: true });
    await settle();
    expect(posted.map((m) => m.images)).toEqual([false]);

    worker.onmessage({ data: { type: 'done', images: false } });
    expect(listeners.size).toBe(1); // still asks before leaving until it starts
    await settle();
    expect(posted.map((m) => m.images)).toEqual([false, true]);
});

// Pause before the queued image sync starts drops it, tells the images panel,
// and leaves the price refresh it waited on alone.
test('a pause drops an image sync still queued behind a price refresh', async () => {
    const posted = [];
    const events = [];
    let worker;
    const anyDB = new Proxy({}, { get: () => () => Promise.resolve([]) });
    const OfflineMode = loadOfflineMode('false', { addEventListener: () => {}, removeEventListener: () => {} }, {
        localStorage: { getItem: (k) => (k === 'offline_mode' ? 'true' : null) },
        OfflineDB: anyDB,
        Worker: class { constructor() { worker = this; } postMessage(m) { posted.push(m); } },
        CustomEvent: class { constructor(type, init) { this.detail = init && init.detail; events.push(this.detail); } },
    });
    const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
    OfflineMode.sync();
    await settle();
    OfflineMode.sync({ images: true });
    OfflineMode.cancelSync();
    expect(events).toContainEqual({ type: 'done', images: true });

    worker.onmessage({ data: { type: 'done', images: false } });
    await settle();
    expect(posted.map((m) => m.type + ':' + m.images)).toEqual(['sync:false']);
});

test('a forced resync keeps the list of images each edition holds', async () => {
    const stored = [];
    const db = {
        getAllRows: async () => [{ code: 'NEO', hash: 'h', done: true, keys: ['a'] }],
        putRow: async (store, row) => { stored.push([store, row]); },
    };
    const OfflineMode = loadOfflineMode('false', { addEventListener: () => {}, removeEventListener: () => {} }, {
        localStorage: { getItem: (k) => (k === 'offline_mode' ? 'true' : null) },
        OfflineDB: new Proxy(db, { get: (t, k) => t[k] || (() => Promise.resolve([])) }),
        Worker: class { postMessage() {} },
    });
    await OfflineMode.forceResync();
    expect(stored).toEqual([['imgstate', { code: 'NEO', hash: 'h', done: false, keys: ['a'] }]]);
});

// --- The date the banner gives the prices ---

// Runs one sync ending in done, and gives the metas it left.
async function metaAfterDone(done, meta) {
    let worker;
    const db = {
        getMeta: async (k) => meta[k],
        setMeta: async (k, v) => { meta[k] = v; },
        countSets: async () => 0,
    };
    const OfflineMode = loadOfflineMode('false', { addEventListener: () => {}, removeEventListener: () => {} }, {
        localStorage: { getItem: (k) => (k === 'offline_mode' ? 'true' : null) },
        OfflineDB: db,
        Worker: class { constructor() { worker = this; } postMessage() {} },
        CustomEvent: class {},
    });
    await OfflineMode.refreshUsage();
    const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
    OfflineMode.sync();
    await settle();
    worker.onmessage({ data: { type: 'done', images: false, ...done } });
    await settle();
    expect(meta.syncStamp).toBeDefined();
    return meta;
}

test('only a sync that left no old prices moves their date', async () => {
    const then = '2026-07-11T12:00:00Z';
    const dated = async (done, lastSync) => (await metaAfterDone(done, lastSync ? { lastSync } : {})).lastSync;
    expect(await dated({ current: true, changedSets: 0 }, then)).not.toBe(then);
    expect(await dated({ current: false, changedSets: 0, failedSets: 2 }, then)).toBe(then);
    expect(await dated({ current: false, changedSets: 5, failedSets: 2 }, then)).toBe(then);
    // The first sync's prices are all its own, unless it fetched none
    expect(await dated({ current: false, changedSets: 5, failedSets: 2 })).toBeDefined();
    expect(await dated({ current: false, changedSets: 0, failedSets: 2 })).toBeUndefined();
});

// --- When a page load syncs ---

// Loads the module as an entitled page with offline mode on, over the given
// metas, and gives the messages the sync worker was sent.
async function postedOnLoad(meta) {
    const posted = [];
    const db = {
        ensureKey: async () => {},
        getMeta: async (k) => meta[k],
        setMeta: async (k, v) => { meta[k] = v; },
        countSets: async () => 0,
        getAllRows: async () => [],
    };
    const win = {
        addEventListener: () => {}, removeEventListener: () => {},
        isSecureContext: true, indexedDB: {}, crypto: { subtle: {} },
    };
    const OfflineMode = loadOfflineMode('true', win, {
        localStorage: memoryStorage({ offline_mode: 'true' }),
        navigator: { serviceWorker: { register: async () => ({}) } },
        OfflineDB: db,
        Worker: class { postMessage(m) { posted.push(m); } },
    });
    await new Promise((resolve) => setTimeout(resolve, 0));
    return { posted, OfflineMode };
}

test('a page load syncs only prices past the hour, or missing', async () => {
    const minutes = (n) => new Date(Date.now() - n * 60 * 1000).toISOString();
    const syncs = async (meta) => (await postedOnLoad(meta)).posted.length;
    expect(await syncs({})).toBe(1);
    expect(await syncs({ lastSync: minutes(5) })).toBe(0);
    expect(await syncs({ lastSync: minutes(55), missingSets: 0 })).toBe(0);
    expect(await syncs({ lastSync: minutes(65) })).toBe(1);
    expect(await syncs({ lastSync: minutes(5), missingSets: 3 })).toBe(1);
    // A clock set back leaves a date in the future
    expect(await syncs({ lastSync: minutes(-600) })).toBe(1);
});

test('a forced resync does not wait for the hour', async () => {
    const { posted, OfflineMode } = await postedOnLoad({ lastSync: new Date().toISOString() });
    expect(posted).toEqual([]);
    await OfflineMode.forceResync();
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(posted.map((m) => m.full)).toEqual([true]);
});
