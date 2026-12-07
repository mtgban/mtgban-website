import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';

const source = readFileSync(new URL('../js/search-auctions.js', import.meta.url), 'utf8');

const at = Date.parse('2026-12-01T12:00:00Z');
const minute = 60 * 1000, hour = 60 * minute, day = 24 * hour;
const iso = (ms) => new Date(at + ms).toISOString().replace('.000Z', 'Z');

// withClock runs fn with the reader's clock at clock.
function withClock(clock, fn) {
    const realNow = Date.now;
    Date.now = () => clock;
    try {
        return fn();
    } finally {
        Date.now = realNow;
    }
}

// load runs the script over stubs with the reader's clock at clock: document
// is what the page holds, navType how the page was reached. The timers and
// listeners it starts are returned with what it exports.
function load(document, { clock = at, navType = 'navigate' } = {}) {
    const self = {};
    const timers = [];
    const setInterval = (fn, ms) => timers.push({ fn, ms });
    const win = { listeners: [], addEventListener(type, fn) { this.listeners.push({ type, fn }); } };
    const performance = { getEntriesByType: (t) => (t === 'navigation' ? [{ type: navType }] : []) };
    withClock(clock, () => {
        new Function('document', 'self', 'setInterval', 'window', 'performance', source)(document, self, setInterval, win, performance);
    });
    return { api: self.SearchAuctions, timers, win };
}

// node is an element stub with classes, attributes and a hidden flag.
function node(classes, attrs = {}, extra = {}) {
    const c = new Set(classes);
    return {
        hidden: false, textContent: '',
        classList: { contains: (k) => c.has(k) },
        getAttribute: (k) => attrs[k] ?? null,
        querySelector: () => null,
        ...extra,
    };
}

// lot is a row whose end and time element are as the server writes them.
function lot(end) {
    const time = node([], { datetime: end }, { textContent: 'ends ' + end });
    return node(['price-row', 'auction-row'], { 'data-ends': end }, { time, querySelector: (sel) => (sel === 'time' ? time : null) });
}

// locked is a locked row: its end and nothing else.
const locked = (end) => node(['price-row', 'price-row-locked', 'auction-locked'], { 'data-ends': end });

const head = (name) => node(['price-cond-header', 'auction-group'], {}, { textContent: name });

// column is a Live Auctions column drawn at now, holding rows, headers among them.
function column(rows, now = iso(0)) {
    const none = node(['no-offers', 'auction-none'], {}, { hidden: true });
    return {
        rows, none,
        getAttribute: (k) => (k === 'data-now' ? now : null),
        querySelectorAll: (sel) => {
            if (sel === '.rows-main > *') return rows;
            if (sel === '[data-ends]') return rows.filter((r) => r.getAttribute('data-ends') !== null);
            return [];
        },
        querySelector: (sel) => (sel === '.auction-none' ? none : null),
    };
}

const page = (cols) => ({
    listeners: [],
    hidden: false,
    querySelectorAll: (sel) => (sel === '.auctions-col' ? cols : []),
    querySelector: (sel) => (sel === '.auctions-col' ? cols[0] || null : null),
    addEventListener(type, fn) { this.listeners.push({ type, fn }); },
});

test('the time left reads in days and hours, hours and minutes, minutes, then ending', () => {
    const { api } = load(page([]));
    expect(api.left(5 * day + 6 * hour + 59 * minute)).toBe('5d 6h');
    expect(api.left(day)).toBe('1d 0h');
    expect(api.left(3 * hour + 12 * minute + 30 * 1000)).toBe('3h 12m');
    expect(api.left(hour)).toBe('1h 0m');
    expect(api.left(12 * minute + 59 * 1000)).toBe('12m');
    expect(api.left(minute)).toBe('1m');
    expect(api.left(59 * 1000)).toBe('ending');
    expect(api.label(2 * hour)).toBe('ends in 2h 0m');
    expect(api.label(30 * 1000)).toBe('ending');
});

test('each lot shows its time left, and a lot whose end passed hides with a header left empty', () => {
    const psa10 = head('PSA 10'), psa9 = head('PSA 9');
    const later = lot(iso(5 * day + 6 * hour)), soon = lot(iso(12 * minute)), over = lot(iso(-minute));
    const col = column([psa10, later, soon, psa9, over]);
    const { api } = load(page([]));
    api.tick(page([col]), at);
    expect(later.time.textContent).toBe('ends in 5d 6h');
    expect(soon.time.textContent).toBe('ends in 12m');
    expect(over.hidden).toBe(true);
    expect(psa10.hidden).toBe(false);
    expect(psa9.hidden).toBe(true);
    expect(col.none.hidden).toBe(true);

    // The page held open: the counts move on, and a lot that ends goes
    api.tick(page([col]), at + 11 * minute + 30 * 1000);
    expect(soon.time.textContent).toBe('ending');
    api.tick(page([col]), at + 12 * minute);
    expect(soon.hidden).toBe(true);
    expect(later.hidden).toBe(false);
    expect(later.time.textContent).toBe('ends in 5d 5h');

    // Once every lot has ended, every header goes and the column says so
    api.tick(page([col]), at + 6 * day);
    expect([later, soon, over].every((r) => r.hidden)).toBe(true);
    expect(psa10.hidden && psa9.hidden).toBe(true);
    expect(col.none.hidden).toBe(false);
});

test('a locked row hides at its end like any other, and then the note says none is left', () => {
    const row = locked(iso(10 * minute));
    const col = column([head('PSA 10'), row]);
    const { api } = load(page([]));
    api.tick(page([col]), at);
    expect(row.hidden).toBe(false);
    expect(col.none.hidden).toBe(true);
    api.tick(page([col]), at + 10 * minute);
    expect(row.hidden).toBe(true);
    expect(col.none.hidden).toBe(false);
});

test('an end the page cannot read keeps what the server wrote', () => {
    const row = lot('not a time');
    const col = column([head('PSA 10'), row]);
    const { api } = load(page([]));
    api.tick(page([col]), at);
    expect(row.hidden).toBe(false);
    expect(row.time.textContent).toBe('ends not a time');
});

test('a reader clock 10 minutes fast does not hide a lot ending in 5 minutes', () => {
    const row = lot(iso(5 * minute));
    const doc = page([column([head('PSA 10'), row])]);
    const { timers } = load(doc, { clock: at + 10 * minute });
    expect(row.hidden).toBe(false);
    expect(row.time.textContent).toBe('ends in 5m');
    // Four minutes on by the reader's own clock
    withClock(at + 14 * minute, () => timers[0].fn());
    expect(row.hidden).toBe(false);
    expect(row.time.textContent).toBe('ends in 1m');
    withClock(at + 15 * minute, () => timers[0].fn());
    expect(row.hidden).toBe(true);
});

test('a reader clock an hour slow still hides an ended lot', () => {
    const over = lot(iso(-minute)), open = lot(iso(30 * minute));
    const doc = page([column([head('PSA 10'), over, open])]);
    load(doc, { clock: at - hour });
    expect(over.hidden).toBe(true);
    expect(open.time.textContent).toBe('ends in 30m');
});

test('the gap is taken once; a page read again on a history step does not let an old drawn time hold a lot open', () => {
    const { api } = load(page([]));
    expect(api.offset(at, at + 10 * minute, false)).toBe(-10 * minute);
    expect(api.offset(at, at - hour, false)).toBe(hour);
    expect(api.offset(at, at + hour, true)).toBe(0);
    expect(api.offset(at, at - hour, true)).toBe(hour);
    expect(api.offset(NaN, at, false)).toBe(0);

    // Drawn an hour ago and read back from the cache with a right clock: the
    // lot that ended half an hour ago is hidden, not counted from the old time
    const over = lot(iso(30 * minute));
    const doc = page([column([head('PSA 10'), over], iso(0))]);
    load(doc, { clock: at + hour, navType: 'back_forward' });
    expect(over.hidden).toBe(true);
});

test('a page counts down now, twice a minute after, when shown again, and when put back from the back/forward cache', () => {
    const row = lot(iso(3 * hour));
    const doc = page([column([head('PSA 10'), row])]);
    const { timers, win } = load(doc);
    expect(row.time.textContent).toBe('ends in 3h 0m');
    expect(timers).toHaveLength(1);
    expect(timers[0].ms).toBe(30 * 1000);
    withClock(at + hour, () => timers[0].fn());
    expect(row.time.textContent).toBe('ends in 2h 0m');
    expect(doc.listeners.map((l) => l.type)).toEqual(['visibilitychange']);
    withClock(at + 2 * hour, () => doc.listeners[0].fn());
    expect(row.time.textContent).toBe('ends in 1h 0m');

    expect(win.listeners.map((l) => l.type)).toEqual(['pageshow']);
    withClock(at + 2 * hour + 30 * minute, () => win.listeners[0].fn({ persisted: false }));
    expect(row.time.textContent).toBe('ends in 1h 0m');
    withClock(at + 2 * hour + 30 * minute, () => win.listeners[0].fn({ persisted: true }));
    expect(row.time.textContent).toBe('ends in 30m');
});

test('a page without lots starts nothing', () => {
    const doc = page([]);
    const { timers, win } = load(doc);
    expect(timers).toHaveLength(0);
    expect(doc.listeners).toHaveLength(0);
    expect(win.listeners).toHaveLength(0);
});

// ebayCol is an eBay block drawn at now holding time elements, as the server writes them.
function ebayCol(times, now = iso(0)) {
    return {
        getAttribute: (k) => (k === 'data-now' ? now : null),
        querySelectorAll: (sel) => (sel === 'time[datetime]' ? times : []),
    };
}

// seenAt is a listing's time element, seen ms before the page was drawn.
const seenAt = (ms, said) => node([], { datetime: ms === null ? 'not a time' : iso(-ms) }, { textContent: said });

const ebayPage = (cols) => ({
    listeners: [],
    hidden: false,
    querySelectorAll: (sel) => (sel === '.ebay-col' ? cols : []),
    querySelector: (sel) => (sel === '.ebay-col' ? cols[0] || null : null),
    addEventListener(type, fn) { this.listeners.push({ type, fn }); },
});

test('an age reads in minutes, hours, then days, as the server writes it', () => {
    const { api } = load(page([]));
    expect(api.ago(0)).toBe('seen 1 min ago');
    expect(api.ago(-5 * minute)).toBe('seen 1 min ago');
    expect(api.ago(59 * minute + 59 * 1000)).toBe('seen 59 min ago');
    expect(api.ago(hour)).toBe('seen 1 h ago');
    expect(api.ago(3 * hour + 10 * minute)).toBe('seen 3 h ago');
    expect(api.ago(day - 1)).toBe('seen 23 h ago');
    expect(api.ago(2 * day + 5 * hour)).toBe('seen 2 d ago');
});

test('a page with eBay listings and no lots keeps their ages current by the server clock', () => {
    const recent = seenAt(20 * minute, 'seen 20 min ago'), old = seenAt(2 * day, 'seen 2 d ago'), odd = seenAt(null, 'seen 3 h ago');
    const doc = ebayPage([ebayCol([recent, old, odd])]);
    // The reader's clock an hour slow: the server's is what counts
    const { timers } = load(doc, { clock: at - hour });
    expect(recent.textContent).toBe('seen 20 min ago');
    expect(timers).toHaveLength(1);
    withClock(at - hour + 2 * hour, () => timers[0].fn());
    expect(recent.textContent).toBe('seen 2 h ago');
    expect(old.textContent).toBe('seen 2 d ago');
    expect(odd.textContent).toBe('seen 3 h ago');
});
