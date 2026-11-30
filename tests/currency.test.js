import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';

const root = join(import.meta.dir, '..');
const source = readFileSync(join(root, 'js', 'currency.js'), 'utf8');

const RATES = { CAD: 1.25, EUR: 0.9, GBP: 0.8, JPY: 150 };

// load runs js/currency.js in a page with the given cookie, page global and
// localStorage, and returns its BanCurrency and the storage.
function load({ code = '', client, stored } = {}) {
    const store = new Map();
    if (stored) store.set('mtgban_currency_rates', JSON.stringify(stored));
    const localStorage = {
        getItem: (k) => (store.has(k) ? store.get(k) : null),
        setItem: (k, v) => store.set(k, String(v)),
    };
    const window = { BAN_CURRENCY: client };
    const getCookie = (name) => (name === 'DisplayCurrency' ? code : '');
    new Function('window', 'localStorage', 'getCookie', source)(window, localStorage, getCookie);
    return { api: window.BanCurrency, store };
}

test('an online page prices in the cookie currency and keeps the rates', () => {
    const { api, store } = load({ code: 'EUR', client: { rates: RATES, fetched: 1 } });
    expect(api.code()).toBe('EUR');
    expect(api.money(10)).toBe('€ 9.00');
    expect(api.cur()).toBe('€');
    expect(api.amt(12.5)).toBe('11.25');
    expect(JSON.parse(store.get('mtgban_currency_rates')).rates).toEqual(RATES);
});

// The offline shell is cached without cookies or rates on the page.
test('a page without rates reads the ones an online page kept', () => {
    const { api } = load({ code: 'GBP', stored: { rates: RATES, fetched: 1 } });
    expect(api.money(10)).toBe('£ 8.00');
});

// The server prints dollars until it has rates; so must the page's scripts.
test('an online page before the first fetch shows dollars, not stored rates', () => {
    const { api } = load({ code: 'GBP', client: null, stored: { rates: RATES, fetched: 1 } });
    expect(api.money(10)).toBe('$ 10.00');
});

test('yen prints no decimals and Canadian dollars their own sign', () => {
    expect(load({ code: 'JPY', client: { rates: RATES } }).api.money(13.17)).toBe('¥ 1976');
    expect(load({ code: 'cad', client: { rates: RATES } }).api.money(10)).toBe('C$ 12.50');
});

test('an unknown code, or one with no rate, shows dollars', () => {
    expect(load({ code: 'CHF', client: { rates: RATES } }).api.money(10)).toBe('$ 10.00');
    expect(load({ code: 'EUR' }).api.money(10)).toBe('$ 10.00');
    expect(load({ code: 'EUR', client: { rates: { EUR: 0 } } }).api.money(10)).toBe('$ 10.00');
    expect(load({ client: { rates: RATES } }).api.code()).toBe('USD');
});

test('an axis in another currency ticks at round amounts', () => {
    const { api } = load({ code: 'EUR', client: { rates: RATES } });
    // Chart.js placed six dollar ticks from 0 to 50.
    const axis = { min: 0, max: 50, ticks: [0, 10, 20, 30, 40, 50].map((value) => ({ value })) };
    api.axisTicks(axis);
    const shown = axis.ticks.map((t) => Math.round(t.value * 0.9 * 100) / 100);
    expect(shown).toEqual([0, 10, 20, 30, 40]);

    const usd = load({ client: { rates: RATES } }).api;
    const same = { min: 0, max: 50, ticks: [{ value: 0 }, { value: 50 }] };
    usd.axisTicks(same);
    expect(same.ticks).toEqual([{ value: 0 }, { value: 50 }]);
});

test('the offline renderers print the display currency', async () => {
    globalThis.self = globalThis.self || globalThis;
    await import('../js/offline/offline-render-shared.js');
    const S = globalThis.OfflineRenderShared;
    const dollars = globalThis.BanCurrency;
    try {
        globalThis.BanCurrency = load({ code: 'EUR', client: { rates: RATES } }).api;
        expect(S.cur() + ' ' + S.money(10)).toBe('€ 9.00');
    } finally {
        globalThis.BanCurrency = dollars;
    }
    expect(S.cur() + ' ' + S.money(10)).toBe('$ 10.00');
});

// internal/currency prints the server's prices; js/currency.js the browser's.
test('the currency table matches internal/currency', () => {
    const go = readFileSync(join(root, 'internal', 'currency', 'currency.go'), 'utf8');
    const goUnits = {};
    for (const m of go.matchAll(/^\t(\w{3}): \{"([^"]+)", (\d), [\d.]+, [\d.]+\},$/gm)) {
        goUnits[m[1]] = { symbol: m[2], decimals: Number(m[3]) };
    }
    const { api } = load();
    expect(Object.keys(goUnits).length).toBe(5);
    expect(api.units).toEqual(goUnits);
});
