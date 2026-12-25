import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';

const source = readFileSync(join(import.meta.dir, '..', 'js', 'cookies.js'), 'utf8');

function loadCookies({ cookie = '', pathname = '/' } = {}) {
    const writes = [];
    const document = {
        get cookie() { return cookie; },
        set cookie(value) { writes.push(value); },
    };
    const window = { location: { pathname } };
    const api = new Function('window', 'document', source +
        '; return { getCookie, setCookie, favoritesPriceQuery };')(window, document);
    return { api, writes };
}

test('shared search cookies remain root-scoped on sealed pages', () => {
    const { api, writes } = loadCookies({ pathname: '/sealed' });

    api.setCookie('SearchSellersList', 'value', 1000);

    expect(writes[0]).toContain('path=/;');
    expect(writes.slice(1).every(w => w.startsWith('SearchSellersList=;'))).toBe(true);
});

// /search prices the custom buylist from these, so a copy scoped to /upload
// is one it never receives.
test('custom buylist cookies are root-scoped and expire the upload copy', () => {
    const { api, writes } = loadCookies({ pathname: '/upload' });

    api.setCookie('UploadCustomRate', '0.8', 1000);

    expect(writes).toHaveLength(2);
    expect(writes[0]).toContain('UploadCustomRate=0.8;');
    expect(writes[0]).toContain('path=/;');
    expect(writes[1]).toStartWith('UploadCustomRate=;');
    expect(writes[1]).toContain('path=/upload;');
});

test('route-local cookies use the current route and expire the root copy', () => {
    const { api, writes } = loadCookies({ pathname: '/newspaper' });

    api.setCookie('NewspaperList', 'value', 1000);

    expect(writes).toHaveLength(2);
    expect(writes[0]).toContain('path=/newspaper');
    expect(writes[1]).toContain('path=/');
    expect(writes[1]).toContain('expires=');
});

test('route-local cookies use only the first path segment', () => {
    const { api, writes } = loadCookies({ pathname: '/sleepers/bulk' });

    api.setCookie('SleepersEditionList', 'value', 1000);

    expect(writes[0]).toContain('path=/sleepers');
});

// The settings modal opens every tab on every page, so a tab saved on
// /search writes its cookie where its own page reads it.
test('a cookie saved for another page goes to that page and expires the strays', () => {
    const { api, writes } = loadCookies({ pathname: '/search' });

    api.setCookie('ArbitVendorsList', 'CK,', 1000, '/arbit');

    expect(writes).toHaveLength(3);
    expect(writes[0]).toContain('ArbitVendorsList=CK,;');
    expect(writes[0]).toContain('path=/arbit;');
    expect(writes[1]).toStartWith('ArbitVendorsList=;');
    expect(writes[1]).toContain('path=/;');
    expect(writes[2]).toStartWith('ArbitVendorsList=;');
    expect(writes[2]).toContain('path=/search;');
});

test('a cookie saved on its own page expires only the root copy', () => {
    const { api, writes } = loadCookies({ pathname: '/arbit' });

    api.setCookie('ArbitVendorsList', 'CK,', 1000, '/arbit');

    expect(writes).toHaveLength(2);
    expect(writes[0]).toContain('path=/arbit;');
    expect(writes[1]).toContain('path=/;');
});

test('a root cookie stays at the root whatever page owns it', () => {
    const { api, writes } = loadCookies({ pathname: '/search' });

    api.setCookie('UploadCustomRate', '0.8', 1000, '/upload');

    expect(writes).toHaveLength(2);
    expect(writes[0]).toContain('path=/;');
    expect(writes[1]).toContain('path=/search;');
});

// The preferred stores, read for favorites' prices, ride /data/prices/ as ?seller= and
// ?vendor=, each only when picked.
test('favorites price query names only the picked stores', () => {
    for (const [cookie, want] of [
        ['', ''],
        ['SearchSellersPriority=TCGLow', '?seller=TCGLow'],
        ['SearchVendorsPriority=CK', '?vendor=CK'],
        ['SearchSellersPriority=TCG Low; SearchVendorsPriority=CK', '?seller=TCG%20Low&vendor=CK'],
    ]) {
        expect(loadCookies({ cookie }).api.favoritesPriceQuery()).toBe(want);
    }
});

test('a value with a bare "%" reads as stored, and the others still decode', () => {
    const { api } = loadCookies({ cookie: 'UploadCustomRate=80%; SearchSellersList=CK%2CSCG; SearchDefaultSort=alpha' });
    expect(api.getCookie('UploadCustomRate')).toBe('80%');
    expect(api.getCookie('SearchSellersList')).toBe('CK,SCG');
    expect(api.getCookie('SearchDefaultSort')).toBe('alpha');
    expect(api.getCookie('Missing')).toBe('');
});
