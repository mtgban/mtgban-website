import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';

const source = readFileSync(join(import.meta.dir, '..', 'js', 'favorites.js'), 'utf8');

// loadFavorites runs favorites.js with one stored favorite and a stubbed
// fetch; answer(url) is the response. The toast's text is what the reader sees.
function loadFavorites(answer) {
    const calls = [];
    const toast = { textContent: '', classList: { add() {}, remove() {} } };
    const window = { addEventListener() {} };
    const clicks = [];
    const document = {
        readyState: 'loading',
        addEventListener(type, fn) { if (type === 'click') clicks.push(fn); },
        getElementById: (id) => (id === 'desktop-fav-toast' ? toast : null),
        querySelectorAll: () => [],
    };
    const store = [{ id: 'ban:1', t: 1, sellPrice: 2, buyPrice: 1 }];
    const ListStorage = { read: () => store, save() {}, isLive: () => true };
    const localStorage = { getItem: () => null, setItem() {} };
    const fetch = (url) => {
        calls.push(url);
        return Promise.resolve(answer(url));
    };
    new Function('window', 'document', 'ListStorage', 'localStorage', 'fetch', source)(
        window, document, ListStorage, localStorage, fetch);
    // click presses the button whose data-fav-action is action.
    const click = (action) => clicks.forEach((fn) => fn({ target: { closest: () => ({ dataset: { favAction: action } }) } }));
    return { window, toast, calls, click };
}

const settle = () => new Promise((r) => setTimeout(r, 0));

// /data/prices/ refuses with a status: the toast names it rather than saying
// the prices are up to date, and the button is not locked for an hour.
test('a refused manual refresh says why and can be tried again', async () => {
    for (const [status, want] of [[429, 'Too many requests'], [401, 'Signed out'], [503, 'Could not refresh']]) {
        const { toast, calls, click } = loadFavorites(() => ({ ok: false, status }));
        click('refresh');
        await settle();
        expect(toast.textContent).toContain(want);
        click('refresh');
        await settle();
        expect(calls.length).toBe(2);
    }
});

test('an answered manual refresh still reports its result, once an hour', async () => {
    const { toast, calls, click } = loadFavorites(() => ({ ok: true, json: () => Promise.resolve({}) }));
    click('refresh');
    await settle();
    expect(toast.textContent).toBe('Prices are up to date');
    click('refresh');
    await settle();
    expect(calls).toEqual(['/data/prices/ban%3A1']);
});
