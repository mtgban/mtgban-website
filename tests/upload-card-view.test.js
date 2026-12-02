import { test, expect } from 'bun:test';
import { read } from './metrics-helpers.js';

// In the card view the name link is stretched over the image, so the link
// carries the tooltip naming the card: one on the image would never show.
// The page sends it unset, for upload-view.js to set on the cards alone.
test('an optimizer card is named by its link, not its covered image', () => {
    const html = read('templates/upload.html');
    const links = html.match(/<div class="opt-name-text"><a [^>]*>/g);
    expect(links.length).toBe(2);
    for (const link of links) {
        expect(link).toContain('data-card-title="{{$card.Name}} [{{$card.Title}}]"');
        expect(link).not.toMatch(/ title=/);
    }
    const art = html.match(/<div class="foil-wrap opt-art[^]*?<img [^>]*>/g);
    expect(art.length).toBe(2);
    for (const img of art) {
        expect(img).not.toMatch(/<img [^>]*title=/);
    }
});

// startView runs upload-view.js over the Results and one Optimizer store,
// with the Optimizer tab open when optOpen, and hands back the page.
function startView(saved, phone, optOpen = false, startAttr = null) {
    const classes = (set = new Set()) => ({
        toggle: (name, on) => { if (on) set.add(name); else set.delete(name); },
        contains: (name) => set.has(name),
    });
    const listeners = (node) => {
        node.clicks = [];
        node.addEventListener = (type, fn) => { if (type === 'click') node.clicks.push(fn); };
        return node;
    };
    const button = () => {
        const attrs = {};
        return listeners({ classList: classes(), attrs, setAttribute: (k, v) => { attrs[k] = v; } });
    };
    const link = { attrs: { 'data-card-title': 'Sol Ring [Commander]' } };
    link.getAttribute = (k) => link.attrs[k];
    link.setAttribute = (k, v) => { link.attrs[k] = v; };
    link.removeAttribute = (k) => { delete link.attrs[k]; };
    const store = { classList: classes(), querySelector: button, querySelectorAll: () => [link], link };
    const results = { classList: classes(), getAttribute: (k) => (k === 'data-start-view' ? startAttr : null) };
    const panel = listeners({
        classList: classes(new Set(optOpen ? ['active'] : [])),
        querySelectorAll: () => [store],
        querySelector: () => (store.classList.contains('opt-cards') ? null : store),
    });
    const all = button();
    const document = listeners({
        getElementById: (id) => ({ 'panel-results': results, 'panel-optimizer': panel })[id],
        querySelector: (sel) => (sel === '.res-view-btn' ? all : null),
    });
    const window = { matchMedia: (query) => ({ matches: query === '(max-width: 560px)' && phone }) };
    const stored = {};
    const localStorage = { getItem: () => saved, setItem: (k, v) => { stored[k] = v; } };
    new Function('document', 'window', 'localStorage', read('js/upload-view.js'))(document, window, localStorage);
    return { store, results, panel, all, document, stored };
}

test.each([
    [null, true, true],
    [null, false, false],
    ['rows', true, false],
    ['cards', true, true],
    ['cards', false, true],
])('saved %p on a phone %p opens the optimizer on cards: %p', (saved, phone, want) => {
    expect(startView(saved, phone).store.classList.contains('opt-cards')).toBe(want);
});

// The Results have rows made for a phone, so only a kept choice opens them
// on cards.
test.each([
    [null, true, false],
    [null, false, false],
    ['rows', false, false],
    ['cards', true, true],
    ['cards', false, true],
])('saved %p on a phone %p opens the results on cards: %p', (saved, phone, want) => {
    expect(startView(saved, phone).results.classList.contains('ures-cards')).toBe(want);
});

// A page that names its start view, a shared list's public page, opens
// the Results on it unless the reader kept a choice.
test.each([
    [null, true, true],
    [null, false, true],
    ['rows', false, false],
    ['cards', true, true],
])('saved %p on a phone %p opens a cards-start page on cards: %p', (saved, phone, want) => {
    expect(startView(saved, phone, false, 'cards').results.classList.contains('ures-cards')).toBe(want);
});

test('the toolbar button sets both tabs and keeps the choice', () => {
    const page = startView(null, false);
    expect(page.all.attrs['aria-pressed']).toBe('false');
    page.all.clicks.forEach((fn) => fn());
    expect(page.results.classList.contains('ures-cards')).toBe(true);
    expect(page.store.classList.contains('opt-cards')).toBe(true);
    expect(page.all.attrs['aria-pressed']).toBe('true');
    expect(page.stored.mtgban_upload_view).toBe('cards');
});

// One button serves both tabs: it reads, and is counted as, the open one.
test('the toolbar button follows the open tab', () => {
    const page = startView(null, true);
    expect(page.all.attrs['aria-pressed']).toBe('false');
    expect(page.all.attrs['data-track']).toBe('ui.upload.result');
    page.panel.classList.toggle('active', true);
    const tab = { closest: (sel) => (sel === '.res-tab' ? {} : null) };
    page.document.clicks.forEach((fn) => fn({ target: tab }));
    expect(page.all.attrs['aria-pressed']).toBe('true');
    expect(page.all.attrs['data-track']).toBe('ui.optimizer');
});

// A store's own button sets that store alone.
test('a store button leaves the results alone', () => {
    const page = startView(null, false, true);
    const btn = { closest: (sel) => (sel === '.opt-view-btn' ? btn : sel === '.opt-store' ? page.store : null) };
    page.panel.clicks.forEach((fn) => fn({ target: btn }));
    expect(page.store.classList.contains('opt-cards')).toBe(true);
    expect(page.results.classList.contains('ures-cards')).toBe(false);
    expect(page.all.attrs['aria-pressed']).toBe('true');
});

// Only a card names its printing on hover; a row has its Set column.
test('the name link carries its title on the cards alone', () => {
    const page = startView(null, false, true);
    expect(page.store.link.attrs.title).toBeUndefined();
    const btn = { closest: (sel) => (sel === '.opt-view-btn' ? btn : sel === '.opt-store' ? page.store : null) };
    page.panel.clicks.forEach((fn) => fn({ target: btn }));
    expect(page.store.link.attrs.title).toBe('Sol Ring [Commander]');
    page.store.link.attrs['data-ban-title'] = 'Sol Ring [Commander]';
    page.panel.clicks.forEach((fn) => fn({ target: btn }));
    expect(page.store.link.attrs.title).toBeUndefined();
    expect(page.store.link.attrs['data-ban-title']).toBeUndefined();
});
