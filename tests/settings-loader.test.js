import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { readBase } from './base-template.js';

const utils = readFileSync(new URL('../js/utils.js', import.meta.url), 'utf8');
const source = readFileSync(new URL('../js/settings-loader.js', import.meta.url), 'utf8');
const t = (f) => readFileSync(new URL('../templates/' + f, import.meta.url), 'utf8');

// Runs the loader on a page already parsed, whose head records what is
// appended to it; linked names the sheets the page carries itself.
function page({ search = '', toast = false, activeTag = 'BODY', linked = [], lucide = {} } = {}) {
    const head = [];
    const listeners = {};
    const errors = [];
    const document = {
        currentScript: { src: 'http://localhost/js/settings-loader.js?hash=abc123' },
        activeElement: { tagName: activeTag },
        readyState: 'complete',
        head: { appendChild(el) { head.push(el); } },
        createElement(tag) { return { tagName: tag, remove() { head.splice(head.indexOf(this), 1); } }; },
        querySelector(sel) {
            const path = /href\^="([^"]+)"/.exec(sel)[1];
            return linked.includes(path) || head.some(el => el.rel === 'stylesheet' && el.href.startsWith(path)) ? {} : null;
        },
        getElementById: (id) => ({ id }),
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        removeEventListener(type, fn) { listeners[type] = (listeners[type] || []).filter(f => f !== fn); },
    };
    const sessionStorage = { getItem: (k) => (toast && k === 'settingsSavedToast' ? '1' : null) };
    const tracked = [];
    const window = { lucide, location: { search }, console: { error(m) { errors.push(m); } }, BAN: { track: (...a) => tracked.push(a) } };
    new Function('window', 'document', 'sessionStorage', utils + source)(window, document, sessionStorage);
    const press = (init) => {
        const e = Object.assign({ defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } }, init);
        (listeners.keydown || []).slice().forEach(fn => fn(e));
        return e;
    };
    const settle = () => new Promise(r => setTimeout(r, 0));
    const of = (tag, rel) => head.filter(el => el.tagName === tag && (!rel || el.rel === rel));
    return { window, head, listeners, errors, press, settle, of, tracked };
}

test('the gear links both sheets, then runs the scripts in order, then opens the tab asked for', async () => {
    const p = page();
    const stub = p.window.openSettings;
    stub('upload');

    expect(p.of('link', 'stylesheet').map(l => l.href)).toEqual([
        '/css/settings-modal.css?hash=abc123', '/css/editions-picker.css?hash=abc123',
    ]);
    expect(p.of('link', 'preload').map(l => l.href)).toEqual([
        '/js/editions-picker.js?hash=abc123', '/js/custom-editions.js?hash=abc123', '/js/offline/offline-images.js?hash=abc123', '/js/offline/offline-images-ui.js?hash=abc123',
        '/js/settings-shell.js?hash=abc123', '/js/settings-changes.js?hash=abc123', '/js/settings.js?hash=abc123',
    ]);
    // settings.js unhides the modal's shell as it runs, so no script before the sheets
    expect(p.of('script')).toHaveLength(0);

    p.of('link', 'stylesheet').forEach(l => l.onload());
    await p.settle();
    const scripts = p.of('script');
    expect(scripts.map(s => s.src)).toEqual([
        '/js/editions-picker.js?hash=abc123', '/js/custom-editions.js?hash=abc123', '/js/offline/offline-images.js?hash=abc123', '/js/offline/offline-images-ui.js?hash=abc123',
        '/js/settings-shell.js?hash=abc123', '/js/settings-changes.js?hash=abc123', '/js/settings.js?hash=abc123',
    ]);
    expect(scripts.every(s => s.async === false)).toBe(true);

    // settings.js takes window.openSettings over as it runs
    const opened = [];
    p.window.openSettings = (tab) => opened.push(tab);
    scripts.forEach(s => s.onload());
    await p.settle();
    expect(opened).toEqual(['upload']);
    // and the shortcut with it
    expect(p.listeners.keydown).toHaveLength(0);
    expect(p.errors).toEqual([]);
});

test('Ctrl+Comma opens outside a field and is left alone inside one', () => {
    const reading = page();
    expect(reading.press({ ctrlKey: true, key: ',' }).defaultPrevented).toBe(true);
    expect(reading.of('link', 'stylesheet')).toHaveLength(2);

    const typing = page({ activeTag: 'INPUT' });
    expect(typing.press({ metaKey: true, key: ',' }).defaultPrevented).toBe(false);
    expect(typing.head).toHaveLength(0);

    const other = page();
    expect(other.press({ ctrlKey: true, key: 'k' }).defaultPrevented).toBe(false);
    expect(other.head).toHaveLength(0);
});

test('a ?settings= link and the toast after a save load the modal at once, and nothing else does', () => {
    expect(page({ search: '?settings=1' }).of('link', 'stylesheet')).toHaveLength(2);
    expect(page({ search: '?q=bolt&settings=upload' }).of('link', 'stylesheet')).toHaveLength(2);
    expect(page({ toast: true }).of('link', 'stylesheet')).toHaveLength(2);
    expect(page({ search: '?q=bolt' }).head).toHaveLength(0);
});

test('a sheet the page already links is not linked again', () => {
    const p = page({ linked: ['/css/settings-modal.css'] });
    p.window.openSettings();
    expect(p.of('link', 'stylesheet').map(l => l.href)).toEqual(['/css/editions-picker.css?hash=abc123']);
});

test('a helper script that fails is reported, and settings.js opens without it', async () => {
    const p = page();
    p.window.openSettings();
    p.of('link', 'stylesheet').forEach(l => l.onload());
    await p.settle();
    const scripts = p.of('script');
    scripts[0].onerror();
    scripts.slice(1).forEach(s => s.onload());
    await p.settle();
    expect(p.errors).toEqual(['settings: /js/editions-picker.js did not load']);
    // settings.js ran and took the shortcut: running it again would double it
    expect(p.listeners.keydown).toHaveLength(0);
    p.window.openSettings();
    await p.settle();
    expect(p.of('script')).toHaveLength(7);
});

test('settings.js failing is reported and tried again on the next open', async () => {
    const p = page();
    p.window.openSettings();
    p.of('link', 'stylesheet').forEach(l => l.onload());
    await p.settle();
    p.of('script')[6].onerror();
    await p.settle();
    expect(p.errors).toEqual(['settings: /js/settings.js did not load']);
    expect(p.listeners.keydown).toHaveLength(1);
    // The sheets are in and stay; only the scripts are fetched again
    p.window.openSettings();
    expect(p.of('link', 'stylesheet')).toHaveLength(2);
    await p.settle();
    expect(p.of('script')).toHaveLength(14);
});

test('a sheet that fails to load is dropped and linked again on the next open', async () => {
    const p = page();
    p.window.openSettings();
    p.of('link', 'stylesheet')[0].onerror();
    p.of('link', 'stylesheet')[0].onload();
    await p.settle();
    expect(p.of('script')).toHaveLength(0);
    expect(p.errors).toEqual(['settings: /css/settings-modal.css did not load']);
    expect(p.of('link', 'stylesheet').map(l => l.href)).toEqual(['/css/editions-picker.css?hash=abc123']);
    p.window.openSettings();
    expect(p.of('link', 'stylesheet').map(l => l.href)).toEqual([
        '/css/editions-picker.css?hash=abc123', '/css/settings-modal.css?hash=abc123',
    ]);
});

test('a page that skips lucide gets it with the modal, and the modal painted', async () => {
    const p = page({ lucide: null });
    p.window.openSettings();
    const tags = p.of('script');
    expect(tags.map(s => s.src)).toEqual([expect.stringMatching(/^https:\/\/unpkg\.com\/lucide@/)]);
    const painted = [];
    p.window.lucide = { createIcons: (o) => painted.push(o.root.id) };
    tags[0].onload();
    await p.settle();
    expect(painted).toEqual(['settings-modal']);
    expect(p.errors).toEqual([]);
});

test('lucide failing leaves the modal opening, and is asked for again', async () => {
    const p = page({ lucide: null });
    p.window.openSettings();
    p.of('script')[0].onerror();
    p.of('link', 'stylesheet').forEach(l => l.onload());
    await p.settle();
    expect(p.errors).toEqual(['settings: lucide did not load']);
    expect(p.of('script')).toHaveLength(8);
    p.of('script')[7].onerror();
    await p.settle();
    p.window.openSettings();
    expect(p.of('script').filter(s => s.src.includes('/lucide@'))).toHaveLength(2);
});

test('the base hands the modal to the loader; the pages with the alert dialog keep its sheet', () => {
    const base = readBase('base.html');
    expect(base).toContain('/js/settings-loader.js');
    for (const gone of ['/js/settings.js', '/js/settings-shell.js', '/js/editions-picker.js', '/js/offline/offline-images',
        '/css/settings-modal.css', '/css/editions-picker.css']) {
        expect(base).not.toContain(gone);
    }
    for (const path of ['/css/settings-modal.css', '/css/editions-picker.css',
        '/js/editions-picker.js', '/js/custom-editions.js', '/js/offline/offline-images.js', '/js/offline/offline-images-ui.js',
        '/js/settings-shell.js', '/js/settings.js']) {
        expect(source).toContain("'" + path + "'");
    }
    // The alert dialog borrows the modal's sheet (css/alerts.css)
    for (const f of ['alerts.html', 'mobile/alerts.html', 'alerts_confirm.html']) {
        expect(t(f)).toContain('/css/settings-modal.css');
    }
    // The shell is hidden until settings.js, with its sheet in, shows it
    const shell = t('partials/settings-modal.html');
    expect(shell).toContain('id="settings-backdrop" hidden>');
    expect(shell).toContain('aria-labelledby="settings-modal-title" hidden>');
    expect(readFileSync(new URL('../js/settings.js', import.meta.url), 'utf8')).toContain('modalEl.hidden = false;');
});

test('Ctrl+Comma is counted by the loader until settings.js has the key', async () => {
    const p = page();
    const keys = () => p.tracked.filter(t => t[0] === 'ui.key');
    p.press({ ctrlKey: true, key: ',' });
    expect(keys()).toEqual([['ui.key', 'settings_hotkey']]);
    p.of('link', 'stylesheet').forEach(l => l.onload());
    await p.settle();
    p.of('script').forEach(s => s.onload());
    await p.settle();
    p.press({ ctrlKey: true, key: ',' }); // the loader's listener is gone
    expect(keys()).toHaveLength(1);
});

test('Ctrl+Comma in a field is not the settings hotkey', () => {
    const p = page({ activeTag: 'INPUT' });
    p.press({ ctrlKey: true, key: ',' });
    expect(p.tracked).toEqual([]);
});
