import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { readBase } from './base-template.js';

const utils = readFileSync(new URL('../js/utils.js', import.meta.url), 'utf8');
const source = readFileSync(new URL('../js/palette-loader.js', import.meta.url), 'utf8');

class KeyboardEvent {
    constructor(type, init) { this.type = type; Object.assign(this, init); this.defaultPrevented = false; }
    preventDefault() { this.defaultPrevented = true; }
}

// Runs the loader on a page whose head records what is appended to it, with
// the caret on activeTag. press() fires a keydown at the document's listeners.
// linked holds the hrefs of the stylesheets the page's own template links.
function page({ guide = false, activeTag = 'BODY', width = 1024, linked = [] } = {}) {
    const head = [];
    const listeners = {};
    const dispatched = [];
    const document = {
        currentScript: { src: 'http://localhost/js/palette-loader.js?hash=abc123' },
        activeElement: { tagName: activeTag, isContentEditable: false },
        head: { appendChild(el) { head.push(el); } },
        querySelector(sel) {
            const prefix = (/^link\[href\^="([^"]*)"\]$/.exec(sel) || [])[1];
            if (prefix === undefined) throw new Error('unexpected selector ' + sel);
            const hrefs = linked.concat(head.filter(el => el.tagName === 'link').map(el => el.href));
            return hrefs.some(h => h.startsWith(prefix)) ? {} : null;
        },
        createElement(tag) { return { tagName: tag, remove() { head.splice(head.indexOf(this), 1); } }; },
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        removeEventListener(type, fn) { listeners[type] = (listeners[type] || []).filter(f => f !== fn); },
        dispatchEvent(e) { dispatched.push(e); },
    };
    const window = { __BAN_PALETTE: { nav: [] }, innerWidth: width, console: { error() {} } };
    if (guide) window.__BAN_GUIDE = { sections: [] };
    new Function('window', 'document', 'KeyboardEvent', utils + source)(window, document, KeyboardEvent);
    const press = (init) => {
        const e = new KeyboardEvent('keydown', init);
        (listeners.keydown || []).slice().forEach(fn => fn(e));
        return e;
    };
    const settle = () => new Promise(r => setTimeout(r, 0));
    const of = (tag, rel) => head.filter(el => el.tagName === tag && (!rel || el.rel === rel));
    return { head, press, dispatched, settle, listeners, of };
}

test('Ctrl+K loads the stylesheet, then the scripts in order, then replays the key', async () => {
    const p = page();
    const e = p.press({ key: 'k', ctrlKey: true });
    expect(e.defaultPrevented).toBe(true);

    const [sheet] = p.of('link', 'stylesheet');
    expect(sheet.href).toBe('/css/command-palette.css?hash=abc123');
    expect(p.of('link', 'preload').map(l => l.href)).toEqual([
        '/js/palette-chips.js?hash=abc123', '/js/guide-data.js?hash=abc123', '/js/command-palette.js?hash=abc123',
    ]);
    // No script runs before the sheet is in: the palette paints its overlay as it loads
    expect(p.of('script')).toHaveLength(0);

    sheet.onload();
    await p.settle();
    const scripts = p.of('script');
    expect(scripts.map(s => s.src)).toEqual([
        '/js/palette-chips.js?hash=abc123', '/js/guide-data.js?hash=abc123', '/js/command-palette.js?hash=abc123',
    ]);
    expect(scripts.every(s => s.async === false)).toBe(true);
    expect(p.dispatched).toHaveLength(0);

    scripts.forEach(s => s.onload());
    await p.settle();
    expect(p.dispatched).toHaveLength(1);
    expect(p.dispatched[0]).toMatchObject({ type: 'keydown', key: 'k', ctrlKey: true, bubbles: true });
});

test('a Ctrl+K matched by keyCode alone replays as the k the palette looks for', async () => {
    const p = page();
    expect(p.press({ key: '\u043b', keyCode: 75, ctrlKey: true }).defaultPrevented).toBe(true);
    p.of('link', 'stylesheet')[0].onload();
    await p.settle();
    p.of('script').forEach(s => s.onload());
    await p.settle();
    expect(p.dispatched[0]).toMatchObject({ key: 'k', keyCode: 75, ctrlKey: true });
});

test('"/" loads the palette outside a field and is left alone inside one', () => {
    const typing = page({ activeTag: 'INPUT' });
    expect(typing.press({ key: '/' }).defaultPrevented).toBe(false);
    expect(typing.head).toHaveLength(0);

    const reading = page();
    expect(reading.press({ key: '/' }).defaultPrevented).toBe(true);
    expect(reading.of('link', 'stylesheet')).toHaveLength(1);
});

test('the guide page keeps its own copy of the guide data', async () => {
    const p = page({ guide: true });
    p.press({ key: 'k', metaKey: true });
    p.of('link', 'stylesheet')[0].onload();
    await p.settle();
    expect(p.of('script').map(s => s.src)).toEqual([
        '/js/palette-chips.js?hash=abc123', '/js/command-palette.js?hash=abc123',
    ]);
});

test('a second press while loading neither loads twice nor replays twice, nor reaches the browser', async () => {
    const p = page();
    p.press({ key: 'k', ctrlKey: true });
    expect(p.press({ key: 'k', ctrlKey: true }).defaultPrevented).toBe(true);
    expect(p.of('link', 'stylesheet')).toHaveLength(1);
    p.of('link', 'stylesheet')[0].onload();
    await p.settle();
    p.of('script').forEach(s => s.onload());
    await p.settle();
    expect(p.of('script')).toHaveLength(3);
    expect(p.dispatched).toHaveLength(1);
    expect(p.listeners.keydown).toHaveLength(0);
});

test('the palette script failing hands the shortcut back', async () => {
    const p = page();
    p.press({ key: 'k', ctrlKey: true });
    p.of('link', 'stylesheet')[0].onload();
    await p.settle();
    p.of('script')[2].onerror();
    await p.settle();
    expect(p.dispatched).toHaveLength(0);
    expect(p.listeners.keydown).toHaveLength(1);
    // The next press starts over, on the sheet already in
    const before = p.of('script').length;
    p.press({ key: 'k', ctrlKey: true });
    expect(p.of('link', 'stylesheet')).toHaveLength(1);
    await p.settle();
    expect(p.of('script')).toHaveLength(before + 3);
});

test('a helper script failing leaves the palette to run without it, once', async () => {
    const p = page();
    p.press({ key: 'k', ctrlKey: true });
    p.of('link', 'stylesheet')[0].onload();
    await p.settle();
    const scripts = p.of('script');
    scripts[1].onerror();
    scripts[0].onload();
    scripts[2].onload();
    await p.settle();
    expect(p.dispatched).toHaveLength(1);
    expect(p.listeners.keydown).toHaveLength(0);
});

test('a stylesheet that fails to load is dropped and linked again on the next press', async () => {
    const p = page();
    p.press({ key: 'k', ctrlKey: true });
    p.of('link', 'stylesheet')[0].onerror();
    await p.settle();
    expect(p.of('script')).toHaveLength(0);
    expect(p.of('link', 'stylesheet')).toHaveLength(0);
    expect(p.listeners.keydown).toHaveLength(1);
    p.press({ key: 'k', ctrlKey: true });
    expect(p.of('link', 'stylesheet').map(l => l.href)).toEqual(['/css/command-palette.css?hash=abc123']);
});

test('a page that links the stylesheet itself gets no second link', async () => {
    const p = page({ guide: true, linked: ['/css/command-palette.css?hash=abc123'] });
    p.press({ key: 'k', ctrlKey: true });
    expect(p.of('link', 'stylesheet')).toHaveLength(0);
    await p.settle();
    expect(p.of('script').map(s => s.src)).toEqual([
        '/js/palette-chips.js?hash=abc123', '/js/command-palette.js?hash=abc123',
    ]);
});

test('a window narrower than the palette allows leaves the keys alone', () => {
    const p = page({ width: 600 });
    expect(p.press({ key: 'k', ctrlKey: true }).defaultPrevented).toBe(false);
    expect(p.head).toHaveLength(0);
});

test('every base loads the providers for the search box and the loader, and nothing more of the palette', () => {
    for (const f of ['base.html', 'base-landing.html']) {
        const html = readBase(f);
        expect(html).toContain('/js/palette-providers.js');
        expect(html).toContain('/js/palette-loader.js');
        for (const gone of ['/js/command-palette.js', '/js/palette-chips.js', '/js/guide-data.js', '/css/command-palette.css']) {
            expect(html).not.toContain(gone);
        }
    }
    // The paths the loader fetches are the files the bases used to carry
    for (const path of ['/css/command-palette.css', '/js/palette-chips.js', '/js/guide-data.js', '/js/command-palette.js']) {
        expect(source).toContain("'" + path + "'");
    }
});
