import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';

// The whole script over a stub deck of n cards 700 high, upright, its first
// picture loaded, recording every scrollTop the deck is given. Frames come
// 16 ms apart; timers wait until run() fires them.
const source = readFileSync(join(import.meta.dir, '..', 'js', 'search-cards.js'), 'utf8');
const W = 390, H = 700;

function target() {
    const on = {};
    return {
        addEventListener: (type, fn) => { (on[type] = on[type] || []).push(fn); },
        removeEventListener: (type, fn) => { on[type] = (on[type] || []).filter((f) => f !== fn); },
        fire: (type, e) => (on[type] || []).slice().forEach((fn) => fn(e)),
    };
}

function phone(n, stored = {}) {
    const stage = target(), page = target(), deck = target(), scrub = target(), win = target(), doc = target();
    const media = { matches: true, addEventListener() {} };
    const cards = Array.from({ length: n }, () => ({
        scrollLeft: W, clientWidth: W, scrollWidth: 3 * W, offsetHeight: H, parentNode: deck, style: {},
        classList: { contains: (c) => c === 'm-card' },
        querySelector: () => null,
        querySelectorAll: () => [],
        scrollTo(o) { this.scrollLeft = o.left; },
        getBoundingClientRect: () => ({ top: 0, bottom: H }),
    }));
    const hints = new Set();
    Object.assign(scrub, {
        style: { setProperty() {} },
        classList: { contains: (c) => hints.has(c), add: (c) => hints.add(c), remove: (c) => hints.delete(c) },
        querySelector: () => ({ style: { setProperty() {} }, setAttribute() {} }),
        getBoundingClientRect: () => ({ top: 100, height: n * 40 }),
    });
    Object.assign(page, { classList: { contains: () => false, toggle() {}, remove() {} }, querySelector: (s) => (s === '.m-scrub' ? scrub : null) });
    const tops = [];
    let top = 0;
    Object.assign(deck, {
        clientHeight: H, parentNode: stage, style: {}, closest: () => page, contains: () => true,
        querySelector: (s) => (s.endsWith('img') ? { complete: true } : cards[0]),
        querySelectorAll: () => cards,
    });
    Object.defineProperty(deck, 'scrollTop', { get: () => top, set: (v) => { top = v; tops.push(v); } });
    Object.assign(win, { innerWidth: W, innerHeight: H, scrollY: 0, matchMedia: (q) => (q.includes('portrait') ? media : { matches: false, addEventListener() {} }) });
    doc.querySelector = (s) => (s === '.m-layout-cards .m-results' ? deck : null);
    const storage = { getItem: (k) => (k in stored ? stored[k] : null), setItem: (k, v) => { stored[k] = String(v); }, removeItem: (k) => { delete stored[k]; } };
    const timers = [];
    let t = 0;
    win.BAN = {};
    new Function('window', 'document', 'history', 'requestAnimationFrame', 'setTimeout', 'clearTimeout', 'localStorage', 'BAN', source)(
        win, doc, { state: null, replaceState() {} }, (fn) => fn(t += 16), (fn) => timers.push(fn), () => {}, storage, { track() {} });
    function run() { timers.splice(0).forEach((fn) => fn()); }
    return { deck, stage, scrub, stored, tops, run, hinted: () => hints.has('m-scrub-hint') };
}

test('a first visit lifts the deck an eighth of a card and settles it back', () => {
    const p = phone(3);
    p.run();
    expect(Math.max(...p.tops)).toBeGreaterThanOrEqual(H / 8);
    expect(Math.max(...p.tops)).toBeLessThan(H / 7);
    expect(p.tops.at(-1)).toBe(0);
    expect(p.deck.style.scrollSnapType).toBe('');
    expect(p.hinted()).toBe(false);
    expect(p.stored.mtgban_cards_swipe_shown).toBe('1');
});

test('a device that has seen it, or one card, gets no lift', () => {
    const seen = phone(3, { mtgban_cards_swipe_shown: '1' });
    seen.run();
    expect(seen.tops).toEqual([]);
    const one = phone(1);
    one.run();
    expect(one.tops).toEqual([]);
});

test('a finger on the cards first cancels it and leaves it for next time', () => {
    const p = phone(3);
    p.stage.fire('touchstart', { touches: [{ clientX: 200, clientY: 400 }] });
    p.run();
    expect(p.tops).toEqual([]);
    expect(p.stored.mtgban_cards_swipe_shown).toBeUndefined();
});
