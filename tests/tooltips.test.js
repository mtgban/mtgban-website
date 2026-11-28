import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';

const source = readFileSync(new URL('../js/tooltips.js', import.meta.url), 'utf8');

// Runs tooltips.js over a stand-in page: elements with attributes, a parent
// chain and a box, and a MutationObserver whose records arrive on flush(),
// the way the microtask after a script's change delivers them.
function loadPage() {
    const observers = [];
    const listeners = {};

    function record(target, attributeName) {
        for (const observer of observers) {
            if (observer.target === target && observer.filter.includes(attributeName)) {
                observer.queue.push({ target, attributeName });
            }
        }
    }

    class FakeMutationObserver {
        constructor(callback) {
            this.callback = callback;
            this.target = null;
            this.queue = [];
            observers.push(this);
        }
        observe(target, options) {
            this.target = target;
            this.filter = options.attributeFilter;
        }
        disconnect() {
            this.target = null;
            this.queue = [];
        }
        takeRecords() {
            const queue = this.queue;
            this.queue = [];
            return queue;
        }
    }

    function flush() {
        for (let delivered = true; delivered;) {
            delivered = false;
            for (const observer of observers) {
                const records = observer.takeRecords();
                if (records.length) {
                    delivered = true;
                    observer.callback(records, observer);
                }
            }
        }
    }

    class FakeElement {
        constructor(attrs = {}, parent = null, text = '') {
            this.attrs = { ...attrs };
            this.ownText = text;
            this.children = [];
            this.style = {};
            this.hidden = false;
            this.computed = { textOverflow: 'clip', overflowX: 'visible' };
            this.scrollWidth = 0;
            this.clientWidth = 0;
            this.rect = { left: 100, top: 100, width: 40, height: 20, right: 140, bottom: 120 };
            if (parent) {
                parent.appendChild(this);
            }
        }
        getAttribute(name) { return name in this.attrs ? this.attrs[name] : null; }
        hasAttribute(name) { return name in this.attrs; }
        setAttribute(name, value) {
            this.attrs[name] = String(value);
            record(this, name);
        }
        removeAttribute(name) {
            if (name in this.attrs) {
                delete this.attrs[name];
                record(this, name);
            }
        }
        appendChild(child) {
            child.parent = this;
            this.children.push(child);
        }
        get parentElement() { return this.parent || null; }
        contains(other) {
            for (let node = other; node; node = node.parent) {
                if (node === this) return true;
            }
            return false;
        }
        // Selector lists of tag, [name], [name="value"] and tag[name].
        closest(selector) {
            const parts = selector.split(',').map(part => part.trim().match(/^([a-z]*)(?:\[([\w-]+)(?:="([^"]*)")?\])?$/));
            for (let node = this; node; node = node.parent) {
                if (parts.some(([, tag, name, value]) =>
                    (!tag || (node.tagName || '').toLowerCase() === tag) &&
                    (!name || (node.hasAttribute(name) && (value === undefined || node.getAttribute(name) === value))))) {
                    return node;
                }
            }
            return null;
        }
        get textContent() { return this.ownText + this.children.map(child => child.textContent).join(''); }
        set textContent(value) {
            this.ownText = value;
            this.children = [];
        }
        // What is rendered: a display:none child is left out.
        get innerText() {
            return this.ownText + this.children.filter(child => !child.notRendered).map(child => child.innerText).join('');
        }
        getBoundingClientRect() { return this.rect; }
        // Ten pixels a letter up to the CSS max-width, in no more room than
        // its left leaves: a fixed box shrinks to fit.
        get offsetWidth() { return Math.min(this.textContent.length * 10, 320, 1000 - (parseFloat(this.style.left) || 0)); }
        get offsetHeight() { return 30; }
    }

    const on = (type, fn) => { (listeners[type] = listeners[type] || []).push(fn); };
    const body = new FakeElement();
    const document = {
        body,
        documentElement: { clientWidth: 1000 },
        createElement: tag => Object.assign(new FakeElement(), { tagName: tag.toUpperCase() }),
        createTextNode: text => ({ textContent: text }),
        addEventListener: on,
    };
    const tracked = [];
    const window = {
        BAN: { track: (...args) => tracked.push(args) },
        MutationObserver: FakeMutationObserver,
        getComputedStyle: el => el.computed,
        addEventListener: (type, fn) => on('window:' + type, fn),
    };
    const { banTooltipPlace } = new Function('document', 'window',
        source + '\nreturn { banTooltipPlace };')(document, window);

    function fire(type, event) {
        for (const fn of listeners[type] || []) fn(event);
        flush();
    }

    return {
        body,
        banTooltipPlace,
        flush,
        fire,
        tracked,
        el: (attrs, parent = body, text = '') => new FakeElement(attrs, parent, text),
        tag: (tagName, attrs, parent = body, text = '') => Object.assign(new FakeElement(attrs, parent, text), { tagName }),
        // A finger down and up on target, as the browser reports a tap.
        tap(target) {
            const pointerType = 'touch';
            fire('pointerover', { target, relatedTarget: null, pointerType });
            fire('pointerdown', { target, pointerType });
            fire('pointerup', { target, pointerType });
            fire('pointerout', { target, relatedTarget: null, pointerType });
        },
        // The pointer going from one element to the next, as the browser
        // reports it.
        move(from, to, pointerType = 'mouse') {
            fire('pointerout', { target: from, relatedTarget: to, pointerType });
            fire('pointerover', { target: to, relatedTarget: from, pointerType });
        },
        tip: () => body.children.find(child => child.id === 'ban-tooltip'),
        shown() {
            const tip = this.tip();
            return tip && !tip.hidden ? tip.textContent : null;
        },
    };
}

test('a title shows the moment the pointer is over it, and comes back when it leaves', () => {
    const page = loadPage();
    const button = page.el({ title: 'Sell now' }, page.body, 'Good');
    const inner = page.el({}, button);

    page.move(page.body, inner);
    expect(page.shown()).toBe('Sell now');
    // Aside, so the browser's own tooltip does not follow a second later.
    expect(button.getAttribute('title')).toBeNull();
    expect(button.getAttribute('data-ban-title')).toBe('Sell now');

    page.move(inner, page.body);
    expect(page.shown()).toBeNull();
    expect(button.getAttribute('title')).toBe('Sell now');
    expect(button.hasAttribute('data-ban-title')).toBe(false);
});

test('moving inside the element keeps its tooltip, and a titled child takes over', () => {
    const page = loadPage();
    const row = page.el({ title: 'Row' }, page.body, 'x');
    const plain = page.el({}, row, 'a');
    const titled = page.el({ title: 'Cell' }, row, 'b');

    page.move(page.body, plain);
    page.move(plain, row);
    expect(page.shown()).toBe('Row');
    expect(row.getAttribute('data-ban-title')).toBe('Row');

    page.move(row, titled);
    expect(page.shown()).toBe('Cell');
    // Aside too: with the cell's gone, the browser would show the row's.
    expect(row.getAttribute('title')).toBeNull();
    expect(row.getAttribute('data-ban-title')).toBe('Row');

    page.move(titled, plain);
    expect(page.shown()).toBe('Row');
    expect(titled.getAttribute('title')).toBe('Cell');
});

// The pill in a buylist row that carries its own title: the browser shows the
// nearest title left under the pointer, so every one around the pill goes
// aside while its tooltip is up, and all come back when the pointer leaves.
test('a titled element\'s tooltip sets aside the titles around it', () => {
    const page = loadPage();
    const list = page.el({ title: 'List' }, page.body, 'x');
    const row = page.el({ title: 'Ratio: 55%' }, list, 'Card Kingdom');
    const pill = page.el({ title: '90-day high' }, row, '90d high');

    page.move(page.body, pill);
    expect(page.shown()).toBe('90-day high');
    for (const el of [pill, row, list]) {
        expect(el.hasAttribute('title')).toBe(false);
    }

    page.move(pill, page.body);
    expect(pill.getAttribute('title')).toBe('90-day high');
    expect(row.getAttribute('title')).toBe('Ratio: 55%');
    expect(list.getAttribute('title')).toBe('List');
    for (const el of [pill, row, list]) {
        expect(el.hasAttribute('data-ban-title')).toBe(false);
    }
});

// An element the way CSS leaves one with an ellipsis: fits says whether its
// text has the room.
function ellipsized(page, parent, text, fits = false) {
    const el = page.el({}, parent, text);
    el.computed = { textOverflow: 'ellipsis', overflowX: 'hidden' };
    el.clientWidth = 100;
    el.scrollWidth = fits ? 100 : 180;
    return el;
}

test('text an ellipsis cuts short shows in full, and leaves no title behind', () => {
    const page = loadPage();
    const name = ellipsized(page, page.body, 'Asmoranomardicadaistinaculdacar');
    const link = page.el({}, name);

    page.move(page.body, link);
    expect(page.shown()).toBe('Asmoranomardicadaistinaculdacar');
    expect(name.hasAttribute('title')).toBe(false);
    expect(name.hasAttribute('data-ban-title')).toBe(false);
    // The page holds the words already, so the tooltip does not repeat them.
    expect(name.hasAttribute('aria-describedby')).toBe(false);

    page.move(link, name);
    expect(page.shown()).toBe('Asmoranomardicadaistinaculdacar');

    page.move(name, page.body);
    expect(page.shown()).toBeNull();
    expect(name.hasAttribute('title')).toBe(false);
    expect(name.hasAttribute('data-ban-title')).toBe(false);
});

test('text that fits, and overflow no ellipsis draws, show nothing', () => {
    const page = loadPage();
    const fits = ellipsized(page, page.body, 'Opt', true);
    const clipped = ellipsized(page, page.body, 'Clipped');
    clipped.computed = { textOverflow: 'clip', overflowX: 'hidden' };
    const spilling = ellipsized(page, page.body, 'Spilling');
    spilling.computed = { textOverflow: 'ellipsis', overflowX: 'visible' };

    for (const el of [fits, clipped, spilling]) {
        page.move(page.body, el);
        expect(page.shown()).toBeNull();
    }
});

test('a cut-off name folds the template\'s whitespace and shows what is rendered', () => {
    const page = loadPage();
    const store = ellipsized(page, page.body, '\n    Star City Games\n    ');
    page.el({}, store, '  US\n');
    page.el({}, store, 'hidden').notRendered = true;

    page.move(page.body, store);
    expect(page.shown()).toBe('Star City Games US');
});

test('a title wins over cut-off text, and the nearest of the two speaks', () => {
    const page = loadPage();
    const row = page.el({ title: 'Row' }, page.body, 'x');
    const titled = ellipsized(page, row, 'Long name');
    titled.setAttribute('title', 'Its title');
    const name = ellipsized(page, row, 'Long name');
    const badge = page.el({ title: 'Reserved List' }, name, 'RL');

    page.move(page.body, titled);
    expect(page.shown()).toBe('Its title');

    page.move(titled, name);
    expect(page.shown()).toBe('Long nameRL');
    // The row's title goes aside with it, and comes back.
    expect(row.hasAttribute('title')).toBe(false);

    page.move(name, badge);
    expect(page.shown()).toBe('Reserved List');

    page.move(badge, page.body);
    expect(row.getAttribute('title')).toBe('Row');
    expect(name.hasAttribute('data-ban-title')).toBe(false);
});

test('a title a script sets over cut-off text stays when the pointer leaves', () => {
    const page = loadPage();
    const name = ellipsized(page, page.body, 'Long name');

    page.move(page.body, name);
    name.setAttribute('title', 'Copied!');
    page.flush();
    expect(page.shown()).toBe('Copied!');

    page.move(name, page.body);
    expect(name.getAttribute('title')).toBe('Copied!');
});

test('touch and blank titles show nothing', () => {
    const page = loadPage();
    const button = page.el({ title: 'Sell now' });
    const blank = page.el({ title: '  ' });

    page.move(page.body, button, 'touch');
    expect(page.shown()).toBeNull();
    expect(button.getAttribute('title')).toBe('Sell now');

    page.move(button, blank);
    expect(page.shown()).toBeNull();
    expect(blank.getAttribute('title')).toBe('  ');
});

test('a title a script sets while the tooltip is up takes over, and stays', () => {
    const page = loadPage();
    const button = page.el({ title: 'Copy' }, page.body, 'x');
    page.move(page.body, button);

    button.setAttribute('title', 'Copied!');
    page.flush();
    expect(page.shown()).toBe('Copied!');

    page.move(button, page.body);
    expect(button.getAttribute('title')).toBe('Copied!');
});

test('a title a script empties while the tooltip is up hides it', () => {
    const page = loadPage();
    const button = page.el({ title: 'Pick a store and a printing first' }, page.body, 'Add');
    page.move(page.body, button);

    button.setAttribute('title', '');
    page.flush();
    expect(page.shown()).toBeNull();
});

test('a title a script removes along with its copy stays removed', () => {
    // What scope.js does when an ignored scope is typed away.
    const page = loadPage();
    const box = page.el({ title: 'Ignored' });
    page.move(page.body, box);

    box.removeAttribute('title');
    box.removeAttribute('data-ban-title');
    page.move(box, page.body);
    expect(box.hasAttribute('title')).toBe(false);
});

test('a click or Escape puts the tooltip away until the pointer comes back', () => {
    const page = loadPage();
    const button = page.el({ title: 'Sell now' }, page.body, 'x');
    page.move(page.body, button);

    page.fire('pointerdown', { target: button });
    expect(page.shown()).toBeNull();
    // Still aside, or the browser's own tooltip would take its place.
    expect(button.getAttribute('title')).toBeNull();

    page.move(button, page.body);
    page.move(page.body, button);
    expect(page.shown()).toBe('Sell now');

    page.fire('keydown', { key: 'Escape' });
    expect(page.shown()).toBeNull();
});

test('a tap shows the tooltip, and the next tap puts it away or moves it', () => {
    const page = loadPage();
    const pill = page.el({ title: '62% chance CK buys it again within a month' }, page.body, 'Paused 11d');
    const credit = page.el({ title: 'Credit: $ 6.50' }, page.body, '5.00');

    page.tap(pill);
    expect(page.shown()).toBe('62% chance CK buys it again within a month');
    expect(pill.getAttribute('title')).toBeNull();

    // The same element again closes it.
    page.tap(pill);
    expect(page.shown()).toBeNull();
    expect(pill.getAttribute('title')).toBe('62% chance CK buys it again within a month');

    page.tap(pill);
    page.tap(credit);
    expect(page.shown()).toBe('Credit: $ 6.50');
    expect(pill.getAttribute('title')).toBe('62% chance CK buys it again within a month');

    page.tap(page.body);
    expect(page.shown()).toBeNull();
    expect(credit.getAttribute('title')).toBe('Credit: $ 6.50');
    expect(page.tracked).toEqual([['ui.tooltip.tap'], ['ui.tooltip.tap'], ['ui.tooltip.tap']]);
});

test('a tap on a control is the control\'s, and one beside it shows the row\'s tooltip', () => {
    const page = loadPage();
    const row = page.el({ title: 'Ratio: 62.50%' });
    const store = page.tag('A', { href: 'https://example.com', 'data-track': 'ui.row.store' }, row, 'Card Kingdom');
    const price = page.el({}, row, '5.00');
    const edge = page.tag('BUTTON', { 'data-pane': 'buyers', title: 'Buyers' });
    const chevron = page.el({}, edge);
    const plain = page.tag('A', { title: 'Wait for CK' }, row, 'Card Kingdom');

    for (const target of [store, edge, chevron]) {
        page.tap(target);
        expect(page.shown()).toBeNull();
    }
    expect(row.getAttribute('title')).toBe('Ratio: 62.50%');

    page.tap(price);
    expect(page.shown()).toBe('Ratio: 62.50%');
    // A link with nowhere to go, a restricted store's name, is not a control.
    page.tap(plain);
    expect(page.shown()).toBe('Wait for CK');

    // A tracked mark that does nothing on a tap is not one either.
    const locked = page.el({ title: 'Increase your tier', 'data-track': 'ui.search.sort_locked' }, page.body, 'Velocity');
    page.tap(locked);
    expect(page.shown()).toBe('Increase your tier');

    // A summary's tap opens its details, its titled parts included.
    const summary = page.tag('SUMMARY', {});
    const rate = page.el({ title: 'Fast for a $10-30 card' }, summary, '1.2');
    page.tap(rate);
    expect(page.shown()).toBeNull();
    expect(rate.getAttribute('title')).toBe('Fast for a $10-30 card');
});

test('a touch that turns into a scroll or a swipe shows nothing', () => {
    const page = loadPage();
    const price = page.el({ title: 'Sell now' }, page.body, '5.00');
    page.fire('pointerdown', { target: price, pointerType: 'touch' });
    page.fire('pointercancel', { target: price, pointerType: 'touch' });
    expect(page.shown()).toBeNull();

    page.tap(price);
    page.fire('window:scroll', {});
    expect(page.shown()).toBeNull();
    expect(price.getAttribute('title')).toBe('Sell now');
});

test('scrolling hides the tooltip and gives the title back', () => {
    const page = loadPage();
    const button = page.el({ title: 'Sell now' }, page.body, 'x');
    page.move(page.body, button);

    page.fire('window:scroll', {});
    expect(page.shown()).toBeNull();
    expect(button.getAttribute('title')).toBe('Sell now');
});

test('an icon named only by its title keeps that name while the title is aside', () => {
    const page = loadPage();
    const icon = page.el({ title: 'Random card' });
    const named = page.el({ title: 'Toggle theme', 'aria-label': 'Theme' });
    const text = page.el({ title: "Card Kingdom's latest P90" }, page.body, 'Good');

    page.move(page.body, icon);
    expect(icon.getAttribute('aria-label')).toBe('Random card');

    page.move(icon, named);
    expect(icon.hasAttribute('aria-label')).toBe(false);
    expect(named.getAttribute('aria-label')).toBe('Theme');

    page.move(named, text);
    expect(named.getAttribute('aria-label')).toBe('Theme');
    expect(text.hasAttribute('aria-label')).toBe(false);
});

test('an element named some other way is described by the tooltip while the title is aside', () => {
    const page = loadPage();
    const text = page.el({ title: "Card Kingdom's latest P90" }, page.body, 'Good');
    const named = page.el({ title: 'Toggle theme', 'aria-label': 'Theme' });
    const own = page.el({ title: 'Sell now', 'aria-describedby': 'odds' }, page.body, 'Good');
    const icon = page.el({ title: 'Random card' });

    page.move(page.body, text);
    expect(text.getAttribute('aria-describedby')).toBe('ban-tooltip');
    expect(page.tip().getAttribute('role')).toBe('tooltip');

    page.move(text, named);
    expect(text.hasAttribute('aria-describedby')).toBe(false);
    expect(named.getAttribute('aria-describedby')).toBe('ban-tooltip');

    page.move(named, own);
    expect(named.hasAttribute('aria-describedby')).toBe(false);
    expect(own.getAttribute('aria-describedby')).toBe('odds');

    // An icon's title is its name, which aria-label already carries.
    page.move(own, icon);
    expect(own.getAttribute('aria-describedby')).toBe('odds');
    expect(icon.hasAttribute('aria-describedby')).toBe(false);
});

test('the tooltip sits centred above its element, below it near the top, and inside the viewport', () => {
    const { banTooltipPlace } = loadPage();
    const at = (left, top) => ({ left, top, width: 40, height: 20, right: left + 40, bottom: top + 20 });

    expect(banTooltipPlace(at(100, 100), 120, 30, 1000)).toEqual({ left: 60, top: 64, below: false });
    expect(banTooltipPlace(at(100, 20), 120, 30, 1000)).toEqual({ left: 60, top: 46, below: true });
    expect(banTooltipPlace(at(0, 100), 120, 30, 1000).left).toBe(8);
    expect(banTooltipPlace(at(960, 100), 120, 30, 1000).left).toBe(872);
});

test('a tooltip is measured with the whole viewport, not the room the last one left', () => {
    const page = loadPage();
    const edge = page.el({ title: 'Hi' }, page.body, 'x');
    edge.rect = { left: 960, top: 100, width: 20, height: 20, right: 980, bottom: 120 };
    const middle = page.el({ title: 'A title thirty-two letters long.' }, page.body, 'x');
    middle.rect = { left: 490, top: 100, width: 40, height: 20, right: 530, bottom: 120 };

    page.move(page.body, edge);
    expect(page.tip().style.left).toBe('960px');
    // 320 wide and centred on 510; measured where "Hi" sat, it would be 40.
    page.move(edge, middle);
    expect(page.tip().style.left).toBe('350px');
});

// A data-tip's **marks** come out bold, built as nodes, so markup in the text
// stays text; a title a script sets later replaces it.
test('a data-tip sets its marked parts in bold', () => {
    const page = loadPage();
    const price = page.el({
        title: 'Sell now: CK pays above its P90, <b>27%</b>',
        'data-tip': '**Sell now:** CK pays above its P90, **<b>27%</b>**',
    }, page.body, '$ 11.00');
    const bold = () => page.tip().children.filter(child => child.tagName === 'STRONG').map(child => child.textContent);

    page.move(page.body, price);
    expect(page.shown()).toBe('Sell now: CK pays above its P90, <b>27%</b>');
    expect(bold()).toEqual(['Sell now:', '<b>27%</b>']);

    price.setAttribute('title', 'Copied!');
    page.flush();
    expect(page.shown()).toBe('Copied!');
    expect(bold()).toEqual([]);
});

test('a data-tip draws its tables, numbers after a header, labels without one, and the footnote after them', () => {
    const page = loadPage();
    const price = page.el({
        title: 'Sell now: CK sells it.',
        'data-tip': '**Sell now**: CK sells it.\n|CK stock|8, it was 8 a week ago\n|# CK pays less | This card | Typical\n| In a week | **31%** | 24%\nMeasured on 12 nonfoils',
    }, page.body, '$ 11.00');
    const cells = row => row.children.map(cell => [cell.tagName, cell.className || '', cell.textContent]);

    page.move(page.body, price);
    const blocks = page.tip().children;
    expect(blocks.map(block => [block.tagName, block.className || ''])).toEqual([
        ['DIV', ''], ['TABLE', 'tip-table'], ['TABLE', 'tip-table'], ['DIV', 'tip-foot'],
    ]);
    expect(blocks[0].textContent).toBe('Sell now: CK sells it.');
    expect(cells(blocks[1].children[0])).toEqual([['TD', 'tip-label', 'CK stock'], ['TD', '', '8, it was 8 a week ago']]);
    expect(blocks[2].children.map(cells)).toEqual([
        [['TH', '', 'CK pays less'], ['TH', 'tip-num', 'This card'], ['TH', 'tip-num', 'Typical']],
        [['TD', '', 'In a week'], ['TD', 'tip-num', '31%'], ['TD', 'tip-num', '24%']],
    ]);
    expect(blocks[2].children[1].children[1].children[0].tagName).toBe('STRONG');
    expect(blocks[3].textContent).toBe('Measured on 12 nonfoils');
});

test('a data-tip labels every other column without a header, and a blank line ends a table', () => {
    const page = loadPage();
    const rate = page.el({
        title: 'copies: 458, days: 30/30',
        'data-tip': '|copies|458|days|30/30\n|orders|391\n\n|last sale|$36.66 LP',
    }, page.body, '15.3/day');
    const cells = row => row.children.map(cell => [cell.tagName, cell.className || '', cell.textContent]);

    page.move(page.body, rate);
    const blocks = page.tip().children;
    expect(blocks.map(block => [block.tagName, block.className || ''])).toEqual([
        ['TABLE', 'tip-table'], ['TABLE', 'tip-table'],
    ]);
    expect(blocks[0].children.map(cells)).toEqual([
        [['TD', 'tip-label', 'copies'], ['TD', '', '458'], ['TD', 'tip-label', 'days'], ['TD', '', '30/30']],
        [['TD', 'tip-label', 'orders'], ['TD', '', '391']],
    ]);
    expect(blocks[1].children.map(cells)).toEqual([[['TD', 'tip-label', 'last sale'], ['TD', '', '$36.66 LP']]]);
});
