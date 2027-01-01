import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';

const optimizer = 'var needsRebuild = () => false, cappedRows = () => [], loadListRows = () => [];\n' +
    readFileSync(new URL('../js/upload-optimizer.js', import.meta.url), 'utf8');
const exportsSource = readFileSync(new URL('../js/upload-exports.js', import.meta.url), 'utf8');

// An optimizer row as templates/upload.html draws it: its card, condition,
// the stores it can move to, when moved, the store it was moved to, and
// the price its line carries; it sits in Card Kingdom's section, 300px down
// the window, with no rows beside it until a test sets them.
const CK = { id: 'opt-CK' };

function row(id, cond, move, moved, price) {
    const attrs = moved ? { 'data-opt-moved': moved } : {};
    const dataset = {
        optId: id, optCond: cond, move,
        get optMoved() { return attrs['data-opt-moved']; },
        get optExcluded() { return attrs['data-opt-excluded']; },
    };
    if (price !== undefined) dataset.sharePrice = price;
    const classes = new Set();
    return {
        dataset,
        section: CK,
        top: 300,
        nextElementSibling: null,
        previousElementSibling: null,
        closest(sel) { return sel === '.opt-store' ? this.section : null; },
        getBoundingClientRect() { return { top: this.top }; },
        classList: { add: (c) => classes.add(c), contains: (c) => classes.has(c) },
        hasAttribute: (name) => name in attrs,
        setAttribute: (name, value) => { attrs[name] = value; },
        removeAttribute: (name) => { delete attrs[name]; },
    };
}

function element(tag) {
    return {
        tag, className: '', dataset: {}, children: [], text: '',
        set textContent(v) { this.text = v; this.children = []; },
        appendChild(child) { this.children.push(child); return child; },
    };
}

function fakeDocument(rows, mode, sections = [CK]) {
    return {
        querySelectorAll: (sel) => ({
            '.opt-store tr[data-opt-moved]': rows.filter((r) => r.hasAttribute('data-opt-moved')),
            '.opt-store tr[data-opt-excluded]': rows.filter((r) => r.hasAttribute('data-opt-excluded')),
            '.opt-store tr[data-opt-id]': rows,
            '.opt-store': sections,
        })[sel] || [],
        getElementById: (id) => (id === 'res_mode' ? { value: mode } : sections.find((x) => x.id === id) || null),
        createElement: element,
        createTextNode: (text) => ({ text }),
        addEventListener() {},
    };
}

function loadOptimizer(rows, mode = 'true', sections) {
    const calls = { track: [], stored: {}, reprocessed: 0, scrolled: [] };
    const window = {
        BAN: { track: (name, value) => calls.track.push(name + ':' + value) }, BAN_OPT_STORE_NAMES: { SCG: 'Star City Games' },
        scrollBy: (x, y) => calls.scrolled.push(y),
    };
    const sessionStorage = { setItem: (k, v) => { calls.stored[k] = v; } };
    const fns = new Function('window', 'document', 'wireLoadLists', 'sessionStorage', 'reprocessUploadResults',
        optimizer + '\nreturn {moveOptRow, excludeOptRow, fillMoveMenu, landOptMove};')(
        window, fakeDocument(rows, mode, sections), () => {}, sessionStorage, () => { calls.reprocessed++; });
    window.reprocessUploadResults = true;
    return { ...fns, calls, window };
}

function packOptMoves(rows, mode) {
    const window = {};
    return new Function('window', 'document', exportsSource + '\nreturn packOptMoves;')(window, fakeDocument(rows, mode))();
}

test('the moves go with the mode they were made in, one line a card', () => {
    const rows = [row('a', 'NM', '', 'SCG'), row('a', 'NM', '', 'SCG'), row('b', '', '', 'CK'), row('c', 'NM', '', undefined)];
    expect(packOptMoves(rows, 'true')).toBe('buylist\na\tNM\tSCG\nb\t\tCK');
    expect(packOptMoves(rows, 'false')).toBe('retail\na\tNM\tSCG\nb\t\tCK');
    expect(packOptMoves([row('c', 'NM', '', undefined)], 'true')).toBe('');
});

test('the stores a line is kept from go with the moves, "!" before each, once a line', () => {
    const kept = (r, stores) => { r.setAttribute('data-opt-excluded', stores); return r; };
    const rows = [row('a', 'NM', '', 'CK', '10'), kept(row('a', 'NM', '', undefined, '4'), 'ABU,CK'), kept(row('a', 'NM', '', undefined, '4'), 'ABU,CK')];
    expect(packOptMoves(rows, 'true')).toBe('buylist\na\tNM\tCK\t10\na\tNM\t!ABU\t4\na\tNM\t!CK\t4');
});

test('a card\'s lines at two prices move apart, each naming its price', () => {
    const rows = [row('a', 'NM', '', 'SCG', '4'), row('a', 'NM', '', 'CK', '10m'), row('a', 'NM', '', 'SCG', '4')];
    expect(packOptMoves(rows, 'true')).toBe('buylist\na\tNM\tSCG\t4\na\tNM\tCK\t10m');
});

test('a move on one of a card\'s price lines leaves the other line\'s move', () => {
    const ten = row('a', 'NM', '', 'CK', '10');
    const four = row('a', 'NM', 'SCG:4.00', 'CK', '4');
    const { moveOptRow } = loadOptimizer([ten, four]);

    moveOptRow(four, 'SCG');
    expect(four.dataset.optMoved).toBe('SCG');
    expect(ten.dataset.optMoved).toBe('CK');
});

test('a move marks the row alone for its card and prices the list again on the card', () => {
    const elsewhere = row('a', 'NM', '', 'CK');
    const other = row('b', 'NM', '', 'CK');
    const picked = row('a', 'NM', 'SCG:4.00');
    picked.previousElementSibling = other;
    other.top = 260;
    const { moveOptRow, calls } = loadOptimizer([elsewhere, other, picked]);

    moveOptRow(picked, 'SCG');
    expect(picked.dataset.optMoved).toBe('SCG');
    expect(elsewhere.hasAttribute('data-opt-moved')).toBe(false);
    expect(other.dataset.optMoved).toBe('CK');
    expect(calls.track).toEqual(['ui.optimizer:row_move']);
    // The last row's neighbour is the one before, which stays at its height
    expect(JSON.parse(calls.stored.uploadOptFocus)).toEqual({ card: 'a\tNM', near: 'b\tNM\tCK', section: 'opt-CK', after: '', before: '', top: 260 });
    expect(calls.stored.uploadResView).toBe('optimizer');
    expect(calls.reprocessed).toBe(1);

    // A row after it takes its place, at the moved row's height
    picked.nextElementSibling = elsewhere;
    moveOptRow(picked, '');
    expect(picked.hasAttribute('data-opt-moved')).toBe(false);
    expect(calls.track).toEqual(['ui.optimizer:row_move', 'ui.optimizer:row_unmove']);
    expect(JSON.parse(calls.stored.uploadOptFocus)).toMatchObject({ near: 'a\tNM\tCK', top: 300 });
});

// After the move the page lands back in the section the card left: the row
// beside it where it is to be, else that section's top, else, with the
// section gone, the next one's top or the bottom of the one before. Only the
// moved line is marked where it went, not the card's line at another price.
test('a move lands back where the card left, not where it went', () => {
    const scrolled = [];
    const section = (id) => ({ id, scrollIntoView: (o) => scrolled.push(id + ':' + o.block) });
    const next = row('b', 'NM', '');
    next.top = 900;
    const moved = row('a', 'NM', '', undefined, '4');
    moved.section = { id: 'opt-SCG' };
    const stayed = row('a', 'NM', '', undefined, '10');

    const land = (rows, sections, focus) => {
        const { landOptMove, calls } = loadOptimizer(rows, 'true', sections);
        landOptMove({ card: 'a\tNM\t4', section: 'opt-CK', after: 'opt-SCG', before: 'opt-ABU', top: 300, ...focus });
        return calls.scrolled.concat(scrolled.splice(0));
    };
    expect(land([next, stayed, moved], [section('opt-CK'), section('opt-SCG')], { near: 'b\tNM\tCK' })).toEqual([600]);
    expect(moved.classList.contains('opt-move-landed')).toBe(true);
    expect(stayed.classList.contains('opt-move-landed')).toBe(false);
    expect(next.classList.contains('opt-move-landed')).toBe(false);
    expect(land([moved], [section('opt-CK'), section('opt-SCG')], { near: 'b\tNM\tCK' })).toEqual(['opt-CK:start']);
    expect(land([moved], [section('opt-SCG')], { near: '' })).toEqual(['opt-SCG:start']);
    expect(land([moved], [section('opt-ABU')], { near: '', after: '' })).toEqual(['opt-ABU:end']);
});

test('the menu lists the row\'s stores by name with their offer, and a way back once moved', () => {
    const { fillMoveMenu } = loadOptimizer([], 'false');
    const menu = element('div');
    const items = (r) => {
        fillMoveMenu(menu, r);
        return menu.children.slice(1).map((b) => [b.children[0].text, b.children[1] ? b.children[1].text : '', b.dataset.store]);
    };
    expect(items(row('a', 'NM', 'SCG:4.00,ABU:3.50'))).toEqual([
        ['Star City Games', '$ 4.00', 'SCG'],
        ['ABU', '$ 3.50', 'ABU'],
    ]);
    expect(menu.children[0].text).toBe('Move to');
    expect(items(row('a', 'NM', '', 'CK'))).toEqual([['Let the optimizer place it', '', '']]);
});

test('a move is kept by the backpack the list was sent from, the row\'s grade or every one', () => {
    const graded = row('a', 'SP', 'SCG:4.00');
    const ungraded = row('b', '', 'SCG:4.00');
    const { moveOptRow, window } = loadOptimizer([graded, ungraded], 'false');
    const pins = [];
    window.Backpack = { pin: (...a) => pins.push(a) };
    moveOptRow(graded, 'SCG');
    moveOptRow(ungraded, 'SCG');
    moveOptRow(graded, '');
    expect(pins).toEqual([['a', 'SP', 'retail', 'SCG'], ['b', '', 'retail', 'SCG'], ['a', 'SP', 'retail', '']]);
});

test('the way back shows for a store the backpack keeps that the page does not show', () => {
    const { fillMoveMenu, window } = loadOptimizer([], 'true');
    window.Backpack = { pinned: (id, cond, mode) => (id === 'a' && cond === 'NM' && mode === 'buylist' ? 'ABU' : '') };
    const menu = element('div');
    const labels = (r) => {
        fillMoveMenu(menu, r);
        return menu.children.slice(1).map((b) => b.children[0].text);
    };
    expect(labels(row('a', 'NM', 'SCG:4.00'))).toEqual(['Star City Games', 'Not bought', 'Let the optimizer place it']);
    expect(labels(row('b', 'NM', 'SCG:4.00'))).toEqual(['Star City Games', 'Not bought']);
});

test('on a buylist the menu leads to Not bought, and out of it once there', () => {
    const { fillMoveMenu } = loadOptimizer([]);
    const menu = element('div');
    const items = (r) => {
        fillMoveMenu(menu, r);
        return menu.children.slice(1).map((b) => [b.children[0].text, b.dataset.store]);
    };
    expect(items(row('a', 'NM', 'SCG:4.00'))).toEqual([
        ['Star City Games', 'SCG'],
        ['Not bought', '-'],
    ]);
    expect(items(row('a', 'NM', 'SCG:4.00', 'CK'))).toEqual([
        ['Star City Games', 'SCG'],
        ['Not bought', '-'],
        ['Let the optimizer place it', ''],
    ]);
    expect(items(row('a', 'NM', 'SCG:4.00', '-'))).toEqual([
        ['Star City Games', 'SCG'],
        ['Let the optimizer place it', ''],
    ]);
});

test('the other backpacks follow the stores apart, or stand alone', () => {
    const { fillMoveMenu, window } = loadOptimizer([]);
    window.rowPackMoves = (r) => (r.dataset.optId === 'a' ? [{ pack: 2, name: 'Trades' }, { pack: 3, name: 'Backpack 3' }] : []);
    const menu = element('div');
    const items = (r) => {
        fillMoveMenu(menu, r);
        return menu.children.map((b) => b.className ? [b.className, b.text] : [b.children[0].text, b.dataset.pack || '']);
    };
    expect(items(row('a', 'NM', 'SCG:4.00'))).toEqual([
        ['opt-move-title', 'Move to'],
        ['Star City Games', ''],
        ['Not bought', ''],
        ['opt-move-title opt-move-group', 'Move to backpack'],
        ['Trades', '2'],
        ['Backpack 3', '3'],
    ]);
    // A Not bought row with no store to go to has the backpacks alone
    fillMoveMenu(menu, row('a', 'NM', ''), true);
    expect(menu.children.map((b) => b.className || b.children[0].text)).toEqual(['opt-move-title', 'Trades', 'Backpack 3']);
    expect(menu.children[0].text).toBe('Move to backpack');
    expect(items(row('b', 'NM', 'SCG:4.00'))).toEqual([
        ['opt-move-title', 'Move to'],
        ['Star City Games', ''],
        ['Not bought', ''],
    ]);
    // With the card gone from the backpack since the row was drawn, a row
    // with no store has nothing to list, and says so
    expect(fillMoveMenu(menu, row('b', 'NM', ''), true)).toBe(false);
    expect(menu.children).toEqual([]);
    expect(fillMoveMenu(menu, row('a', 'NM', ''), true)).toBe(true);
});

test('a move to Not bought goes with the others', () => {
    const picked = row('a', 'NM', 'SCG:4.00');
    const { moveOptRow, calls } = loadOptimizer([picked]);
    moveOptRow(picked, '-');
    expect(picked.dataset.optMoved).toBe('-');
    expect(calls.track).toEqual(['ui.optimizer:row_move']);
    expect(packOptMoves([picked], 'true')).toBe('buylist\na\tNM\t-');
});

// inStore puts a row in a store's own section, where it can be excluded
// from that store, rather than in Not bought or Filtered out.
function inStore(r) {
    r.closest = (sel) => (sel === '.opt-store' || sel === '.opt-store:not(.opt-leftovers)' ? r.section : null);
    return r;
}

test('in a store\'s section the menu offers to keep the card out of that store, and a way back', () => {
    const { fillMoveMenu, window } = loadOptimizer([], 'false');
    window.BAN_OPT_STORE_NAMES.CK = 'Card Kingdom';
    const menu = element('div');
    const items = (r, packOnly) => {
        fillMoveMenu(menu, r, packOnly);
        return menu.children.slice(1).map((b) => [b.children[0].text, b.dataset.store, b.dataset.exclude || '']);
    };
    expect(items(inStore(row('a', 'NM', 'SCG:4.00')))).toEqual([
        ['Star City Games', 'SCG', ''],
        ['Exclude from Card Kingdom', '', 'CK'],
    ]);
    const excluded = inStore(row('a', 'NM', 'SCG:4.00'));
    excluded.setAttribute('data-opt-excluded', 'ABU');
    expect(items(excluded).map((i) => i[0])).toEqual(['Star City Games', 'Exclude from Card Kingdom', 'Let the optimizer place it']);
    // Not bought and Filtered out are no store's
    expect(items(row('a', 'NM', 'SCG:4.00')).map((i) => i[0])).toEqual(['Star City Games']);
    // Retail has no Not bought: a row with no other store to go to keeps this one
    expect(items(inStore(row('a', 'NM', ''))).map((i) => i[0])).toEqual([]);
    const lastStore = inStore(row('a', 'NM', 'SCG:4.00'));
    lastStore.setAttribute('data-opt-excluded', 'SCG');
    expect(items(lastStore).map((i) => i[0])).toEqual(['Star City Games', 'Let the optimizer place it']);
});

test('a buylist row can be excluded from its last store, into Not bought', () => {
    const { fillMoveMenu, window } = loadOptimizer([], 'true');
    window.BAN_OPT_STORE_NAMES.CK = 'Card Kingdom';
    const menu = element('div');
    fillMoveMenu(menu, inStore(row('a', 'NM', '')), false);
    expect(menu.children.slice(1).map((b) => b.children[0].text)).toEqual(['Not bought', 'Exclude from Card Kingdom']);
});

test('an exclusion marks every row of the line, lifts a move there, and prices the list again', () => {
    const picked = inStore(row('a', 'NM', 'SCG:4.00', 'CK', '4'));
    const twin = row('a', 'NM', '', 'CK', '4');
    const other = row('a', 'NM', '', 'CK', '10');
    const { excludeOptRow, moveOptRow, calls, window } = loadOptimizer([picked, twin, other], 'true');
    const kept = [];
    window.Backpack = { exclude: (...a) => kept.push(a), pin() {} };

    picked.setAttribute('data-opt-excluded', 'ABU');
    excludeOptRow(picked, 'CK');
    expect([picked.dataset.optExcluded, twin.dataset.optExcluded, other.dataset.optExcluded]).toEqual(['ABU,CK', 'ABU,CK', undefined]);
    expect([picked.hasAttribute('data-opt-moved'), other.dataset.optMoved]).toEqual([false, 'CK']);
    expect(kept).toEqual([['a', 'NM', 'buylist', 'CK']]);
    expect(calls.track).toEqual(['ui.optimizer:row_exclude']);
    expect(calls.reprocessed).toBe(1);

    // A move to an excluded store lifts that one; the way back lifts them all
    moveOptRow(picked, 'ABU');
    expect([picked.dataset.optMoved, picked.dataset.optExcluded, twin.dataset.optExcluded]).toEqual(['ABU', 'CK', 'CK']);
    moveOptRow(picked, '');
    expect([picked.hasAttribute('data-opt-excluded'), twin.hasAttribute('data-opt-excluded')]).toEqual([false, false]);
});

test('an added store takes its place by name, and a dragged order stays', () => {
    const source = optimizer.match(/function addByName\([\s\S]*?\n}/)[0];
    const window = { BAN_OPT_STORE_NAMES: { CK: 'Card Kingdom', MP: 'Mana Pool', MS: 'MTGSeattle', SCG: 'Star City Games' } };
    const addByName = new Function('window', source + '\nreturn addByName;')(window);
    const added = (list, key) => { addByName(list, key); return list; };
    expect(added(['MS', 'SCG'], 'CK')).toEqual(['CK', 'MS', 'SCG']);
    expect(added(['CK', 'MS'], 'MP')).toEqual(['CK', 'MP', 'MS']);
    expect(added(['CK', 'MS'], 'SCG')).toEqual(['CK', 'MS', 'SCG']);
    expect(added([], 'CK')).toEqual(['CK']);
    expect(added(['SCG', 'CK', 'MS'], 'MP')).toEqual(['SCG', 'CK', 'MP', 'MS']);
    expect(added(['CK', 'SCG', 'MP'], 'MS')).toEqual(['CK', 'SCG', 'MP', 'MS']);
    expect(added(['SCG', 'MS', 'MP'], 'CK')).toEqual(['SCG', 'MS', 'CK', 'MP']);
});

// placeMenu opens a backpack Move to menu from a button at rect in a window
// of w by h, answering the menu and the document's scroll listener.
function placeMenu(w, h, rect) {
    const listeners = {};
    const document = {
        addEventListener: (type, fn) => { (listeners[type] = listeners[type] || []).push(fn); },
        querySelector: () => ({ getBoundingClientRect: () => rect }),
        querySelectorAll: (sel) => (sel === '.opt-move-menu:popover-open' && menu.open ? [menu] : []),
    };
    const classes = ['opt-move-menu', 'pack-move-menu'];
    const menu = {
        id: 'm', style: {}, open: true,
        classList: { contains: (c) => classes.includes(c) },
        closest: (sel) => (sel === '.opt-move-menu' ? menu : null),
        hidePopover() { this.open = false; },
    };
    new Function('window', 'document', 'wireLoadLists', optimizer)({ innerWidth: w, innerHeight: h }, document, () => {});
    const toggle = (newState) => listeners.beforetoggle.forEach((fn) => fn({ target: menu, newState, preventDefault() {} }));
    toggle('open');
    return { menu, toggle, scroll: (target) => listeners.scroll.forEach((fn) => fn({ target })) };
}

// The menu is held to the room on the side it opens to, less the 8px margin
// and its own padding and border
test('the menu is held to the room the side it opens to leaves', () => {
    for (const [name, w, h, rect, want] of [
        ['beside, up high', 1200, 800, { left: 100, right: 130, top: 200, bottom: 230 }, { top: '200px', maxHeight: '582px' }],
        ['beside, low down', 1200, 800, { left: 100, right: 130, top: 600, bottom: 630 }, { bottom: '170px', maxHeight: '612px' }],
        ['under, on a phone', 375, 700, { left: 150, right: 180, top: 100, bottom: 130 }, { top: '134px', maxHeight: '548px' }],
        ['over, on a phone', 375, 700, { left: 150, right: 180, top: 500, bottom: 530 }, { bottom: '204px', maxHeight: '478px' }],
    ]) {
        const { menu } = placeMenu(w, h, rect);
        for (const [key, value] of Object.entries(want)) {
            expect([name, key, menu.style[key]]).toEqual([name, key, value]);
        }
    }
});

test('scrolling the menu keeps it open, scrolling the page closes it, and it opens again at its top', () => {
    const { menu, toggle, scroll } = placeMenu(1200, 800, { left: 100, right: 130, top: 200, bottom: 230 });
    menu.scrollTop = 200;
    scroll(menu);
    expect(menu.open).toBe(true);
    scroll({});
    expect(menu.open).toBe(false);
    toggle('closed');
    expect(menu.scrollTop).toBe(0);
});
