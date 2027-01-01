import { test, expect, describe } from 'bun:test';
import { readFileSync } from 'fs';

const source = readFileSync(new URL('../js/load-lists.js', import.meta.url), 'utf8');

const ROWS = [
    {qty: '2', name: 'Lightning Bolt', ckid: '11', tcgid: '101', set: 'M10', number: '146'},
    {qty: '1', name: 'Counterspell', ckid: '12', tcgid: '102', set: 'MH2', number: '267'},
    {qty: '3', name: 'Lim-Dûl\'s Vault', ckid: '13', tcgid: '103', set: 'ALL', number: '48'},
];

// loadPage runs the script against a stand-in for one section of a page:
// its rows, and the lists and forms its load buttons send. untick and tick
// mark a row as the page's own checkbox handler does, then fire the change
// event that follows; show puts the rows in the order given, by
// data-load-idx, as a sort does, then fires the rowsmoved event that follows.
function loadPage({lists = [], forms = [], cards = ROWS}) {
    const trs = cards.map((r, idx) => {
        const tr = {
            removed: false,
            dataset: {
                loadIdx: String(idx),
                loadQty: r.qty,
                loadName: r.name,
                loadCkid: r.ckid,
                loadTcgid: r.tcgid,
                loadSet: r.set,
                loadNumber: r.number,
                arbId: r.card,
                loadOffer: r.offer,
            },
        };
        if (r.limit) {
            tr.dataset.loadLimit = r.limit;
        }
        tr.classList = {
            contains: (name) => name === 'opt-removed' && tr.removed,
            toggle: (name, on) => { tr[name] = on; },
        };
        return tr;
    });
    let shown = [...trs];
    const section = {
        querySelector: (selector) => lists.find((l) => selector === '[data-load-list="' + l.dataset.loadList + '"]') || null,
        querySelectorAll: (selector) => ({
            'tr[data-load-idx]': shown,
            '[data-load-list]': lists,
            'form': forms,
        })[selector] || [],
    };
    const checkbox = {closest: (selector) => (selector === '.opt-store' ? section : null)};

    const handlers = {};
    const document = {
        querySelectorAll: (selector) => (selector === '.opt-store' ? [section] : []),
        addEventListener: (type, handler) => { handlers[type] = handler; },
    };
    const wire = new Function('document', source + '\nreturn wireLoadLists;')(document);
    wire({section: '.opt-store', removed: 'opt-removed'});

    const toggle = (idx, removed) => {
        trs[idx].removed = removed;
        handlers.change({target: checkbox});
    };
    return {
        full: () => trs.map((tr) => !!tr['load-full']),
        untick: (idx) => toggle(idx, true),
        tick: (idx) => toggle(idx, false),
        show: (order) => {
            shown = order.map((idx) => trs[idx]);
            handlers.rowsmoved({target: checkbox});
        },
    };
}

// A list input in format, with value as the server wrote it
function listInput(format, value) {
    return {dataset: {loadList: format}, value};
}

describe('load lists', () => {
    test('a TCGplayer list keeps its product ids', () => {
        const input = listInput('tcg', '2-101||1-102||3-103||');
        const page = loadPage({lists: [input]});
        page.untick(1);
        expect(input.value).toBe('2-101||3-103||');
    });

    test('a Card Kingdom list keeps its names', () => {
        const input = listInput('ck', '2 Lightning Bolt||1 Counterspell||3 Lim-Dûl\'s Vault||');
        const page = loadPage({lists: [input]});
        page.untick(0);
        expect(input.value).toBe('1 Counterspell||3 Lim-Dûl\'s Vault||');
    });

    test('a Cool Stuff Inc list drops the unticked row', () => {
        const input = listInput('csi', '2 Lightning Bolt|1 Counterspell|3 Lim-Dûl\'s Vault|');
        const page = loadPage({lists: [input]});
        page.untick(2);
        expect(input.value).toBe('2 Lightning Bolt|1 Counterspell|');
    });

    test('a Card Kingdom buylist keeps its ids', () => {
        const input = listInput('ckbuylist', '{"contents":[]}');
        const page = loadPage({lists: [input]});
        page.untick(1);
        expect(JSON.parse(input.value)).toEqual({contents: [{id: 11, qty: 2}, {id: 13, qty: 3}, {}]});
    });

    test('a Manapool deck keeps sets and numbers, encoded as UTF-8', () => {
        const input = listInput('manapool', 'server');
        const page = loadPage({lists: [input]});
        page.untick(1);
        const deck = '2 Lightning Bolt [M10] 146\n3 Lim-Dûl\'s Vault [ALL] 48';
        expect(input.value).toBe(Buffer.from(deck, 'utf8').toString('base64'));
    });

    test('ticking every row again sends the list as the server built it', () => {
        const input = listInput('tcg', '2-101||1-102||3-103||');
        const page = loadPage({lists: [input]});
        page.untick(1);
        page.tick(1);
        expect(input.value).toBe('2-101||1-102||3-103||');
    });

    // A store cart link in the span that holds it and its "?"
    function cartButton(href, loadItems, loadQtys) {
        const box = {hidden: false};
        const dataset = {loadList: 'cart', loadItems};
        if (loadQtys) {
            dataset.loadQtys = loadQtys;
        }
        return {dataset, href, box, closest: (selector) => (selector === '.cart-load' ? box : null)};
    }

    test('a cart link keeps only the ticked rows, adding up shared ids', () => {
        const href = 'https://abugames.com/cartview/shop#ban=301:5&v=abc&side=retail';
        const link = cartButton(href, '301,,301');
        const page = loadPage({lists: [link]});
        page.untick(1);
        expect(link.href).toBe(href);
        page.untick(0);
        expect(link.href).toBe('https://abugames.com/cartview/shop#ban=301:3&v=abc&side=retail');
        expect(link.box.hidden).toBe(false);
        page.tick(0);
        page.tick(1);
        expect(link.href).toBe(href);
    });

    test('a cart link asking its own quantities keeps them for the ticked rows', () => {
        const href = 'https://www.mtgmintcard.com/shopping-cart#ban=7:20,8:999,9:999&v=abc&side=retail';
        const link = cartButton(href, '7,8,9', '20,999,999');
        const page = loadPage({lists: [link]});
        page.untick(1);
        expect(link.href).toBe('https://www.mtgmintcard.com/shopping-cart#ban=7:20,9:999&v=abc&side=retail');
    });

    test('a cart link with no row left the store lists hides until one is ticked', () => {
        const href = 'https://abugames.com/cartview/shop#ban=301:2,302:3&v=abc&side=retail';
        const link = cartButton(href, '301,,302');
        const page = loadPage({lists: [link]});
        page.untick(0);
        page.untick(2);
        expect(link.href).toBe('https://abugames.com/cartview/shop#ban=&v=abc&side=retail&skip=1');
        expect(link.box.hidden).toBe(true);
        page.tick(2);
        expect(link.box.hidden).toBe(false);
        page.tick(0);
        expect(link.href).toBe(href);
        expect(link.box.hidden).toBe(false);
    });

    test("a cart link through SCG's redirector keeps the list inside its u query", () => {
        const page = 'https://sellyourcards.starcitygames.com/mtg/uploads#ban=SGL-A1:2,SGL-B1:1&v=abc';
        const href = 'https://goto.starcitygames.com/c/123/3052179/37198?u=' + encodeURIComponent(page);
        const link = cartButton(href, 'SGL-A1,,SGL-B1');
        const loaded = loadPage({lists: [link]});
        loaded.untick(0);
        const u = new URL(link.href);
        expect(u.origin + u.pathname).toBe('https://goto.starcitygames.com/c/123/3052179/37198');
        expect(u.hash).toBe('');
        expect(u.searchParams.get('u')).toBe('https://sellyourcards.starcitygames.com/mtg/uploads#ban=SGL-B1:3&v=abc&skip=1');
        loaded.untick(2);
        expect(link.box.hidden).toBe(true);
        loaded.tick(0);
        loaded.tick(2);
        expect(link.href).toBe(href);
        expect(link.box.hidden).toBe(false);
    });

    test("a cart link too long for SCG's redirector keeps the list after it", () => {
        const href = 'https://goto.starcitygames.com/c/123/3052179/37198?u=' +
            encodeURIComponent('https://sellyourcards.starcitygames.com/mtg/uploads') + '#ban=SGL-A1:2,SGL-B1:3&v=abc';
        const link = cartButton(href, 'SGL-A1,,SGL-B1');
        const loaded = loadPage({lists: [link]});
        loaded.untick(0);
        expect(link.href).toBe(href.replace('SGL-A1:2,', '') + '&skip=1');
    });

    test('a sorted table sends its lists in the order shown, and the server\'s again once sorted back', () => {
        const input = listInput('tcg', '2-101||1-102||3-103||');
        const page = loadPage({lists: [input]});
        page.show([2, 0, 1]);
        expect(input.value).toBe('3-103||2-101||1-102||');
        page.untick(0);
        expect(input.value).toBe('3-103||1-102||');
        page.tick(0);
        page.show([0, 1, 2]);
        expect(input.value).toBe('2-101||1-102||3-103||');
    });

    test('a sorted table sends its cart link in the order shown', () => {
        const href = 'https://abugames.com/cartview/shop#ban=301:2,302:1,303:3&v=abc&side=retail';
        const link = cartButton(href, '301,302,303');
        const page = loadPage({lists: [link]});
        page.show([1, 2, 0]);
        expect(link.href).toBe('https://abugames.com/cartview/shop#ban=302:1,303:3,301:2&v=abc&side=retail');
        page.show([0, 1, 2]);
        expect(link.href).toBe(href);
    });

    // A /upload form as the server writes it: its tag and mode, a group of
    // hashes inputs per row (the same card twice, in two conditions), and the
    // link that submits it, with insertBefore moving a child as a form's does
    function hashesForm(qty = '1') {
        const children = [];
        const form = {
            querySelectorAll: (selector) => (selector === 'input[type="hidden"]'
                ? children.filter((c) => c.name !== undefined) : []),
            insertBefore(node, ref) {
                children.splice(children.indexOf(node), 1);
                children.splice(ref ? children.indexOf(ref) : children.length, 0, node);
            },
        };
        const add = (node) => {
            Object.defineProperty(node, 'nextSibling', {get: () => children[children.indexOf(node) + 1] || null});
            node.parentNode = form;
            children.push(node);
        };
        add({name: 'tag', value: 'SCGRetail'});
        add({name: 'mode', value: 'false'});
        for (const [id, cond] of [['card-a', 'NM'], ['card-a', 'SP'], ['card-b', 'NM']]) {
            add({name: 'SCGRetailhashes', value: id + '/' + cond});
            add({name: 'SCGRetailhashesQtys', value: qty});
            add({name: 'SCGRetailhashesCond', value: cond});
        }
        add({link: 'Load at SCG'});
        return {form, children, sent: () => children.filter((c) => c.name && !c.disabled).map((c) => c.value),
            order: () => children.map((c) => c.link || c.value)};
    }

    // One card in three conditions against a limit of 3, then one with none
    const GRADED = [
        {card: 'mountain', offer: 'SKU-1', limit: '3', qty: '1', ckid: '21', name: 'Mountain'},
        {card: 'mountain', offer: 'SKU-1', limit: '3', qty: '3', ckid: '21', name: 'Mountain'},
        {card: 'mountain', offer: 'SKU-1', limit: '3', qty: '2', ckid: '21', name: 'Mountain'},
        {card: 'island', offer: 'SKU-2', qty: '4', ckid: '22', name: 'Island'},
    ];

    test("a buylist's limit holds across conditions as the page loads", () => {
        const ck = listInput('ckbuylist', 'server');
        const href = 'https://abugames.com/cartview/shop#ban=301:1,302:3,303:2,304:4&v=abc&side=retail';
        const link = cartButton(href, '301,302,303,304');
        const page = loadPage({lists: [ck, link], cards: GRADED});
        expect(JSON.parse(ck.value)).toEqual({contents: [{id: 21, qty: 3}, {id: 22, qty: 4}, {}]});
        expect(link.href).toBe('https://abugames.com/cartview/shop#ban=301:1,302:2,304:4&v=abc&side=retail');
        expect(page.full()).toEqual([false, false, true, false]);
    });

    test('unticking a condition gives its copies to the next, in the order shown', () => {
        const href = 'https://abugames.com/cartview/shop#ban=301:1,302:3,303:2,304:4&v=abc&side=retail';
        const link = cartButton(href, '301,302,303,304');
        const page = loadPage({lists: [link], cards: GRADED});
        page.untick(1);
        expect(link.href).toBe('https://abugames.com/cartview/shop#ban=301:1,303:2,304:4&v=abc&side=retail');
        expect(page.full()).toEqual([false, false, false, false]);
        page.tick(1);
        page.show([2, 1, 0, 3]);
        expect(link.href).toBe('https://abugames.com/cartview/shop#ban=303:2,302:1,304:4&v=abc&side=retail');
        expect(page.full()).toEqual([true, false, false, false]);
    });

    test('a cart link asking its own quantities is held to the limit too', () => {
        const href = 'https://www.cardtrader.com/cart/edit#ban=a:3,b:3,c:3,d:999&v=abc&side=retail';
        const link = cartButton(href, 'a,b,c,d', '3,3,3,999');
        const page = loadPage({lists: [link], cards: GRADED});
        expect(link.href).toBe('https://www.cardtrader.com/cart/edit#ban=a:3,d:999&v=abc&side=retail');
        expect(page.full()).toEqual([false, true, true, false]);
    });

    test('a separate offer for a condition keeps its own limit', () => {
        const href = 'https://abugames.com/cartview/shop#ban=301:1,302:3,303:2,304:4&v=abc&side=retail';
        const link = cartButton(href, '301,302,303,304');
        loadPage({lists: [link], cards: GRADED.map((r, i) => ({...r, offer: 'SKU-' + i}))});
        expect(link.href).toBe(href);
    });

    test('offers with no id share a limit only where they state the same one', () => {
        const href = 'https://abugames.com/cartview/shop#ban=301:8,302:4,303:4&v=abc&side=retail';
        const link = cartButton(href, '301,302,303');
        const row = (limit) => ({card: 'mountain', offer: '', limit, qty: limit, name: 'Mountain'});
        const page = loadPage({lists: [link], cards: [row('8'), row('4'), row('4')]});
        expect(link.href).toBe('https://abugames.com/cartview/shop#ban=301:8,302:4&v=abc&side=retail');
        expect(page.full()).toEqual([false, false, true]);
    });

    test("Card Kingdom's buylist names a product once, its rows added up", () => {
        const ck = listInput('ckbuylist', 'server');
        loadPage({lists: [ck], cards: GRADED.map((r) => ({...r, limit: undefined}))});
        expect(JSON.parse(ck.value)).toEqual({contents: [{id: 21, qty: 6}, {id: 22, qty: 4}, {}]});
    });

    test('a hashes form sends the copies the limit leaves a row', () => {
        const f = hashesForm();
        loadPage({forms: [f.form], cards: GRADED.slice(0, 3).map((r) => ({...r, qty: '2'}))});
        expect(f.sent()).toEqual(['SCGRetail', 'false', 'card-a/NM', '2', 'NM', 'card-a/SP', '1', 'SP']);
    });

    test('a removal form takes off only the copies the limit leaves a row', () => {
        const f = hashesForm('-2');
        const page = loadPage({forms: [f.form], cards: GRADED.slice(0, 3).map((r) => ({...r, qty: '2'}))});
        expect(f.sent()).toEqual(['SCGRetail', 'false', 'card-a/NM', '-2', 'NM', 'card-a/SP', '-1', 'SP']);
        page.untick(0);
        expect(f.sent()).toEqual(['SCGRetail', 'false', 'card-a/SP', '-2', 'SP', 'card-b/NM', '-1', 'NM']);
    });

    test('a single row past its limit is held to it as the page loads', () => {
        const ck = listInput('ckbuylist', 'server');
        loadPage({lists: [ck], cards: [{...GRADED[0], qty: '12', limit: '8'}]});
        expect(JSON.parse(ck.value)).toEqual({contents: [{id: 21, qty: 8}, {}]});
    });

    test('a hashes form disables only the unticked row, even for a repeated card', () => {
        const f = hashesForm();
        const page = loadPage({forms: [f.form]});
        page.untick(1);
        expect(f.sent()).toEqual(['SCGRetail', 'false', 'card-a/NM', '1', 'NM', 'card-b/NM', '1', 'NM']);
        page.tick(1);
        expect(f.children.every((c) => !c.disabled)).toBe(true);
    });

    test('a hashes form follows a sorted table, before the link that submits it', () => {
        const f = hashesForm();
        const before = f.order();
        const page = loadPage({forms: [f.form]});
        page.show([2, 0, 1]);
        expect(f.order()).toEqual(['SCGRetail', 'false', 'card-b/NM', '1', 'NM', 'card-a/NM', '1', 'NM',
            'card-a/SP', '1', 'SP', 'Load at SCG']);
        page.untick(0);
        expect(f.sent()).toEqual(['SCGRetail', 'false', 'card-b/NM', '1', 'NM', 'card-a/SP', '1', 'SP']);
        page.tick(0);
        page.show([0, 1, 2]);
        expect(f.order()).toEqual(before);
    });
});

// The hide above is only an attribute: the stylesheet has to let it win
// over .cart-load's own display.
test('a hidden cart button is not displayed', () => {
    const css = readFileSync(new URL('../css/cart-prompt.css', import.meta.url), 'utf8');
    expect(css).toMatch(/\.cart-load\[hidden\]\s*\{\s*display:\s*none;?\s*\}/);
});
