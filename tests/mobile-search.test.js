import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';

const source = readFileSync(join(import.meta.dir, '..', 'js', 'mobile-search.js'), 'utf8');

// apply opens the filter sheet over one results page, makes the picks given
// (set: a row's code, finish: a pill's value), presses Apply, and returns the
// path and params of the url it went to. A pick left out was not touched.
function apply(search, picks) {
    const node = (value) => ({
        dataset: { value }, value, handlers: {},
        classList: { on: value === '', add() { this.on = true; }, remove() { this.on = false; } },
        getAttribute() { return value; },
        addEventListener(type, fn) { this.handlers[type] = fn; },
    });
    const location = { href: 'https://mtgban.test/search' + search };
    const ids = { searchbox: node(new URL(location.href).searchParams.get('q') || ''), 'm-filter-set': node('') };
    const pills = ['', 'nf', 'f', 'e'].map(node);
    const group = { dataset: {}, querySelectorAll: () => pills };
    ids['m-finish-pills'] = group;
    const document = {
        body: node(), addEventListener() {},
        querySelectorAll: (sel) => (sel === '.m-filter-pills' ? [group] : []),
        querySelector: (sel) => (sel === '#m-finish-pills .m-filter-pill.active' ? pills.find((p) => p.classList.on) : null),
        getElementById: (id) => (id === 'm-setpicker-search-input' ? null : ids[id] || (ids[id] = node(''))),
    };
    const page = new Function('window', 'document', source + ';return { selectSet, applyFilters };')(
        { location, addEventListener() {} }, document);
    if ('set' in picks) page.selectSet({ currentTarget: { dataset: { value: picks.set, name: picks.set } } });
    if ('finish' in picks) {
        const pill = pills.find((p) => p.value === picks.finish);
        pill.handlers.click.call(pill);
    }
    page.applyFilters();
    const url = new URL(location.href, 'https://mtgban.test/search');
    return url.pathname + ' ' + [...url.searchParams].map(([k, v]) => k + '=' + v).join('&');
}

test('the filter sheet replaces only the filters picked in it, wherever they sit', () => {
    const cases = [
        ['?q=bolt', { set: 'NEO' }, 'bolt s:NEO'],
        ['?q=s:NEO r:mythic', { set: 'MH2' }, 'r:mythic s:MH2'],
        ['?q=s:"Kamigawa: Neon Dynasty","Modern Horizons" bolt', { set: 'MH2' }, 'bolt s:MH2'],
        ['?q=s:NEO', { set: 'MH2' }, 's:MH2'],
        ['?q=f:foil bolt', { finish: 'nf' }, 'bolt f:nf'],
        ['?q=bolt s:NEO', { finish: 'f' }, 'bolt s:NEO f:f'],
        ['?q=bolt f:foil', { set: 'NEO' }, 'bolt f:foil s:NEO'],
        ['?q=bolt s:NEO f:foil', { set: '', finish: '' }, 'bolt'],
        ['?q=bolt s:NEO f:foil', {}, 'bolt s:NEO f:foil'],
        ['?q=is:foil bolt', { finish: 'nf' }, 'is:foil bolt f:nf'],
    ];
    for (const [search, picks, want] of cases) {
        expect([search, apply(search, picks)]).toEqual([search, '/search q=' + want]);
    }
});

test('the filter sheet keeps the pinned filters, the store and the sort, and starts at the first page', () => {
    expect(apply('?q=bolt&scope=cond:NM&store=CK&sort=retail&p=3', { set: 'NEO' }))
        .toBe('/search q=bolt s:NEO&scope=cond:NM&store=CK&sort=retail');
    expect(apply('?chart=abc,def', { set: 'NEO' })).toBe('/search q=s:NEO');
});
