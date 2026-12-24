import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';

const source = readFileSync(new URL('../js/custom-editions.js', import.meta.url), 'utf8');
const window = {};
new Function('window', source)(window);
const E = window.CustomEditions;

test('parse keeps what the server reads: a rate of 0 or more, and an edition', () => {
    expect(E.parse('')).toEqual([]);
    expect(E.parse('0:LEA|LEB,0.4:PLST')).toEqual([
        { rate: '0', codes: ['LEA', 'LEB'] }, { rate: '0.4', codes: ['PLST'] },
    ]);
    expect(E.parse(':LEA,-1:LEA,Infinity:LEA,half:LEA,LEA,0:,0.5:LEB')).toEqual([{ rate: '0.5', codes: ['LEB'] }]);
});

test('format writes numbers plainly and leaves out a row at a bad rate', () => {
    expect(E.format([
        { rate: '0.40', codes: ['LEA'] }, { rate: '0,5', codes: ['LEB'] }, { rate: '', codes: ['PLST'] }, { rate: '0', codes: ['30A', 'CED'] },
    ])).toBe('0.4:LEA,0:30A|CED');
});

test('an edition picked for one row leaves the others, and a row left with none goes', () => {
    const groups = [{ rate: '0.4', codes: ['LEA', 'LEB'] }, { rate: '0.5', codes: ['PLST'] }];
    expect(E.assign(groups, 2, ['LEB', 'PLST'])).toEqual([
        { rate: '0.4', codes: ['LEA'] }, { rate: '0', codes: ['LEB', 'PLST'] },
    ]);
    expect(E.assign(groups, 0, ['LEA'])).toEqual([{ rate: '0.4', codes: ['LEA'] }, { rate: '0.5', codes: ['PLST'] }]);
    expect(E.assign(groups, 0, [])).toEqual([{ rate: '0.5', codes: ['PLST'] }]);
    expect(E.assign(groups, 2, [])).toEqual(groups);
});

test('a row counts its editions, then names them', () => {
    expect(E.summary(['A'])).toBe('1 edition: A');
    expect(E.summary(['A', 'B'])).toBe('2 editions: A, B');
});
