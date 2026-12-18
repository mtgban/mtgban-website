import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';
import { join } from 'path';

const css = readFileSync(join(import.meta.dir, '..', 'css', 'admin-invites.css'), 'utf8');

test('the invites rows wrap so the table fits the admin column', () => {
    // admin.css keeps every admin cell on one line; this table opts out,
    // all but its dates, uses and buttons.
    expect(css).toMatch(/\.admin-table\.admin-invites td \{\s*white-space: normal;/);
    expect(css).toMatch(/\.admin-table\.admin-invites td\.admin-mono \{\s*white-space: nowrap;/);
    expect(css).toMatch(/\.admin-table\.admin-invites td\.admin-invite-actions \{\s*white-space: nowrap;/);
});

test('who revoked an invite is cut to the state column rather than widening it', () => {
    expect(css).toMatch(/\.admin-invite-by \{[^}]*max-width: 9em;[^}]*text-overflow: ellipsis;[^}]*white-space: nowrap;/);
});

test('an expanded acceptance wraps, a long IPv6 address included', () => {
    expect(css).toMatch(/\.admin-invite-redemptions li \{\s*white-space: normal;\s*overflow-wrap: anywhere;/);
});

test('the invite form is 16px on a touch screen, so iOS does not zoom into it', () => {
    const coarse = css.slice(css.indexOf('@media (pointer: coarse)'));
    const rule = coarse.match(/\{([\s\S]*?)\{([^}]*)\}/);
    for (const field of ['.admin-invite-form input[type]', '.admin-invite-form select']) {
        expect(rule[1]).toContain(field);
    }
    expect(rule[2]).toContain('font-size: 16px;');
});
