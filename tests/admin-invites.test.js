import { test, expect } from 'bun:test';
import { readFileSync } from 'fs';

const source = readFileSync(new URL('../js/admin-invites.js', import.meta.url), 'utf8');

function input(attrs) {
    return Object.assign({ value: '', checked: false, disabled: false, hidden: false, addEventListener: () => {},
        getAttribute(name) { return name === 'data-option' ? this.option : null; } }, attrs);
}

// A feature row as the partial renders it: the page's checkbox, then a
// checkbox for a yes-or-no option and a text box for any other.
function featureRow(page, options) {
    const row = {};
    const box = input({ type: 'checkbox', closest: () => row });
    const inputs = Object.entries(options).map(([key, type]) => input({ type, option: key, value: type === 'checkbox' ? 'true' : 'stale' }));
    return Object.assign(row, {
        box, inputs,
        getAttribute: name => (name === 'data-page' ? page : null),
        querySelector: () => box,
        querySelectorAll: () => inputs,
    });
}

function load(tier, rows) {
    const fields = {
        inviteAction: input({ value: 'mint' }), inviteCode: input(), inviteTier: input({ value: tier }),
        inviteUses: input({ value: '1' }), inviteAccess: input({ value: '7' }), inviteNote: input(), inviteOpenFor: input({ value: '168' }),
    };
    const keep = input({ hidden: true, disabled: true });
    const submit = Object.assign(input({ textContent: 'Mint invite' }), { attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } });
    const cancel = input({ hidden: true });
    const form = {
        reset: () => {},
        querySelector: sel => {
            if (sel === '.admin-invite-mint') return submit;
            if (sel === '.admin-invite-cancel') return cancel;
            if (sel.includes('option[value="0"]')) return keep;
            return fields[sel.match(/name=(\w+)/)[1]];
        },
        querySelectorAll: sel => (sel === 'input[name=invitePage]' ? rows.map(r => r.box) : rows),
    };
    const heading = { textContent: 'New invite' };
    const document = {
        getElementById: id => ({ 'admin-invite-form': form, 'admin-invite-heading': heading })[id] || null,
        querySelectorAll: () => [],
    };
    const window = { BAN_INVITES: { tiers: {
        Pioneer: { Search: { SearchDownloadCSV: 'false' } },
        Legacy: { Search: { SearchDownloadCSV: 'true' }, Newspaper: {} },
    } } };
    new Function('window', 'document', 'navigator', source)(window, document, {});
    return { api: window.AdminInvites, form, fields, keep, submit, cancel, heading, tiers: window.BAN_INVITES.tiers };
}

test('the form starts on the tier: its pages ticked and fixed, its values filled', () => {
    const search = featureRow('Search', { SearchDownloadCSV: 'checkbox' });
    const news = featureRow('Newspaper', { NewsEnabled: 'text' });
    load('Pioneer', [search, news]);
    expect(search.box.checked).toBe(true);
    expect(search.box.disabled).toBe(true);
    expect(search.inputs[0].checked).toBe(false);
    expect(search.inputs[0].disabled).toBe(false);
    expect(news.box.checked).toBe(false);
    expect(news.box.disabled).toBe(false);
    expect(news.inputs[0].value).toBe('');
});

test('a page the tier does not open keeps its options shut until ticked', () => {
    const news = featureRow('Newspaper', { NewsEnabled: 'text' });
    load('Pioneer', [news]);
    expect(news.inputs[0].disabled).toBe(true);
});

test('changing the tier refills the features from the new one', () => {
    const search = featureRow('Search', { SearchDownloadCSV: 'checkbox' });
    const news = featureRow('Newspaper', { NewsEnabled: 'text' });
    const { api, form, fields, tiers } = load('Pioneer', [search, news]);
    fields.inviteTier.value = 'Legacy';
    api.applyTier(form, tiers);
    expect(search.inputs[0].checked).toBe(true);
    expect(news.box.checked).toBe(true);
    expect(news.inputs[0].value).toBe('');
    expect(news.inputs[0].disabled).toBe(false);
});

test('Edit loads the invite, its overrides on top of its tier, and Cancel puts the form back', () => {
    const search = featureRow('Search', { SearchDownloadCSV: 'checkbox' });
    const news = featureRow('Newspaper', { NewsEnabled: 'text' });
    const page = load('Pioneer', [search, news]);
    page.api.edit(page.form, page.tiers, {
        code: 'abcdefgh', logID: '3eb751', tier: 'Pioneer', maxUses: 3, accessDays: 5, note: 'for a tester',
        overrides: { Search: { SearchDownloadCSV: 'true' }, Newspaper: { NewsEnabled: '1day' } },
    });
    expect(page.fields.inviteAction.value).toBe('edit');
    expect(page.fields.inviteCode.value).toBe('abcdefgh');
    expect(page.fields.inviteUses.value).toBe(3);
    expect(page.fields.inviteNote.value).toBe('for a tester');
    expect(page.fields.inviteOpenFor.value).toBe('0');
    expect(page.keep.disabled).toBe(false);
    expect(search.inputs[0].checked).toBe(true);
    expect(news.box.checked).toBe(true);
    expect(news.inputs[0].value).toBe('1day');
    expect(page.submit.textContent).toBe('Save changes');
    expect(page.cancel.hidden).toBe(false);
    expect(page.heading.textContent).toBe('Edit invite #3eb751');

    page.api.edit(page.form, page.tiers, null);
    expect(page.fields.inviteAction.value).toBe('mint');
    expect(page.fields.inviteCode.value).toBe('');
    expect(page.keep.disabled).toBe(true);
    expect(page.submit.textContent).toBe('Mint invite');
    expect(page.cancel.hidden).toBe(true);
    expect(news.box.checked).toBe(false);
});
