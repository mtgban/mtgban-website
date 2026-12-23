// The admin tabs drawn without a page load: each is put in the address and in
// the cookie a bare /admin goes back to.
const { test, expect } = require('bun:test');
const fs = require('fs');
const path = require('path');

const source = fs.readFileSync(path.join(__dirname, '..', 'js', 'admin.js'), 'utf8');

test('a tab opened in place is remembered', () => {
    const urls = [];
    const cookies = [];
    const el = { classList: { add() {}, remove() {}, toggle() {} }, dataset: { file: 'acl' } };
    const document = {
        querySelectorAll: () => [],
        querySelector: () => el,
        getElementById: () => el,
        addEventListener() {},
    };
    const tabs = new Function('window', 'document', 'history', 'setCookie', source + '; return { switchTab };')(
        { addEventListener() {} }, document, { replaceState: (s, t, u) => urls.push(u) }, (name, value) => cookies.push(name + '=' + value));
    tabs.switchTab(el, 'tools');
    tabs.switchTab(el, 'files');
    expect(urls).toEqual(['?page=tools', '?page=acl']);
    expect(cookies).toEqual(['AdminTab=tools', 'AdminTab=acl']);
});
