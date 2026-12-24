// Shared HTML helpers — loaded in base.html's <head>, ahead of the content,
// so any later script (favorites.js, chartopts.js, a page's inline one, …)
// can call them as globals without redefining its own copy.

function escapeHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
        return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c];
    });
}

function escapeAttr(str) {
    return String(str).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
}

function thumbHtml(src, foil, cw) {
    var cls = 'foil-wrap';
    if (cw) cls += ' content-warning';
    return '<div class="' + cls + '" data-foil="' + (foil ? 'true' : 'false') + '"' +
           (cw ? ' onclick="this.classList.add(\'cw-revealed\');event.preventDefault();event.stopPropagation()"' : '') +
           '><img class="card-art" src="' + escapeAttr(src) + '" loading="lazy" alt=""></div>';
}

/* A URL from the page - an attribute, a select's value, an href - resolved
 * against this document and handed back only if it is safe to follow.
 *
 * Parsing beats testing the string: "javascript:", "data:" and "vbscript:" are
 * each settled by asking the parser for the scheme, where a test naming one of
 * them lets the other two through. An unparseable value comes back empty, and
 * every caller reads empty as "do not follow".
 */
function httpURL(value) {
    if (typeof value !== 'string' || !value) return '';
    var url;
    try {
        url = new URL(value, window.location.href);
    } catch (e) {
        return '';
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return '';
    return url.href;
}

/* httpURL, and on this site as well - which is what a navigation needs, since
 * a "//host" or "/\\host" that a leading-slash test reads as a path resolves
 * to somewhere else entirely.
 *
 * Only for navigation. Card art is served from Scryfall and TCGplayer, so an
 * image source asks httpURL alone or it would answer for none of it.
 */
function sameSiteURL(value) {
    var href = httpURL(value);
    if (!href) return '';
    if (new URL(href).origin !== window.location.origin) return '';
    return href;
}

/* Fits a box's open suggestions to the part of the screen the keyboard
 * leaves.
 */
function fitSuggestions(input, list) {
    var vv = window.visualViewport;
    var inputRect = input.getBoundingClientRect();
    var bottom = vv ? vv.height : window.innerHeight;
    var available = Math.max(120, bottom - inputRect.bottom - 8);
    // A box at the bottom of the screen opens its list upwards, at most
    // up to the phone's navbar, or to the screen's top where the keyboard
    // scrolled the navbar away. iOS counts that scroll in offsetTop too,
    // and measures elements from the screen's top.
    var listBottom = list.getBoundingClientRect().bottom;
    if (listBottom <= inputRect.top + 1) {
        var nav = document.querySelector('.m-nav');
        var screenTop = vv ? Math.max(0, vv.offsetTop - window.scrollY) : 0;
        var top = Math.max(screenTop, nav ? nav.getBoundingClientRect().bottom : 0);
        available = Math.max(120, listBottom - top);
    }
    list.style.maxHeight = available + 'px';
    list.style.overflowY = 'auto';
}

// What the loaders of the palette, the settings and the alert dialog fetch a
// file with, under the ?hash= cache-buster the templates give every asset.
var ASSET_HASH = (/[?&]hash=([^&]*)/.exec(document.currentScript ? document.currentScript.src : '') || [])[1] || '';

function assetURL(path) { return path + '?hash=' + ASSET_HASH; }

// Resolves at once for a sheet the page already links.
function loadStylesheet(path) {
    return new Promise(function (resolve, reject) {
        if (document.querySelector('link[href^="' + path + '"]')) { resolve(); return; }
        var link = document.createElement('link');
        link.rel = 'stylesheet';
        link.type = 'text/css';
        link.href = assetURL(path);
        link.onload = function () { resolve(); };
        link.onerror = function () {
            // Gone from the head, so the next try links it again
            link.remove();
            reject(new Error(path + ' did not load'));
        };
        document.head.appendChild(link);
    });
}

function preloadScript(path) {
    var link = document.createElement('link');
    link.rel = 'preload';
    link.as = 'script';
    link.href = assetURL(path);
    document.head.appendChild(link);
}

// Scripts loaded one after another run in that order.
function loadScript(path) {
    return new Promise(function (resolve, reject) {
        var s = document.createElement('script');
        s.src = assetURL(path);
        s.async = false;
        s.onload = function () { resolve(); };
        s.onerror = function () { reject(new Error(path + ' did not load')); };
        document.head.appendChild(s);
    });
}

// The icon library, for a dialog opened on a page that skips it (the "icons"
// block in the base templates). The URL is the one the base templates and
// sw.js use, so the cached copy is reused.
var lucideLoading = null;
function loadLucide() {
    if (window.lucide) return Promise.resolve();
    if (lucideLoading) return lucideLoading;
    lucideLoading = new Promise(function (resolve, reject) {
        var s = document.createElement('script');
        s.src = 'https://unpkg.com/lucide@1.47.0/dist/umd/lucide.js';
        s.onload = function () { resolve(); };
        s.onerror = function () {
            lucideLoading = null;
            reject(new Error('lucide did not load'));
        };
        document.head.appendChild(s);
    });
    return lucideLoading;
}
