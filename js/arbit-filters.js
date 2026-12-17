// The arbitrage pages' filter bar and sort links. arbit.html sets
// window.BAN_ARBIT to the source, the filter state as a query and the
// cookie the page saves the reader's filters in.
(function () {
    var cfg = window.BAN_ARBIT || {};

    // The saved filters, also kept where user-state.js syncs them to the
    // reader's other devices, one state per page group
    var STORE_KEY = 'mtgban_arbit_filters';
    var GROUPS = { arbit: 'ArbitFilters', global: 'GlobalFilters' };

    function groupOf(cookie) {
        return cookie === GROUPS.global ? 'global' : 'arbit';
    }

    function readSaved() {
        try {
            var o = JSON.parse(localStorage.getItem(STORE_KEY) || '{}');
            return o && typeof o === 'object' && !Array.isArray(o) ? o : {};
        } catch (e) {
            return {};
        }
    }

    function writeSaved(cookie, query, t) {
        writeCookie(cookie, encodeURIComponent(query + (query ? '&' : '') + 't=' + t), 1000, '/');
    }

    // The state a saved cookie holds, less when it was applied
    function cookieQuery(cookie) {
        var q = new URLSearchParams(getCookie(cookie));
        q.delete('t');
        return q.toString();
    }

    // When a saved cookie's state was applied, 0 for none.
    function cookieTime(cookie) {
        var t = Number(new URLSearchParams(getCookie(cookie)).get('t'));
        return isFinite(t) ? t : 0;
    }

    // sortURL is the page sorted by sort, filters kept, at the table named.
    function sortURL(sort, name) {
        var q = 'source=' + encodeURIComponent(cfg.source || '');
        if (cfg.query) q += '&' + cfg.query;
        return '?' + q + '&sort=' + encodeURIComponent(sort) + '#' + name;
    }

    // What the page would read the same without posts nothing: an empty
    // field is a limit left to the page's default, and a picker with every
    // box ticked keeps the whole list. dropped remembers what this disabled,
    // apart from what the page itself greys out.
    var dropped = [];
    function drop(input) {
        if (input.disabled) return;
        input.disabled = true;
        dropped.push(input);
    }
    function dropEmpty(form) {
        form.querySelectorAll('input[type=number]').forEach(function (input) {
            if (input.value === '') drop(input);
        });
        // A typed limit replaces the saved value carried beside its field
        form.querySelectorAll('input[data-limit]').forEach(function (carry) {
            var typed = form.querySelector('input[type=number][name="' + carry.name + '"]');
            if (typed && typed.value !== '') drop(carry);
        });
        form.querySelectorAll('[data-pick]').forEach(function (group) {
            var boxes = group.querySelectorAll('input[type=checkbox]');
            var all = Array.prototype.every.call(boxes, function (box) { return box.checked; });
            if (!all) return;
            group.querySelectorAll('input').forEach(drop);
        });
    }

    // Back from the results restores the form as it was submitted, the
    // dropped inputs still disabled.
    function restore() {
        dropped.forEach(function (input) { input.disabled = false; });
        dropped = [];
    }

    // When a state is applied, on the server's clock once a sync has read
    // it (user-state.js), which the reader's devices share.
    function now() {
        return window.UserState ? window.UserState.now() : Date.now();
    }
    // A stamp ahead of that clock, as one saved before the first sync is,
    // counts as made now, and comes back to it when it wins.
    function clamp(t) {
        return window.UserState ? window.UserState.clamp(t) : t;
    }
    function later(a, b) {
        return window.UserState ? window.UserState.later(a, b) : a > b;
    }

    // Keep a state as the reader's own, with when it was applied. Only what
    // the reader does on the page saves: following a link never does.
    function save(query) {
        if (!cfg.cookie) return;
        var t = now();
        writeSaved(cfg.cookie, query, t);
        try {
            var saved = readSaved();
            saved[groupOf(cfg.cookie)] = { q: query, t: t };
            localStorage.setItem(STORE_KEY, JSON.stringify(saved));
        } catch (e) {}
    }

    // The saved state this page was drawn from, where no link of its own
    // drew it, as cookieQuery spells it
    var rendered = cfg.cookie ? cookieQuery(cfg.cookie) : '';

    // Bring each cookie and the synced copy to whichever was applied later
    // (by later, a tie going to the cookie), its stamp back on the clock: a
    // cookie to filters applied on another device, and the synced copy to
    // a cookie it never held (saved signed out, or before syncing, or under
    // an older copy a sync wrote back). A cookie ahead of the clock loses to
    // a synced copy on it: every save writes both, so that copy came out of
    // a merge the cookie's save already took part in. Then show the winner
    // where this page was drawn from other filters and no link of its own
    // says otherwise. Runs on load, and from user-state.js after a sync.
    function refresh() {
        var saved = readSaved();
        var adopted = false;
        Object.keys(GROUPS).forEach(function (g) {
            var entry = saved[g];
            var held = entry && typeof entry.q === 'string';
            var entryAt = (entry && entry.t) || 0;
            var cookieAt = cookieTime(GROUPS[g]);
            if (!held && !cookieAt) return;
            var settled = held && clamp(cookieAt) !== cookieAt && clamp(entryAt) === entryAt;
            var cookieWins = !held || (cookieAt && !settled && !later(entryAt, cookieAt));
            var q = cookieWins ? cookieQuery(GROUPS[g]) : entry.q;
            var t = clamp(cookieWins ? cookieAt : entryAt);
            if (t !== cookieAt || q !== cookieQuery(GROUPS[g])) writeSaved(GROUPS[g], q, t);
            if (!held || entry.q !== q || entryAt !== t) {
                saved[g] = { q: q, t: t };
                adopted = true;
            }
        });
        if (adopted) {
            try { localStorage.setItem(STORE_KEY, JSON.stringify(saved)); } catch (e) {}
        }

        var mine = cfg.cookie ? saved[groupOf(cfg.cookie)] : null;
        var marked = new URLSearchParams(window.location.search).has('f');
        if (marked || !mine || new URLSearchParams(mine.q).toString() === rendered) return;
        // Once per state, should the cookie not have taken
        try {
            if (sessionStorage.getItem('mtgban_arbit_reloaded') === String(mine.t)) return;
            sessionStorage.setItem('mtgban_arbit_reloaded', String(mine.t));
        } catch (e) {
            return;
        }
        window.location.reload();
    }

    // The form as the query it submits, less the source, which a saved
    // state applies to every source.
    function formQuery(form) {
        var params = new URLSearchParams(new FormData(form));
        params.delete('source');
        return params.toString();
    }

    // A sort click saves the sort over what the reader saved, not over the
    // page: one opened from someone else's link keeps its filters to itself.
    function savedWithSort(sort) {
        var saved = new URLSearchParams(cfg.cookie ? getCookie(cfg.cookie) : '');
        saved.delete('t');
        saved.set('f', '1');
        saved.set('sort', sort);
        return saved.toString();
    }

    // The sorts the template's links name, the values ui.arbit.sort takes
    var SORTS = ['alpha', 'edition', 'available', 'sell_price', 'buy_price', 'profitability', 'diff', 'spread'];

    window.sortBy = function (sort, name) {
        if (SORTS.indexOf(sort) >= 0 && window.BAN && window.BAN.track) window.BAN.track('ui.arbit.sort', sort);
        save(savedWithSort(sort));
        window.location.href = sortURL(sort, name);
    };

    // Open or close the bar, and remember it for every arbitrage page, which
    // the server reads to render it the same way next time.
    function setOpen(toggle, panel, open) {
        panel.hidden = !open;
        toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
        writeCookie('ArbitFiltersOpen', open ? '1' : '', 1000, '/');
    }

    var toggle = document.getElementById('arbFilterToggle');
    var panel = document.getElementById('arbFilterPanel');
    if (toggle && panel) {
        toggle.addEventListener('click', function () {
            if (window.BAN && window.BAN.track) window.BAN.track('ui.arbit.filters', panel.hidden ? 'open' : 'close');
            setOpen(toggle, panel, panel.hidden);
        });
    }

    var form = document.getElementById('arbFilters');
    if (form) {
        form.addEventListener('submit', function () {
            if (window.BAN && window.BAN.track) window.BAN.track('ui.arbit.filters', 'apply');
            dropEmpty(form);
            save(formQuery(form));
        });
        window.addEventListener('pageshow', function () { restore(); });
        // Clear drops a saved limit the floor holds up, so Apply leaves it unset
        form.querySelectorAll('[data-limit-clear]').forEach(function (button) {
            button.addEventListener('click', function () {
                var carry = form.querySelector('input[data-limit][name="' + button.getAttribute('data-limit-clear') + '"]');
                if (carry) carry.parentNode.removeChild(carry);
                button.parentNode.hidden = true;
            });
        });
    }

    // Saved as a state of its own rather than deleted, so a reset is the
    // latest thing the reader applied
    var reset = document.getElementById('arbFilterReset');
    if (reset) {
        reset.addEventListener('click', function () {
            // The state the link opens: the page's defaults, or those of the
            // preset arbit-presets.js points it at
            var href = reset.getAttribute('href');
            var state = new URLSearchParams(href.slice(href.indexOf('?') + 1));
            state.delete('source');
            state.delete('reset');
            save(state.toString());
        });
    }

    window.ArbitFilters = { sortURL: sortURL, dropEmpty: dropEmpty, restore: restore, setOpen: setOpen, save: save, formQuery: formQuery, refresh: refresh };
    refresh();
})();
