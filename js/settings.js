(function () {
    'use strict';

    // ============================================================
    // Page -> control bindings. Each page maps control types to
    // { elementId: cookieName } (or a list of cookie names for selects,
    // or a list of element ids for dynamic-cookie lists).
    //
    // Binders no-op when their element isn't present in the current
    // DOM, so all pages can live in one map. Add a new page here to
    // wire up its settings;
    // ============================================================
    // Flat catalog of every settings binding the page might wire up.
    // Each binder is a no-op when its target element isn't in the DOM,
    // so a single iteration handles every page — no need to know which
    // page is active.
    // The body is fetched when the modal opens, so autoWire runs then, not
    // at load; the gear is live on every desktop page.
    // Comments mark which page each grouping originates from so the
    // bindings stay easy to navigate.
    const BINDINGS = {
        // Store grids: a tick means the store is used, and the cookie holds
        // the unticked ones. Each list's grids carry data-skip-cookie="<cookie>".
        stores: [
            // search
            'SearchSellersList', 'SearchVendorsList', 'SearchGradedSellersList',
            // arbit, global, reverse
            'ArbitVendorsList', 'GlobalVendorsList', 'ReverseVendorsList',
            // sleep
            'SleepersSellersList', 'SleepersVendorsList',
        ],
        pills: {
            // search
            'settings-search-contents': 'SearchSealedContents',
            'settings-search-sort': 'SearchDefaultSort',
            'settings-search-listing': 'SearchListingPriority',
            'settings-search-buylist-secondary': 'SearchBuylistSecondary',
            // general
            'settings-general-currency': 'DisplayCurrency',
            'settings-velocity-market': 'SalesVelocityMarket',
        },
        selects: [
            // search
            'SearchSellersPriority', 'SearchVendorsPriority',
            // upload
            'UploadSorting', 'UploadAltPrice', 'UploadPriceSource', 'UploadTiebreak',
            'UploadCustomBuyer', 'UploadCustomSealedBuyer',
            'UploadCustomSinglesFallback', 'UploadCustomSealedFallback',
            'UploadCustomSealedProduct', 'UploadCustomSealedKind',
        ],
        misc: {
            // search
            'settings-search-misc': 'SearchMiscOpts',
            // upload
            'settings-upload-checks': 'UploadOptimizerOpts',
            'settings-upload-custom': 'UploadCustomOpts',
        },
        // A pill group whose cookie has never been set still has to show
        // which way it behaves.
        pillDefaults: {
            'settings-search-contents': 'contents',
            'settings-general-currency': 'USD',
            'settings-velocity-market': 'default',
        },
        miscDefaults: {
            // upload
            'settings-upload-checks': ['lowval', 'lowvalabs', 'minmargin', 'customperc'],
        },
        // A row of selects, each picking one store → comma-separated cookie
        orders: {
            'opt-tieorder': 'UploadTiebreakOrder',
        },
        texts: {
            // upload
            'opt-percspread': 'UploadPercSpread',
            'opt-percspreadmax': 'UploadPercSpreadMax',
            'opt-minval': 'UploadMinVal',
            'opt-maxval': 'UploadMaxVal',
            'opt-margin': 'UploadMargin',
            'opt-custompercmax': 'UploadCustomPercMax',
            'opt-multiplier': 'UploadMultiplier',
            'opt-maxqty': 'UploadMaxQty',
            'opt-customminprice': 'UploadCustomMinPrice',
            'opt-customrate': 'UploadCustomRate',
            'opt-customsealedminprice': 'UploadCustomSealedMinPrice',
            'opt-customsealedrate': 'UploadCustomSealedRate',
        },
        // Editions pickers → synced preference key: a full list is past a
        // cookie's 4 KB
        editions: {
            // sleep
            'sleep-editions-picker': 'SleepersEditionList',
            // news
            'news-editions-picker': 'NewspaperList',
        },
    };

    // ============================================================
    // Binding registry. Each binding is { load, save, serialize }, and
    // remote where its save goes to the server (saveAll).
    // ============================================================
    const bindings = [];
    function addBinding(b) { bindings.push(b); }
    function hasBindings() { return bindings.length > 0; }

    // ============================================================
    // Each tab's cookies live at the path of the page that reads them,
    // its pane's data-path. This page cannot read those kept at another
    // page's path, so the body load fetches them from there.
    // ============================================================
    // path -> names this page cannot read, as the bindings claim them
    let elsewhere = {};
    // name -> value, fetched from its page's path
    let fetched = {};
    // Every tab's page path: an older build may have left a copy of any
    // tab's cookie at any of them
    let tabPaths = [];

    // claim returns the path of the page that reads cookieName, noting the
    // cookie when it lives at another page's path.
    function claim(cookieName, el) {
        const pane = el.closest('.settings-pane');
        const owner = (pane && pane.dataset.path) || routePath();
        const path = cookiePath(cookieName, owner);
        if (path !== '/' && path !== routePath()) {
            (elsewhere[path] = elsewhere[path] || []).push(cookieName);
        }
        return owner;
    }

    function readSetting(cookieName) {
        return Object.prototype.hasOwnProperty.call(fetched, cookieName) ? fetched[cookieName] : getCookie(cookieName);
    }

    function writeSetting(cookieName, value, owner) {
        // A browser drops a cookie past 4 KB without a word
        if (cookieName.length + value.length + 1 > 4096) {
            throw new Error(cookieName + ' is too long to save.');
        }
        setCookie(cookieName, value, 1000, owner);
        const path = cookiePath(cookieName, owner);
        tabPaths.forEach(function (p) {
            if (p !== path && p !== '/' && p !== routePath()) writeCookie(cookieName, '', 0, p);
        });
        if (Object.prototype.hasOwnProperty.call(fetched, cookieName)) fetched[cookieName] = value;
    }

    function fetchElsewhere() {
        fetched = {};
        return Promise.all(Object.keys(elsewhere).map(function (path) {
            const names = elsewhere[path];
            const query = names.map(function (n) { return 'name=' + encodeURIComponent(n); }).join('&');
            return fetch(path + '/settings-values?' + query, { credentials: 'same-origin' })
                .then(function (res) {
                    if (!res.ok) throw new Error(path + ': HTTP ' + res.status);
                    return res.json();
                })
                .then(function (values) {
                    names.forEach(function (n) { fetched[n] = values[n] || ''; });
                });
        }));
    }

    // ─── Stores (checkbox grids → comma-separated skip list) ─────
    // The cookie lists the stores to skip, so a box is ticked when its store
    // is not in it. Entries with no box in any grid (a store missing from this
    // load) are kept, so saving over a partial grid cannot clear them.
    function readStores(grids, saved) {
        const shown = {};
        const names = [];
        grids.forEach(function (grid) {
            grid.querySelectorAll('input[type="checkbox"]').forEach(function (cb) {
                shown[cb.name] = true;
                if (!cb.checked && names.indexOf(cb.name) < 0) names.push(cb.name);
            });
        });
        (saved || '').split(',').forEach(function (n) {
            if (n && !shown[n] && names.indexOf(n) < 0) names.push(n);
        });
        return names.join(',') + (names.length ? ',' : '');
    }
    function bindStores(cookieName) {
        const grids = document.querySelectorAll('[data-skip-cookie="' + cookieName + '"]');
        if (!grids.length) return;
        const owner = claim(cookieName, grids[0]);
        const read = function () { return readStores(grids, readSetting(cookieName)); };
        addBinding({
            load: function () {
                const items = (readSetting(cookieName) || '').split(',').filter(Boolean);
                grids.forEach(function (grid) {
                    grid.querySelectorAll('input[type="checkbox"]').forEach(function (cb) {
                        cb.checked = items.indexOf(cb.name) < 0;
                    });
                });
            },
            save: function () { writeSetting(cookieName, read(), owner); },
            serialize: function () { return cookieName + '=' + read(); },
        });
    }

    // ─── Pills (radio-like, one .active at a time) ───────────────
    function readPill(containerId) {
        const c = document.getElementById(containerId);
        const active = c && c.querySelector('.settings-pill.active');
        return active ? active.dataset.val : '';
    }
    function bindPills(containerId, cookieName, fallback) {
        const c = document.getElementById(containerId);
        if (!c) return;
        const owner = claim(cookieName, c);
        c.addEventListener('click', function (e) {
            const btn = e.target.closest('.settings-pill');
            if (!btn) return;
            c.querySelectorAll('.settings-pill').forEach(function (p) {
                p.classList.toggle('active', p === btn);
            });
            c.dispatchEvent(new Event('change', { bubbles: true }));
        });
        addBinding({
            load: function () {
                const val = readSetting(cookieName) || fallback || '';
                c.querySelectorAll('.settings-pill').forEach(function (btn) {
                    btn.classList.toggle('active', btn.dataset.val === val);
                });
            },
            save: function () { writeSetting(cookieName, readPill(containerId), owner); },
            serialize: function () { return cookieName + '=' + readPill(containerId); },
        });
    }

    // ─── Native <select data-cookie="..."> ───────────────────────
    function bindSelect(cookieName) {
        const sel = document.querySelector('#settings-modal select[data-cookie="' + cookieName + '"]');
        if (!sel) return;
        const owner = claim(cookieName, sel);
        const initial = sel.value;
        addBinding({
            // The markup's default selection when the cookie is not set, also
            // after a discarded pick
            load: function () { sel.value = readSetting(cookieName) || initial; },
            save: function () { writeSetting(cookieName, sel.value, owner); },
            serialize: function () { return cookieName + '=' + sel.value; },
        });
    }

    // ─── Ordered picks (row of selects → CSV cookie, in order) ──
    function readOrder(c) {
        const names = [];
        c.querySelectorAll('select').forEach(function (sel) {
            if (sel.value && names.indexOf(sel.value) < 0) names.push(sel.value);
        });
        return names.join(',');
    }
    function bindOrder(containerId, cookieName) {
        const c = document.getElementById(containerId);
        if (!c) return;
        const owner = claim(cookieName, c);
        addBinding({
            load: function () {
                const items = (readSetting(cookieName) || '').split(',').filter(Boolean);
                c.querySelectorAll('select').forEach(function (sel, i) { sel.value = items[i] || ''; });
            },
            save: function () { writeSetting(cookieName, readOrder(c), owner); },
            serialize: function () { return cookieName + '=' + readOrder(c); },
        });
    }

    // ─── Text input (single value → cookie) ──────────────────────
    function bindText(elementId, cookieName) {
        const el = document.getElementById(elementId);
        if (!el) return;
        const owner = claim(cookieName, el);
        addBinding({
            load: function () {
                // data-unset names the cookie whose value an unset one takes
                const unset = el.dataset.unset;
                el.value = readSetting(cookieName) || (unset && readSetting(unset)) || el.defaultValue || '';
            },
            // Every one of these fields is a number, or empty for its default
            save: function () {
                if (isNaN(Number(el.value))) throw new Error('"' + el.value + '" is not a number.');
                writeSetting(cookieName, el.value, owner);
            },
            serialize: function () { return cookieName + '=' + el.value; },
        });
    }

    // ─── Store adjustments (rows drawn by js/store-factors.js) ──
    function bindStoreFactors(elementId) {
        const el = document.getElementById(elementId);
        if (!el || !window.StoreFactors) return;
        addBinding(window.StoreFactors.binding(el));
    }

    // ─── Custom buylist rules after the first (js/custom-rules.js) ──
    function bindCustomRules(elementId) {
        const el = document.getElementById(elementId);
        if (!el || !window.CustomBuylistRules) return;
        addBinding(window.CustomBuylistRules.binding(el));
    }

    // ─── Misc bitmap (many [data-misc] checkboxes → CSV cookie) ──
    function readMisc(container) {
        const names = [];
        container.querySelectorAll('[data-misc]:checked').forEach(function (el) {
            names.push(el.dataset.misc);
        });
        // Always end in a comma: an empty cookie reads as never set, which
        // brings the defaults back when every box was unticked.
        return names.join(',') + ',';
    }
    function bindMiscBitmap(containerId, cookieName, defaults) {
        const c = document.getElementById(containerId);
        if (!c) return;
        const owner = claim(cookieName, c);
        addBinding({
            load: function () {
                const raw = readSetting(cookieName);
                const items = (raw === null || raw === '')
                    ? (defaults || [])
                    : raw.split(',').filter(Boolean);
                c.querySelectorAll('[data-misc]').forEach(function (el) {
                    el.checked = items.indexOf(el.dataset.misc) >= 0;
                });
            },
            save: function () { writeSetting(cookieName, readMisc(c), owner); },
            serialize: function () { return cookieName + '=' + readMisc(c); },
        });
    }

    // ─── Editions picker (delegates to EditionsPicker component) ─
    // The list is a synced preference the page reads from the server, so a
    // save waits for the server to hold it.
    function readLocal(key) {
        try { return localStorage.getItem(key) || ''; } catch (e) { return ''; }
    }
    function bindEditions(pickerId, key) {
        const el = document.getElementById(pickerId);
        if (!el || !window.EditionsPicker) return;
        window.EditionsPicker.init(el);
        const pane = el.closest('.settings-pane');
        const owner = (pane && pane.dataset.path) || routePath();
        bindSynced(key, owner, 'The hidden editions could not be saved.', {
            load: function (value) { window.EditionsPicker.load(el, value); },
            serialize: function () { return window.EditionsPicker.serialize(el); },
        });
    }
    // view draws the value it is given and serializes what it shows; failed
    // is what a refused save says.
    function bindSynced(key, owner, failed, view) {
        addBinding({
            remote: true,
            load: function () { view.load(readLocal(key)); },
            save: function () {
                const value = view.serialize();
                if (value === readLocal(key)) return;
                const before = localStorage.getItem(key);
                localStorage.setItem(key, value);
                const sync = window.UserStateSync && window.UserStateSync.flush;
                return (sync ? sync() : Promise.resolve(false)).then(function (ok) {
                    // A cookie this value was once kept in is read no more
                    if (ok) { setCookie(key, '', 0, owner); return; }
                    // Unsaved, the list must not read as saved on the next open
                    if (before === null) localStorage.removeItem(key);
                    else localStorage.setItem(key, before);
                    throw new Error(failed);
                });
            },
            serialize: function () { return key + '=' + view.serialize(); },
        });
    }

    // ─── Custom buylist edition rules (js/custom-editions.js) ──
    function bindCustomEditions(elementId) {
        const el = document.getElementById(elementId);
        if (!el || !window.EditionsPicker || !window.CustomEditions) return;
        bindSynced(el.dataset.key, '/', 'The edition rules could not be saved.', window.CustomEditions.view(el));
    }

    // ─── Walk the config and wire everything present in the DOM ──
    function autoWire() {
        // A Retry wires a fresh body; the old one's bindings must go
        bindings.length = 0;
        elsewhere = {};
        tabPaths = [];
        document.querySelectorAll('.settings-pane[data-path]').forEach(function (pane) {
            const p = pane.dataset.path;
            if (p && tabPaths.indexOf(p) < 0) tabPaths.push(p);
        });
        (BINDINGS.stores || []).forEach(bindStores);
        Object.entries(BINDINGS.pills || {}).forEach(function (e) {
            bindPills(e[0], e[1], (BINDINGS.pillDefaults || {})[e[0]]);
        });
        (BINDINGS.selects || []).forEach(bindSelect);
        Object.entries(BINDINGS.texts || {}).forEach(function (e) { bindText(e[0], e[1]); });
        Object.entries(BINDINGS.orders || {}).forEach(function (e) { bindOrder(e[0], e[1]); });
        bindStoreFactors('settings-store-factors');
        bindCustomRules('settings-custom-rules');
        bindCustomRules('settings-custom-sealed-rules');
        bindCustomEditions('settings-custom-editions');
        bindCustomEditions('settings-custom-sealed-editions');
        Object.entries(BINDINGS.misc || {}).forEach(function (e) {
            const defaults = (BINDINGS.miscDefaults || {})[e[0]];
            bindMiscBitmap(e[0], e[1], defaults);
        });
        Object.entries(BINDINGS.editions || {}).forEach(function (e) { bindEditions(e[0], e[1]); });
    }

    function loadAll() { bindings.forEach(function (b) { b.load(); }); }
    // A binding whose save is more than a cookie write returns a promise, so
    // the reload that follows a save cannot cut that work short.
    // A save that throws rejects it too. A remote binding saves to the
    // server, which can refuse, so the cookies are written only once every
    // remote one has saved: a failed save writes none of them.
    function saveAll() {
        function run(remote) {
            return Promise.all(bindings.filter(function (b) { return !!b.remote === remote; }).map(function (b) {
                return new Promise(function (resolve) { resolve(b.save()); });
            }));
        }
        return run(true).then(function () { return run(false); });
    }
    function serializeAll() {
        return bindings.map(function (b) { return b.serialize(); }).join('|');
    }

    // ============================================================
    // Modal controller
    // ============================================================
    let baseline = null;
    // Each binding's serialized value at load, for the changes a save reports
    let baselineParts = [];
    let modalEl = null;
    let backdropEl = null;
    let shell = null;
    // 'empty' until the body is fetched, then 'loading', 'ready' or 'error'
    let bodyState = 'empty';
    // A tab asked for while the body was still loading
    let pendingHint = null;

    function ensureEls() {
        if (modalEl && backdropEl) return true;
        modalEl = document.getElementById('settings-modal');
        backdropEl = document.getElementById('settings-backdrop');
        if (!modalEl || !backdropEl) return false;
        // Hidden in the markup until this script and its sheet are in
        modalEl.hidden = false;
        backdropEl.hidden = false;
        return true;
    }

    function updateDirtyUI() {
        if (!modalEl) return;
        const saveBtn = modalEl.querySelector('.settings-btn.primary[data-role="save"]');
        if (!saveBtn) return;
        const dirty = bodyState === 'ready' && serializeAll() !== baseline;
        saveBtn.disabled = !dirty;
        modalEl.dataset.dirty = dirty ? '1' : '0';
    }

    function isDirty() { return modalEl && modalEl.dataset.dirty === '1'; }

    function bindSectionToggles(root) {
        root.querySelectorAll('.settings-section-header[data-role="section-toggle"]').forEach(function (h) {
            h.addEventListener('click', function (e) {
                if (e.target.closest('.settings-crumb')) return;
                h.parentElement.classList.toggle('expanded');
            });
        });
    }

    function hints(tabHint) {
        const page = window.BAN_SETTINGS || {};
        return {
            queryTab: tabHint || null,
            pageTab: page.tab || null,
        };
    }

    // Wire a freshly injected body; safe to run again after a Retry.
    function wire(body, tabHint) {
        autoWire();
        if (window.OfflineMode && window.OfflineMode.initSettingsUI) window.OfflineMode.initSettingsUI();
        if (window.OfflineImagesUI && window.OfflineImagesUI.init) window.OfflineImagesUI.init();
        bindSectionToggles(body);
        if (window.SettingsShell) {
            shell = window.SettingsShell.bind(modalEl, hints(tabHint));
            if (shell) shell.hideEmptyTabs();
        }
        if (window.lucide && lucide.createIcons) lucide.createIcons({ root: modalEl });
    }

    // Fetch the body once per page load and wire everything in it.
    function loadBody(tabHint) {
        const body = modalEl.querySelector('.settings-modal-body');
        bodyState = 'loading';
        body.innerHTML = '<p class="settings-loading" data-role="loading">Loading settings</p>';

        function fail(message, err) {
            bodyState = 'error';
            // Nothing a failed body shows may be saved
            bindings.length = 0;
            body.innerHTML = '<p class="settings-error">' + message +
                '<button type="button" class="settings-btn" data-role="retry">Retry</button></p>';
            // The latest tab asked for wins, and is used up by this load
            body.querySelector('[data-role="retry"]').addEventListener('click', function () {
                const hint = pendingHint || tabHint;
                pendingHint = null;
                loadBody(hint).then(afterLoad);
            });
            if (window.console) console.error('settings: ' + message, err);
        }

        return fetch('/api/settings/modal', { credentials: 'same-origin' })
            .then(function (res) {
                if (!res.ok) throw new Error('HTTP ' + res.status);
                return res.text();
            })
            .then(function (html) {
                body.innerHTML = html;
                try {
                    wire(body, tabHint);
                } catch (err) {
                    fail('Settings could not be set up.', err);
                    return;
                }
                // A tab shown without its page's values would blank them on save
                return fetchElsewhere().then(function () {
                    bodyState = 'ready';
                }, function (err) {
                    fail('Could not load settings.', err);
                });
            }, function (err) {
                fail('Could not load settings.', err);
            });
    }

    function afterLoad() {
        if (bodyState !== 'ready') return;
        showSaveError('');
        if (pendingHint && shell) {
            shell.show(window.SettingsShell.pickTab(shell.tabs(), [pendingHint]));
        }
        pendingHint = null;
        loadAll();
        baseline = serializeAll();
        baselineParts = bindings.map(function (b) { return b.serialize(); });
        modalEl.dataset.dirty = '0';
        updateDirtyUI();
    }

    function openSettings(tabHint) {
        if (!ensureEls()) return;
        backdropEl.classList.add('open');
        modalEl.classList.add('open');
        document.body.classList.add('settings-open');
        if (bodyState === 'empty' || bodyState === 'error') {
            // A hint left from a failed load must not beat this one
            pendingHint = null;
            loadBody(tabHint).then(afterLoad);
        } else if (bodyState === 'loading') {
            pendingHint = tabHint || pendingHint;
        } else if (bodyState === 'ready') {
            // A search left typed in the box would hide the tab asked for
            const search = modalEl.querySelector('#settings-search');
            if (shell && search && search.value) { search.value = ''; shell.applySearch(''); }
            if (shell && tabHint) shell.show(window.SettingsShell.pickTab(shell.tabs(), [tabHint]));
            afterLoad();
        }
        const search = modalEl.querySelector('#settings-search');
        if (search) search.focus({ preventScroll: true });
        if (window.lucide && lucide.createIcons) {
            lucide.createIcons({ root: modalEl });
        }
    }

    function closeModal() {
        if (!ensureEls()) return;
        // Focus left in the search box would swallow the next Ctrl+,
        if (document.activeElement && modalEl.contains(document.activeElement)) document.activeElement.blur();
        modalEl.classList.remove('open', 'confirm-open');
        backdropEl.classList.remove('open');
        document.body.classList.remove('settings-open');
    }

    function requestClose() {
        if (!ensureEls()) return;
        if (isDirty()) {
            modalEl.classList.add('confirm-open');
            return;
        }
        closeModal();
    }

    function confirmDiscard() { closeModal(); }
    function confirmKeepEditing() { modalEl.classList.remove('confirm-open'); }

    function saveAndClose() {
        if (!hasBindings()) { closeModal(); return; }
        const after = bindings.map(function (b) { return b.serialize(); });
        saveAll().then(function () {
            try {
                if (window.SettingsChanges) window.SettingsChanges.report(window.SettingsChanges.parse(baselineParts), window.SettingsChanges.parse(after), 'modal');
            } catch (e) {}
            try { sessionStorage.setItem('settingsSavedToast', '1'); } catch (e) {}
            // The reload below is asked for, so a running sync must not turn it
            // into a "leave site?" confirmation.
            if (window.OfflineMode && window.OfflineMode.releaseUnloadGuard) {
                window.OfflineMode.releaseUnloadGuard();
            }
            // Re-process upload results with new settings if available
            if (typeof window.reprocessUploadResults === 'function') {
                window.reprocessUploadResults();
            } else {
                window.location.reload();
            }
        }, function (err) {
            // The modal stays open with the choices made, for another try
            modalEl.classList.remove('confirm-open');
            showSaveError((err && err.message) || 'Settings could not be saved.');
        });
    }

    function showSaveError(message) {
        const el = modalEl && modalEl.querySelector('[data-role="save-error"]');
        if (!el) return;
        el.textContent = message ? message + ' Try Save again.' : '';
        el.hidden = !message;
    }

    function showSavedToast() {
        let toast = document.getElementById('settings-toast');
        if (!toast) {
            toast = document.createElement('div');
            toast.id = 'settings-toast';
            toast.className = 'settings-toast';
            document.body.appendChild(toast);
        }
        toast.textContent = 'Settings saved';
        // Force reflow so the show transition runs even if just appended
        void toast.offsetWidth;
        toast.classList.add('show');
        setTimeout(function () { toast.classList.remove('show'); }, 2000);
    }

    function consumeSavedToast() {
        try {
            if (sessionStorage.getItem('settingsSavedToast') === '1') {
                sessionStorage.removeItem('settingsSavedToast');
                showSavedToast();
            }
        } catch (e) {}
    }

    function onKeydown(e) {
        if (e.key === 'Escape' && ensureEls() && modalEl.classList.contains('open')) {
            if (modalEl.classList.contains('confirm-open')) confirmKeepEditing();
            else requestClose();
            e.preventDefault();
            return;
        }
        if ((e.ctrlKey || e.metaKey) && e.key === ',') {
            const tag = (document.activeElement && document.activeElement.tagName) || '';
            if (tag === 'INPUT' || tag === 'TEXTAREA') return;
            if (!ensureEls()) return;
            if (window.BAN && window.BAN.track) window.BAN.track('ui.key', 'settings_hotkey');
            if (!modalEl.classList.contains('open') && window.BAN && window.BAN.track) window.BAN.track('ui.settings.open', 'hotkey');
            e.preventDefault();
            openSettings();
        }
    }

    function bindModalChrome() {
        if (!ensureEls()) return;
        backdropEl.addEventListener('click', requestClose);
        modalEl.querySelectorAll('[data-role="close"]').forEach(function (el) {
            el.addEventListener('click', requestClose);
        });
        const saveBtn = modalEl.querySelector('[data-role="save"]');
        if (saveBtn) saveBtn.addEventListener('click', saveAndClose);
        const cancelBtn = modalEl.querySelector('[data-role="cancel"]');
        if (cancelBtn) cancelBtn.addEventListener('click', requestClose);
        modalEl.querySelectorAll('[data-role="confirm-save"]').forEach(function (el) {
            el.addEventListener('click', saveAndClose);
        });
        modalEl.querySelectorAll('[data-role="confirm-discard"]').forEach(function (el) {
            el.addEventListener('click', confirmDiscard);
        });
        modalEl.querySelectorAll('[data-role="confirm-keep"]').forEach(function (el) {
            el.addEventListener('click', confirmKeepEditing);
        });
        const body = modalEl.querySelector('.settings-modal-body');
        if (body) {
            body.addEventListener('change', updateDirtyUI);
            body.addEventListener('input', updateDirtyUI);
        }
    }

    // ?settings=1 opens the page's tab; ?settings=<tab> opens that one.
    function openFromQuery() {
        const params = new URLSearchParams(window.location.search);
        if (!params.has('settings')) return;
        const tab = window.SettingsShell ? window.SettingsShell.tabFromQuery(window.location.search) : null;
        params.delete('settings');
        const q = params.toString();
        const cleaned = window.location.pathname + (q ? '?' + q : '') + window.location.hash;
        window.history.replaceState(null, '', cleaned);
        if (window.BAN && window.BAN.track) window.BAN.track('ui.settings.open', 'param');
        setTimeout(function () { openSettings(tab); }, 0);
    }

    function init() {
        bindModalChrome();
        if (ensureEls()) openFromQuery();
        consumeSavedToast();
    }

    // Loaded on demand (js/settings-loader.js), usually after the document is in
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
    document.addEventListener('keydown', onKeydown);

    // Globals used by the nav gear's inline onclick fallback, and by the
    // loader, which held them until now.
    window.openSettings = openSettings;
    window.closeSettings = closeModal;

    // A section whose control needs more than a cookie write registers its own
    // binding: offline mode has a service worker to install before it is on.
    window.Settings = { register: addBinding };
})();
