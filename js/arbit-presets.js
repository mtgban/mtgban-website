// The arbitrage pages' filter presets: the filter bar saved under a name and
// picked from the Preset select. Kept in localStorage, which user-state.js
// syncs to the reader's other devices; one list for Arbit and Reverse, one
// for Global, as for the saved filters. A store can have a preset pinned,
// which it opens on. arbit.html sets window.BAN_ARBIT.
(function () {
    var cfg = window.BAN_ARBIT || {};

    var KEY = 'mtgban_arbit_presets';
    // How many presets a page group keeps, and how long a name runs
    var CAP = 10;
    var NAME_MAX = 40;
    // A deleted preset stays behind as {id, del, savedAt} for this long, so
    // the delete syncs to other devices rather than the preset coming back.
    var TOMB_TTL_MS = 30 * 24 * 60 * 60 * 1000;
    var SEL_KEY = 'mtgban_arbit_selected_preset';

    var group = cfg.cookie === 'GlobalFilters' ? 'global' : 'arbit';
    // Pins are per page, as a store buys on reverse what it sells on arbit
    var mode = cfg.mode || group;
    // What each store opens on, {"<mode>:<source>": {id, t}}, which
    // user-state.js merges entry by entry.
    var PINS_KEY = 'mtgban_arbit_pins';

    // The built-in preset: the page's own defaults. It is never stored, so
    // nothing can overwrite, rename or delete it, and its name is reserved.
    var DEFAULT = { id: 'default', name: 'Default', q: 'f=1' };

    // When a preset is saved or deleted, on the server's clock once a sync
    // has read it (user-state.js), which the reader's devices share.
    function now() {
        return window.UserState ? window.UserState.now() : Date.now();
    }

    function reserved(name) { return String(name).trim().toLowerCase() === DEFAULT.name.toLowerCase(); }

    function byName(a, b) {
        var x = a.name.toLowerCase(), y = b.name.toLowerCase();
        return x < y ? -1 : x > y ? 1 : 0;
    }

    function readRaw() {
        try {
            var list = JSON.parse(localStorage.getItem(KEY) || '[]');
            return Array.isArray(list) ? list.filter(function (p) { return p && p.id; }) : [];
        } catch (e) {
            return [];
        }
    }

    function readAll() {
        return readRaw().filter(function (p) {
            return !p.del && p.name && typeof p.q === 'string' && (p.group === 'arbit' || p.group === 'global');
        });
    }

    // tombstones keeps the unexpired deletes of ids not live in list.
    function tombstones(list) {
        var live = {}, at = now();
        list.forEach(function (p) { live[p.id] = true; });
        return readRaw().filter(function (p) { return p.del && !live[p.id] && at - (p.savedAt || 0) <= TOMB_TTL_MS; });
    }

    // A full or missing store drops the write.
    function writeAll(list, deleted) {
        list.sort(byName);
        var tombs = tombstones(list);
        if (deleted) tombs.push({ id: deleted, del: true, savedAt: now() });
        try {
            localStorage.setItem(KEY, JSON.stringify(list.concat(tombs)));
            return true;
        } catch (e) {
            return false;
        }
    }

    function newId() { return 'p_' + Math.random().toString(36).slice(2, 10); }

    var store = {
        // list is this page group's presets, by name.
        list: function () {
            return readAll().filter(function (p) { return p.group === group; }).sort(byName);
        },
        save: function (p) {
            var all = readAll();
            var idx = -1;
            for (var i = 0; i < all.length; i++) if (all[i].id === p.id) idx = i;
            var rec = { id: p.id || newId(), name: String(p.name).slice(0, NAME_MAX), savedAt: now(), group: group, q: String(p.q) };
            if (idx >= 0) {
                all[idx] = rec;
            } else if (store.list().length >= CAP) {
                return { ok: false, reason: 'cap' };
            } else {
                all.push(rec);
            }
            return writeAll(all) ? { ok: true, preset: rec } : { ok: false, reason: 'storage' };
        },
        // rename and remove return 'missing' for an id that is gone, else
        // whether storage took the write.
        rename: function (id, name) {
            var all = readAll(), hit = false;
            all.forEach(function (p) {
                if (p.id === id) { p.name = String(name).slice(0, NAME_MAX); p.savedAt = now(); hit = true; }
            });
            return hit ? writeAll(all) : 'missing';
        },
        remove: function (id) {
            var all = readAll(), next = all.filter(function (p) { return p.id !== id; });
            return next.length !== all.length ? writeAll(next, id) : 'missing';
        },
    };

    function readPins() {
        try {
            var o = JSON.parse(localStorage.getItem(PINS_KEY) || '{}');
            return o && typeof o === 'object' && !Array.isArray(o) ? o : {};
        } catch (e) {
            return {};
        }
    }

    function writePin(key, entry) {
        var all = readPins();
        all[key] = entry;
        try {
            localStorage.setItem(PINS_KEY, JSON.stringify(all));
            return true;
        } catch (e) {
            return false;
        }
    }

    var pins = {
        // get is the preset source opens on, null where none is pinned or
        // the pinned one was deleted.
        get: function (source) {
            var e = readPins()[mode + ':' + source];
            if (!e || typeof e.id !== 'string') return null;
            if (e.id === DEFAULT.id) return DEFAULT;
            var hit = null;
            store.list().forEach(function (p) { if (p.id === e.id) hit = p; });
            return hit;
        },
        set: function (source, id) { return writePin(mode + ':' + source, { id: id, t: now() }); },
        // any is whether a store the picker offers has a preset pinned.
        any: function () {
            return Object.keys(readPins()).some(function (k) {
                var source = k.slice(mode.length + 1);
                if (k.indexOf(mode + ':') !== 0) return false;
                if (cfg.sources && cfg.sources.indexOf(source) < 0) return false;
                return !!pins.get(source);
            });
        },
    };

    // normalize is a query as this page applies it: without the marker,
    // sort and save time, the keys the page does not apply, and every key at
    // the page's default, in key order. Two queries filtering this page the
    // same normalize the same.
    function normalize(q) {
        var ignored = cfg.ignored || [], defaults = cfg.defaults || {};
        var out = [];
        new URLSearchParams(q || '').forEach(function (v, k) {
            if (k === 'f' || k === 'sort' || k === 't') return;
            if (ignored.indexOf(k) >= 0) return;
            if (Object.prototype.hasOwnProperty.call(defaults, k) && defaults[k] === v) return;
            out.push([k, v]);
        });
        out.sort(function (a, b) { return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0; });
        return new URLSearchParams(out).toString();
    }

    // findMatch is the preset filtering as q does, the page's own state where
    // q is not given, preferId's where it is one.
    function findMatch(presets, preferId, q) {
        var page = normalize(q === undefined ? cfg.query : q);
        var hit = null;
        presets.forEach(function (p) {
            if (normalize(p.q) !== page) return;
            if (!hit || p.id === preferId) hit = p;
        });
        return hit;
    }

    // decideSave picks empty, duplicate, update or create, in that order, for
    // saving the filters q (the page's own where not given).
    function decideSave(name, presets, selectedId, q) {
        name = String(name || '').trim();
        if (!name) return { action: 'empty' };
        if (reserved(name)) return { action: 'reserved' };
        var named = null;
        presets.forEach(function (p) { if (p.name.toLowerCase() === name.toLowerCase()) named = p; });
        var same = findMatch(presets, selectedId, q);
        if (!same && normalize(q === undefined ? cfg.query : q) === '') same = DEFAULT;
        if (same && (!named || same.id !== named.id)) return { action: 'duplicate', preset: same };
        if (named) return { action: 'update', preset: named };
        return { action: 'create' };
    }

    // formState is the filter bar's form as the query the server would write
    // for it once applied (arbitState.values): a picker with every box
    // ticked left out, the others as one list in box order, numbers as
    // numbers, and the toggles the bar shows as 1 or 0.
    function formState(form) {
        var params = [['f', '1']];
        Array.prototype.forEach.call(form.querySelectorAll('[data-pick]'), function (group) {
            var boxes = Array.prototype.slice.call(group.querySelectorAll('input[type=checkbox]'));
            if (!boxes.length || boxes.every(function (b) { return b.checked; })) return;
            params.push([boxes[0].name, boxes.filter(function (b) { return b.checked; }).map(function (b) { return b.value; }).join(',')]);
        });
        Array.prototype.forEach.call(form.querySelectorAll('input[type=number]'), function (input) {
            var n = Number(input.value);
            if (input.value !== '' && isFinite(n)) params.push([input.name, String(n)]);
        });
        var shown = form.querySelector('input[name=toggles_on]');
        (shown ? shown.value.split(',') : []).forEach(function (key) {
            var box = key ? form.querySelector('input[type=checkbox][name="' + key + '"]') : null;
            if (box) params.push([key, box.checked ? '1' : '0']);
        });
        // A limit left empty keeps the saved value carried beside it
        Array.prototype.forEach.call(form.querySelectorAll('input[data-limit]'), function (carry) {
            var typed = form.querySelector('input[type=number][name="' + carry.name + '"]');
            if (!typed || typed.value === '') params.push([carry.name, carry.value]);
        });
        // The settings of options greyed for this source, kept as they were
        Array.prototype.forEach.call(form.querySelectorAll('input[data-carry]'), function (input) {
            params.push([input.name, input.value]);
        });
        params.sort(function (a, b) { return a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0; });
        return new URLSearchParams(params).toString();
    }

    // presetURL is the page, or source on it, with a preset's filters and
    // the page's own sort.
    function presetURL(p, source) {
        var sort = cfg.sort ? '&sort=' + encodeURIComponent(cfg.sort) : '';
        return '?source=' + encodeURIComponent(source || cfg.source || '') + '&' + p.q + sort;
    }

    // resetURL is the page back on a preset's own filters, as Restore
    // defaults is on the page's: without the sort, and marked for the count.
    function resetURL(p) {
        return '?source=' + encodeURIComponent(cfg.source || '') + '&' + p.q + '&reset=1';
    }

    // storeURL is where the store picker's link goes: the store's pinned
    // preset, else the reader's saved filters where this store's pin would
    // otherwise ride along, else the link as it is.
    function storeURL(link) {
        var at = link.indexOf('?');
        var source = at < 0 ? '' : new URLSearchParams(link.slice(at + 1)).get('source');
        if (!source) return link;
        var p = pins.get(source);
        if (p) return link.slice(0, at) + presetURL(p, source);
        return pins.get(cfg.source) ? link.slice(0, at) + '?source=' + encodeURIComponent(source) : link;
    }

    // pinnedStore is whether storeURL(link) lands on the store's pinned preset.
    function pinnedStore(link) {
        var at = link.indexOf('?');
        var source = at < 0 ? '' : new URLSearchParams(link.slice(at + 1)).get('source');
        return !!source && !!pins.get(source);
    }

    // openPinned sends a store reached without filters of its own, as from
    // the navbar, to its pinned preset, and says whether it did.
    function openPinned() {
        if (!cfg.cookie || !cfg.source) return false;
        if (new URLSearchParams(window.location.search || '').has('f')) return false;
        var p = pins.get(cfg.source);
        if (!p || normalize(p.q) === normalize(cfg.query)) return false;
        var url = sameSiteURL(presetURL(p));
        if (!url) return false;
        if (window.BAN && window.BAN.track) window.BAN.track('ui.arbit.pin_auto');
        window.location.replace(url);
        return true;
    }

    // apply opens the page on a preset, saving it as the reader's filters
    // with the page's sort, as Apply would. A preset is read back out of
    // storage, which anything on the origin can write, so the URL is
    // checked (utils.js) rather than trusted before it becomes a navigation.
    function apply(p) {
        var url = sameSiteURL(presetURL(p));
        if (!url) return;
        var sort = cfg.sort ? '&sort=' + encodeURIComponent(cfg.sort) : '';
        if (window.ArbitFilters) window.ArbitFilters.save(p.q + sort);
        window.location.href = url;
    }

    var mountedRender = null;

    // refresh redraws the select, e.g. after a sync wrote the list.
    function refresh() { if (mountedRender) mountedRender(); }

    function mount(doc) {
        function el(id) { return doc.getElementById(id); }
        var box = el('arbPresetBox'), select = el('arbPresetSelect');
        if (!box || !select || !cfg.cookie) return;
        var controls = el('arbPresetControls'), note = el('arbPresetNote');
        var toggle = el('arbPresetSaveToggle'), saveRow = el('arbPresetSaveRow');
        var nameInput = el('arbPresetName'), saveBtn = el('arbPresetSave'), cancelBtn = el('arbPresetCancel');
        var renameBtn = el('arbPresetRename'), deleteBtn = el('arbPresetDelete');
        var pinBtn = el('arbPresetPin');
        // The preset the page shows, which the pin button pins
        var pinnable = null;
        var form = el('arbFilters');
        // Restore defaults, and where it goes with no preset selected
        var resetLink = el('arbFilterReset');
        var pageDefaults = resetLink ? resetLink.getAttribute('href') : '';
        box.hidden = false;
        if (controls) controls.hidden = false;

        function say(s) { if (note) note.textContent = s; }

        var selectedId = null;
        try { selectedId = sessionStorage.getItem(SEL_KEY); } catch (e) { /* ignore */ }
        function setSelected(id) {
            selectedId = id;
            try {
                if (id) sessionStorage.setItem(SEL_KEY, id);
                else sessionStorage.removeItem(SEL_KEY);
            } catch (e) { /* ignore */ }
        }
        // Once stores are pinned, a store was opened on its own pin, not the
        // preset picked on the store before
        if (pins.any()) {
            var own = pins.get(cfg.source);
            setSelected(own && own !== DEFAULT ? own.id : null);
        }

        // A preset saves the bar as it stands: the page's own state, or the
        // form's where it holds edits not yet applied, which saving applies.
        var formQuery = window.ArbitFilters && window.ArbitFilters.formQuery;
        var loaded = form && formQuery ? formQuery(form) : '';
        function dirty() { return !!(form && formQuery && formQuery(form) !== loaded); }
        function wanted() { return dirty() ? formState(form) : cfg.query; }

        // The name as a save keeps it, should the input's maxlength not hold
        function typedName() { return nameInput ? nameInput.value.trim().slice(0, NAME_MAX) : ''; }

        var renderedKey = null;
        function render() {
            var presets = store.list();
            var match = findMatch(presets, selectedId);
            if (match) setSelected(match.id);
            var selected = null;
            presets.forEach(function (p) { if (p.id === selectedId) selected = p; });
            var pinned = pins.get(cfg.source);
            function label(p) {
                var tags = [];
                if (pinned && p.id === pinned.id) tags.push('pinned');
                if (selected && p.id === selected.id && !match) tags.push('modified');
                return p.name + (tags.length ? ' (' + tags.join(', ') + ')' : '');
            }
            var rows = [['', 'Presets'], [DEFAULT.id, label(DEFAULT)]];
            presets.forEach(function (p) { rows.push([p.id, label(p)]); });
            var atDefault = !match && normalize(cfg.query) === '';
            var want = selected ? selected.id : atDefault ? DEFAULT.id : '';
            // Rebuilding closes an open dropdown, so skip it when nothing would change.
            var key = JSON.stringify([rows, want]);
            if (key !== renderedKey || select.value !== want) {
                renderedKey = key;
                select.innerHTML = '';
                rows.forEach(function (r) {
                    var o = doc.createElement('option');
                    o.value = r[0];
                    o.textContent = r[1];
                    // The placeholder labels the menu, as "Jump to…" does
                    // beside it, and is not a choice
                    if (!r[0]) o.disabled = true;
                    if (r[0] === want) o.selected = true;
                    select.appendChild(o);
                });
            }
            if (pinBtn) {
                pinnable = match || (atDefault ? DEFAULT : null);
                var isPinned = !!(pinnable && pinned && pinnable.id === pinned.id);
                pinBtn.setAttribute('aria-disabled', !pinnable || isPinned ? 'true' : 'false');
                pinBtn.classList.toggle('arb-preset-pinned', isPinned);
                var tip = isPinned ? pinnable.name + ' is pinned to this store' :
                    pinnable ? 'Pin ' + pinnable.name + ' to this store' : 'Pick a preset to pin';
                // tooltips.js holds the title aside while it shows it
                if (tip !== (pinBtn.getAttribute('title') || pinBtn.getAttribute('data-ban-title'))) pinBtn.setAttribute('title', tip);
            }
            // The selected preset's own filters are its defaults
            if (resetLink) resetLink.setAttribute('href', (selected && sameSiteURL(resetURL(selected))) || pageDefaults);
            if (renameBtn) renameBtn.disabled = !selected;
            if (deleteBtn) deleteBtn.disabled = !selected;
            if (saveBtn && saveRow && !saveRow.hidden) {
                var d = decideSave(typedName(), presets, selectedId, wanted());
                saveBtn.textContent = d.action === 'update' ? 'Update ' + d.preset.name : 'Save';
            }
        }

        function applyForm() {
            if (form.requestSubmit) form.requestSubmit();
            else form.submit();
        }

        function closeSaveRow() {
            if (!saveRow) return;
            saveRow.hidden = true;
            if (toggle) toggle.setAttribute('aria-expanded', 'false');
        }

        select.addEventListener('change', function () {
            var hit = select.value === DEFAULT.id ? DEFAULT : null;
            store.list().forEach(function (p) { if (p.id === select.value) hit = p; });
            if (!hit) { setSelected(null); render(); return; }
            setSelected(hit === DEFAULT ? null : hit.id);
            if (window.BAN && window.BAN.track) window.BAN.track('ui.arbit.preset', 'apply');
            apply(hit);
        });

        if (pinBtn) pinBtn.addEventListener('click', function () {
            if (pinBtn.getAttribute('aria-disabled') === 'true' || !pinnable) return;
            if (!pins.set(cfg.source, pinnable.id)) say('Could not pin: browser storage is unavailable');
            else if (window.BAN && window.BAN.track) window.BAN.track('ui.arbit.preset', 'pin');
            render();
        });

        if (toggle) toggle.addEventListener('click', function () {
            var opening = saveRow.hidden;
            saveRow.hidden = !opening;
            toggle.setAttribute('aria-expanded', opening ? 'true' : 'false');
            if (!opening) return;
            var sel = null;
            store.list().forEach(function (p) { if (p.id === selectedId) sel = p; });
            nameInput.value = sel ? sel.name : '';
            nameInput.focus();
            render();
        });
        if (cancelBtn) cancelBtn.addEventListener('click', function () {
            closeSaveRow();
            if (toggle) toggle.focus();
        });
        if (nameInput) {
            nameInput.addEventListener('keydown', function (e) {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    if (saveBtn) saveBtn.click();
                } else if (e.key === 'Escape') {
                    closeSaveRow();
                    if (toggle) toggle.focus();
                }
            });
            nameInput.addEventListener('input', render);
        }

        if (saveBtn) saveBtn.addEventListener('click', function () {
            var unapplied = dirty();
            var q = wanted();
            var presets = store.list();
            var name = typedName();
            var d = decideSave(name, presets, selectedId, q);
            if (d.action === 'empty') { say('Give the preset a name'); return; }
            if (d.action === 'reserved') { say('Default is built in; pick another name'); return; }
            if (d.action === 'duplicate') {
                say('Already saved as ' + d.preset.name);
                setSelected(d.preset.id);
                // Edits that make an existing preset are applied, as a save
                // would, so the page shows that preset rather than modified
                if (unapplied) {
                    applyForm();
                    return;
                }
                render();
                return;
            }
            var r = store.save({ id: d.action === 'update' ? d.preset.id : undefined, name: name, q: q });
            if (!r.ok) {
                say(r.reason === 'cap' ? 'You can keep ' + CAP + ' presets; delete one first' : 'Could not save: browser storage is unavailable');
                return;
            }
            if (window.BAN && window.BAN.track) window.BAN.track('ui.arbit.preset', d.action === 'update' ? 'save' : 'save_as');
            setSelected(r.preset.id);
            closeSaveRow();
            say((d.action === 'update' ? 'Updated ' : 'Saved ') + r.preset.name);
            // The page shows what was just saved rather than calling it modified
            if (unapplied) {
                applyForm();
                return;
            }
            render();
        });

        // Another tab or device deleted the preset while a prompt was open.
        function gone() {
            say('That preset no longer exists');
            setSelected(null);
            render();
        }

        if (renameBtn) renameBtn.addEventListener('click', function () {
            var presets = store.list(), sel = null;
            presets.forEach(function (p) { if (p.id === selectedId) sel = p; });
            if (!sel) return;
            var name = window.prompt ? window.prompt('Rename preset', sel.name) : null;
            if (!name || !name.trim()) return;
            name = name.trim().slice(0, NAME_MAX);
            if (reserved(name)) { say('Default is built in; pick another name'); return; }
            var clash = null;
            presets.forEach(function (p) { if (p.id !== sel.id && p.name.toLowerCase() === name.toLowerCase()) clash = p; });
            if (clash) { say('A preset named ' + clash.name + ' already exists'); return; }
            var r = store.rename(sel.id, name);
            if (r === 'missing') { gone(); return; }
            if (!r) { say('Could not rename: browser storage is unavailable'); return; }
            if (window.BAN && window.BAN.track) window.BAN.track('ui.arbit.preset', 'rename');
            render();
        });

        if (deleteBtn) deleteBtn.addEventListener('click', function () {
            var sel = null;
            store.list().forEach(function (p) { if (p.id === selectedId) sel = p; });
            if (!sel) return;
            if (window.confirm && !window.confirm('Delete preset ' + sel.name + '?')) return;
            var r = store.remove(sel.id);
            if (r === 'missing') { gone(); return; }
            if (!r) { say('Could not delete: browser storage is unavailable'); return; }
            if (window.BAN && window.BAN.track) window.BAN.track('ui.arbit.preset', 'delete');
            setSelected(null);
            render();
        });

        if (form) {
            form.addEventListener('change', render);
            form.addEventListener('input', render);
        }
        // Back from a picked preset, a page the browser kept shows the select
        // as it was left: draw it again for the filters this page shows.
        window.addEventListener('pageshow', function (e) {
            if (!e.persisted) return;
            setSelected(null);
            render();
        });
        mountedRender = render;
        render();
    }

    window.ArbitPresets = {
        store: store, pins: pins, normalize: normalize, findMatch: findMatch, decideSave: decideSave, formState: formState,
        presetURL: presetURL, storeURL: storeURL, pinnedStore: pinnedStore, apply: apply, mount: mount, refresh: refresh,
    };
    if (!openPinned()) mount(document);
})();
