// The admin page's scripts. admin.html sets window.BAN_ADMIN where it draws
// the JSON editors.

// The scraper rows render with the status the server can answer for free
// (has data / has none). Whether a refresh is running lives at GitHub, so it
// is fetched after paint and folded in here rather than holding the page.
(function () {
    var rows = document.querySelectorAll('tr[data-tag]');
    if (!rows.length) {
        return;
    }
    fetch('?workflows=1', {credentials: 'same-origin'})
        .then(function (resp) {
            return resp.ok ? resp.json() : null;
        })
        .then(function (data) {
            if (!data || !data.running) {
                return;
            }
            var running = {};
            data.running.forEach(function (name) {
                running[name] = true;
            });
            rows.forEach(function (row) {
                if (!running[row.getAttribute('data-tag')]) {
                    return;
                }
                var cell = row.querySelector('.admin-status-icon');
                if (cell) {
                    cell.textContent = '🔶';
                    cell.title = 'refresh running';
                }
            });
        })
        .catch(function () {
            // Status stays as rendered; the dashboard is still usable.
        });
})();

window.__jsonEditors = window.__jsonEditors || {};

function switchTab(btn, panelId) {
    document.querySelectorAll('.admin-tab').forEach(function(t) { t.classList.remove('active'); });
    document.querySelectorAll('.admin-panel').forEach(function(p) { p.classList.remove('active'); });
    btn.classList.add('active');
    document.getElementById('panel-' + panelId).classList.add('active');
    if (panelId === 'files') {
        showFile(document.querySelector('.admin-file-link.active').dataset.file);
        return;
    }
    history.replaceState(null, '', '?page=' + panelId);
}

function showFile(name) {
    document.querySelectorAll('.admin-file').forEach(function(f) {
        f.classList.toggle('active', f.id === 'file-' + name);
    });
    document.querySelectorAll('.admin-file-link').forEach(function(l) {
        l.classList.toggle('active', l.dataset.file === name);
    });
    history.replaceState(null, '', '?page=' + name);
    var editor = window.__jsonEditors[name];
    if (editor) {
        setTimeout(function() { editor.refresh(); }, 0);
    }
}

function formatEditorByName(name) {
    var editor = window.__jsonEditors[name];
    if (!editor) return;
    try {
        var obj = JSON.parse(editor.getValue());
        editor.setValue(JSON.stringify(obj, null, 4));
    } catch(e) {
        alert("Invalid JSON: " + e.message);
    }
}

function initJSONEditor(opts) {
    var textarea = document.getElementById(opts.textareaId);
    var host = document.getElementById(opts.editorId);
    var form = document.getElementById(opts.formId);
    if (!textarea || !host || !form) return null;

    var isDark = document.body.classList.contains("dark-theme");
    var initialValue = textarea.value;
    try { initialValue = JSON.stringify(JSON.parse(initialValue), null, 4); } catch(e) {}

    var editor = CodeMirror(host, {
        value: initialValue,
        mode: "application/json",
        theme: isDark ? "dracula" : "default",
        lineNumbers: true,
        matchBrackets: true,
        autoCloseBrackets: true,
        tabSize: 4,
        indentWithTabs: false,
        viewportMargin: Infinity,
        readOnly: !!opts.readOnly
    });
    editor.setSize("100%", "600px");

    // Dirty tracking: enable the matching Update button only when the editor
    // differs from the last-saved baseline, and feed the unsaved-changes guard.
    // A read-only editor has nowhere to save to, so it is never dirty.
    if (!opts.readOnly) {
        var baseline = editor.getValue();
        var updateBtn = opts.name ? document.querySelector('[data-update-for="' + opts.name + '"]') : null;
        var refreshDirty = function() {
            editor.__dirty = editor.getValue() !== baseline;
            if (updateBtn) updateBtn.disabled = !editor.__dirty;
        };
        editor.on("change", refreshDirty);
        refreshDirty();

        form.addEventListener("submit", function() {
            textarea.value = editor.getValue();
            // Submitting saves this editor; clear its dirty flag so the
            // beforeunload guard does not fire on the resulting reload.
            baseline = editor.getValue();
            editor.__dirty = false;
        });
    }

    new MutationObserver(function() {
        var dark = document.body.classList.contains("dark-theme");
        editor.setOption("theme", dark ? "dracula" : "default");
    }).observe(document.body, {attributes: true, attributeFilter: ["class"]});

    return editor;
}

// Warn before leaving the page (navigation, refresh, close) when any editor
// has unsaved changes. Applies to every JSON editor on the page.
window.addEventListener("beforeunload", function(e) {
    var dirty = Object.keys(window.__jsonEditors).some(function(k) {
        var ed = window.__jsonEditors[k];
        return ed && ed.__dirty;
    });
    if (dirty) {
        e.preventDefault();
        e.returnValue = "";
    }
});

// Render UTC timestamps in the browser's local time. Hovering shows the UTC
// time as a tooltip; on a touch screen, with no hover, a tap toggles to it.
(function() {
    var hover = window.matchMedia && window.matchMedia('(hover: hover)').matches;
    var MONTHS = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
    function p(n) { return n < 10 ? '0' + n : '' + n; }
    function fmt(d, utc, withSeconds) {
        var mo = utc ? d.getUTCMonth() : d.getMonth();
        var day = utc ? d.getUTCDate() : d.getDate();
        var h = utc ? d.getUTCHours() : d.getHours();
        var mi = utc ? d.getUTCMinutes() : d.getMinutes();
        var se = utc ? d.getUTCSeconds() : d.getSeconds();
        var s = MONTHS[mo] + ' ' + p(day) + ' ' + p(h) + ':' + p(mi);
        if (withSeconds) s += ':' + p(se);
        return s;
    }
    document.querySelectorAll('time.admin-localtime').forEach(function(el) {
        var iso = el.getAttribute('datetime');
        if (!iso) return;
        var d = new Date(iso);
        if (isNaN(d.getTime())) return;
        // Table cells use a seconds-precise stamp; the status banner does not.
        var withSeconds = el.closest('td') !== null;
        var local = fmt(d, false, withSeconds);
        var utc = fmt(d, true, withSeconds) + ' UTC';
        if (hover) {
            el.textContent = local;
            el.title = utc;
            return;
        }

        // Stack both labels in the same grid cell so the element always sizes
        // to the wider (UTC) text. Toggling visibility never reflows the layout
        // — no width measurement, so web-font load timing can't throw it off.
        el.textContent = '';
        el.style.display = 'inline-grid';
        el.style.cursor = 'pointer';
        var localSpan = document.createElement('span');
        var utcSpan = document.createElement('span');
        [localSpan, utcSpan].forEach(function(s) {
            s.style.gridArea = '1 / 1';
            s.style.whiteSpace = 'nowrap';
        });
        localSpan.textContent = local;
        utcSpan.textContent = utc;
        utcSpan.style.visibility = 'hidden';
        el.appendChild(localSpan);
        el.appendChild(utcSpan);

        el.dataset.showing = 'local';
        el.addEventListener('click', function() {
            var toUtc = el.dataset.showing === 'local';
            localSpan.style.visibility = toUtc ? 'hidden' : 'visible';
            utcSpan.style.visibility = toUtc ? 'visible' : 'hidden';
            el.dataset.showing = toUtc ? 'utc' : 'local';
        });
    });
})();

// Click a header to sort its table on that column, and again to reverse.
// Text compares as text and Entries as a number; Last Update compares the
// time behind the cell rather than the local-time words written over it.
//
// A name opens A to Z. A number or a date opens biggest first: the most
// entries and the freshest update are what a header like that is clicked
// to find, and the smallest is what the second click is for.
(function() {
    document.querySelectorAll('table.admin-table[data-sortable]').forEach(function(table) {
        var body = table.tBodies[0];
        if (!body) return;
        var headers = table.querySelectorAll('thead th');
        headers.forEach(function(th, col) {
            th.addEventListener('click', function() {
                var numeric = th.dataset.sort === 'number';
                var first = body.rows[0] && body.rows[0].cells[col];
                var dated = !!(first && first.querySelector('time[datetime]'));
                var current = th.getAttribute('aria-sort');
                var asc = current ? current === 'descending' : !(numeric || dated);
                headers.forEach(function(other) { other.removeAttribute('aria-sort'); });
                th.setAttribute('aria-sort', asc ? 'ascending' : 'descending');

                var keyOf = function(row) {
                    var cell = row.cells[col];
                    if (!cell) return numeric ? 0 : '';
                    var time = cell.querySelector('time[datetime]');
                    var text = time ? time.getAttribute('datetime') : cell.textContent.trim();
                    return numeric ? (parseFloat(text) || 0) : text.toLowerCase();
                };
                var rows = Array.prototype.slice.call(body.rows);
                rows.sort(function(a, b) {
                    var ka = keyOf(a), kb = keyOf(b);
                    var cmp = numeric ? ka - kb : (ka < kb ? -1 : ka > kb ? 1 : 0);
                    return asc ? cmp : -cmp;
                });
                rows.forEach(function(row) { body.appendChild(row); });
            });
        });
    });
})();

// The JSON editors and the key-override builder, on a page that has them.
if (window.BAN_ADMIN) (function() {
    var cfg = initJSONEditor({ name: "config", textareaId: "textArea", editorId: "configEditor", formId: "configForm" });
    if (cfg) window.__jsonEditors["config"] = cfg;

    var ckpt = initJSONEditor({ name: "checkpoints", textareaId: "checkpointsTextArea", editorId: "checkpointsEditor", formId: "checkpointsForm" });
    if (ckpt) window.__jsonEditors["checkpoints"] = ckpt;
    var acle = initJSONEditor({ name: "acl", textareaId: "aclTextArea", editorId: "aclEditor", formId: "aclForm" });
    if (acle) window.__jsonEditors["acl"] = acle;
    var aff = initJSONEditor({ name: "affiliates", textareaId: "affiliatesTextArea", editorId: "affiliatesEditor", formId: "affiliatesForm" });
    if (aff) window.__jsonEditors["affiliates"] = aff;
    var dse = initJSONEditor({ name: "datasets", textareaId: "datasetsTextArea", editorId: "datasetsEditor", formId: "datasetsForm", readOnly: window.BAN_ADMIN.datasetsReadOnly });
    if (dse) window.__jsonEditors["datasets"] = dse;
    var infra = initJSONEditor({ name: "infrastructure", textareaId: "infrastructureTextArea", editorId: "infrastructureEditor", formId: "infrastructureForm", readOnly: window.BAN_ADMIN.infrastructureReadOnly });
    if (infra) window.__jsonEditors["infrastructure"] = infra;

    var ovr = initJSONEditor({ name: "overrides", textareaId: "keyOverridesTextArea", editorId: "overridesEditor", formId: "overridesForm" });
    if (ovr) window.__jsonEditors["overrides"] = ovr;

    // Key Overrides builder: store, section (retail/buylist), the wrong card and
    // the candidate printings are all rendered server-side from the search Fix
    // link. Here we track which correct printing is clicked and merge the entry
    // into the JSON editor under store → kind — no card-search endpoint involved.
    var storeSel = document.getElementById("ovrStore");
    var kindEl = document.getElementById("ovrKind");
    var addBtn = document.getElementById("ovrAdd");
    var wrongEl = document.getElementById("ovrWrong");
    var candidates = document.getElementById("ovrCandidates");
    if (storeSel && kindEl && addBtn && wrongEl && candidates) {
        var selected = null;
        // Enable Add only once both a store and a printing are chosen, so the
        // requirement is visible instead of surfacing as an easily-missed alert.
        function updateAddState() {
            addBtn.disabled = !(storeSel.value && selected);
            addBtn.title = addBtn.disabled ? "Pick a store and a printing first" : "";
        }
        candidates.querySelectorAll(".uuid-result").forEach(function(li) {
            li.addEventListener("click", function() {
                if (selected) selected.classList.remove("selected");
                selected = li;
                li.classList.add("selected");
                updateAddState();
            });
        });
        storeSel.addEventListener("change", updateAddState);
        updateAddState();

        addBtn.addEventListener("click", function() {
            var store = storeSel.value;
            if (!store) { alert("Pick a store first."); return; }
            if (!selected) { alert("Pick the correct printing."); return; }
            var kind = kindEl.value || "retail";
            var wrongUuid = wrongEl.getAttribute("data-uuid");
            var correctUuid = selected.getAttribute("data-uuid");
            var editor = window.__jsonEditors["overrides"];
            if (!editor) return;
            var obj;
            try { obj = JSON.parse(editor.getValue() || "{}"); }
            catch (e) { alert("The JSON is currently invalid; fix it before adding."); return; }
            if (typeof obj !== "object" || obj === null || Array.isArray(obj)) obj = {};
            if (typeof obj[store] !== "object" || obj[store] === null || Array.isArray(obj[store])) obj[store] = {};
            if (typeof obj[store][kind] !== "object" || obj[store][kind] === null || Array.isArray(obj[store][kind])) obj[store][kind] = {};
            var kindMap = obj[store][kind];
            // Warn on chains within this store+section: the wrong card is already
            // a target (X → wrong), or the correct card is itself remapped
            // (correct → Y). Both are ambiguous when applied at load.
            var chain = null;
            if (Object.prototype.hasOwnProperty.call(kindMap, correctUuid)) {
                chain = "the correct card " + correctUuid + " is itself remapped (→ " + kindMap[correctUuid] + ") in " + store + "/" + kind;
            } else {
                for (var k in kindMap) {
                    if (kindMap[k] === wrongUuid) {
                        chain = "the wrong card " + wrongUuid + " is already the target of " + k + " → " + wrongUuid + " in " + store + "/" + kind;
                        break;
                    }
                }
            }
            if (chain && !confirm("Chained override: " + chain + ".\nThis is ambiguous at load. Add anyway?")) return;
            kindMap[wrongUuid] = correctUuid;
            editor.setValue(JSON.stringify(obj, null, 4));
            // Persist immediately: submitting saves to B2 (validating targets)
            // and reloads the affected scrapers, then reloads this page.
            document.getElementById("overridesForm").requestSubmit();
        });
    }
})();
