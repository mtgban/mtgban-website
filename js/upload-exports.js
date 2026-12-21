var resExportFields = ["res_download", "res_estimate", "res_deckbox", "res_tcgplayer_csv"];

// The exportable result rows for a category: 'singles', 'sealed', or 'all'
// (both actionable blocks, never the Not Found block).
function exportRows(category) {
    var views = document.querySelector('.ures-views');
    var sel = '.ures-table tr[data-hash]';
    if (!views) {
        // Single-section upload (no sub-tabs): the one rendered table.
        return document.querySelectorAll('#panel-results ' + sel);
    }
    if (category === 'singles') return views.querySelectorAll('.ures-block-singles ' + sel);
    if (category === 'sealed') return views.querySelectorAll('.ures-block-sealed ' + sel);
    return views.querySelectorAll('.ures-block-singles ' + sel + ', .ures-block-sealed ' + sel);
}

// The rows on the page as the server reads them: one line a row, seven
// tab-separated fields, removed rows and rows without a hash left out.
function packRows(category) {
    var lines = [];
    exportRows(category || 'all').forEach(function(row) {
        if (!row.dataset.hash) return;
        if (row.classList.contains('ures-removed-row')) return;
        lines.push(['hash','qtys','cond','price','notes','from','fromqty'].map(function(key) {
            // Tabs and newlines are the separators, and no field this
            // carries is allowed to hold one.
            return (row.dataset[key] || '').replace(/[\t\r\n]+/g, ' ');
        }).join('\t'));
    });
    return lines.join('\n');
}

// The optimizer rows the reader moved, as the server reads them: the mode
// they were made in, then one line a card's line naming the store it goes
// to and the line's price, as a card's lines at two prices move apart, and
// one a store the line is kept from, "!" before its name.
function packOptMoves() {
    var seen = {};
    var lines = [];
    document.querySelectorAll('.opt-store tr[data-opt-moved]').forEach(function(tr) {
        var key = tr.dataset.optId + '\t' + (tr.dataset.optCond || '');
        var price = 'sharePrice' in tr.dataset ? '\t' + tr.dataset.sharePrice : '';
        if (seen[key + price]) return;
        seen[key + price] = true;
        lines.push(key + '\t' + tr.dataset.optMoved + price);
    });
    document.querySelectorAll('.opt-store tr[data-opt-excluded]').forEach(function(tr) {
        var key = tr.dataset.optId + '\t' + (tr.dataset.optCond || '');
        var price = 'sharePrice' in tr.dataset ? '\t' + tr.dataset.sharePrice : '';
        tr.dataset.optExcluded.split(',').forEach(function(store) {
            var line = key + '\t!' + store + price;
            if (seen[line]) return;
            seen[line] = true;
            lines.push(line);
        });
    });
    if (!lines.length) return '';
    var mode = document.getElementById('res_mode');
    return (mode && mode.value === 'true' ? 'buylist' : 'retail') + '\n' + lines.join('\n');
}

function ensureHashesLoaded(category) {
    var form = document.getElementById("upload_form");

    // Always rebuild from current row state so removed/picked rows take effect.
    form.querySelectorAll('input[name="rows"], input[name="hashes"], input[name="hashesQtys"], input[name="hashesCond"], input[name="hashesPrice"], input[name="hashesNotes"], input[name="opt_moves"]').forEach(function(el) {
        el.remove();
    });

    form.removeAttribute("enctype");

    // One field for the whole list, not five values a row: the form parser
    // counts values and stops at 10,000, handing the server an empty form
    // rather than a short one. Five a row capped an export at 2,000 rows,
    // which a few opened precons pass without trying.
    var input = document.createElement("input");
    input.type = "hidden";
    input.name = "rows";
    input.value = packRows(category);
    form.appendChild(input);

    var moves = packOptMoves();
    if (moves) {
        var movesInput = document.createElement("input");
        movesInput.type = "hidden";
        movesInput.name = "opt_moves";
        movesInput.value = moves;
        form.appendChild(movesInput);
    }
}

// Active result view: 'all' | 'singles' | 'sealed' | 'notfound'. Falls back
// to the panel's data-result-view for single-section (untabbed) uploads.
function currentExportView() {
    var views = document.querySelector('.ures-views');
    if (views) return views.getAttribute('data-ures-view');
    var panel = document.getElementById('panel-results');
    return panel ? panel.getAttribute('data-result-view') : 'singles';
}

function runExport(field, category, newWindow) {
    ensureHashesLoaded(category);
    resExportFields.forEach(function(id) {
        document.getElementById(id).value = "";
    });
    document.getElementById("res_" + field).value = "true";
    var scope = document.getElementById("res_csvscope");
    if (scope) {
        scope.value = (field === 'download' && (category === 'singles' || category === 'sealed')) ? category : "";
    }
    var form = document.getElementById("upload_form");
    form.target = newWindow ? '_blank' : '';
    form.submit();
}

// Re-posts the rows on the page with the sealed ones opened. The list is
// read off the page here rather than shipped with it, so a reader who never
// asks carries none of it - and the export fields are cleared, since this
// wants the results page back rather than a file.
function runUnpack() {
    ensureHashesLoaded('all');
    resExportFields.forEach(function(id) {
        document.getElementById(id).value = "";
    });
    var scope = document.getElementById("res_csvscope");
    if (scope) {
        scope.value = "";
    }
    document.getElementById("res_unpack").value = "true";
    var form = document.getElementById("upload_form");
    form.target = '';
    if (window.showUploadProcessing) showUploadProcessing();
    form.submit();
}

// Prices the list the other way round. Only the mode field changes: the
// rows come off the page like every other action here, so nothing has to
// be uploaded again, and the handler still refuses buylist to anyone
// without the grant however this field arrives.
function switchUploadMode() {
    ensureHashesLoaded('all');
    resExportFields.forEach(function(id) {
        document.getElementById(id).value = "";
    });
    var scope = document.getElementById("res_csvscope");
    if (scope) {
        scope.value = "";
    }
    var mode = document.getElementById("res_mode");
    mode.value = mode.value === "true" ? "false" : "true";
    var form = document.getElementById("upload_form");
    // The page's store order names this mode's stores, not the other's
    form.querySelectorAll('input[name="stores"], input[name="sealed_stores"]').forEach(function(el) {
        el.remove();
    });
    // The other side opens on the tab open now, not the one a new upload
    // starts on. Unticked rows stay behind: a store's shorthand is the
    // same on both sides, and not buying from it is not not selling to it.
    try {
        sessionStorage.setItem('uploadReload', '1');
        sessionStorage.setItem('uploadResView', document.querySelector('.res-panel.active').id.replace('panel-', ''));
        sessionStorage.removeItem('uploadOptUnticked');
    } catch (e) {}
    form.target = '';
    if (window.showUploadProcessing) showUploadProcessing();
    form.submit();
}

function submitExport(field, newWindow) {
    var view = currentExportView();
    if (view === 'notfound') return; // Not Found is not exportable

    // Get CSV on the All tab splits into two narrow files (singles + sealed)
    // because the categories use disjoint store columns. Everything else
    // exports the active view in one file (All = both combined).
    if (field === 'download' && view === 'all') {
        runExport(field, 'singles', newWindow);
        setTimeout(function() { runExport(field, 'sealed', newWindow); }, 900);
        return;
    }
    runExport(field, view, newWindow);
}

// Hide the singles-only exporters on the Sealed tab, and all of them on
// Not Found.
function updateExportButtons(view) {
    document.querySelectorAll('.res-export-btn').forEach(function(btn) {
        var singlesOnly = btn.hasAttribute('data-singles-only');
        var show = true;
        if (view === 'notfound') show = false;
        else if (view === 'sealed' && singlesOnly) show = false;
        btn.style.display = show ? '' : 'none';
    });
}

// Re-process results with current settings (called by settings save)
window.reprocessUploadResults = function() {
    ensureHashesLoaded('all');
    syncUploadOptionsFromSettings();
    resExportFields.forEach(function(id) {
        document.getElementById(id).value = "";
    });
    // Flag this as a reload so the page keeps the current view
    try { sessionStorage.setItem('uploadReload', '1'); } catch (e) {}
    var form = document.getElementById("upload_form");
    form.target = '';
    if (window.showUploadProcessing) showUploadProcessing();
    form.submit();
};

document.addEventListener('DOMContentLoaded', function() {
    updateExportButtons(currentExportView());
    // The side this page is priced in is the last one used, however the
    // reader got here, and the one the backpack sends next. A share's side
    // is the sharer's, so it is left alone.
    var mode = document.getElementById('res_mode');
    if (!mode || 'shared' in mode.dataset) return;
    try { localStorage.setItem('uploadMode', mode.value === 'true' ? 'buylist' : 'retail'); } catch (e) {}
});
