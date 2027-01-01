// optTableOut takes the card art down when the pointer leaves a table's
// rows, out of the table or up into the store header pinned in its head.
function optTableOut(table, event) {
    var to = event.relatedTarget;
    var rows = table.tBodies[0];
    if (to && rows && rows.contains(to)) return;
    window.setCardArtSource(document.getElementById('hoverImage'), window.cardArtPlaceholder);
    var hw = document.getElementById('hoverWrap');
    hw.setAttribute('data-foil', 'false');
    hw.setAttribute('data-etched', 'false');
}

function toggleOptRow(checkbox) {
    var row = checkbox.closest('tr');
    if (!row) return;
    if (checkbox.checked) {
        row.classList.remove('opt-removed');
    } else {
        row.classList.add('opt-removed');
    }
}

// toggleAllOptRows ticks or unticks a store's every row as its header box
// now stands, or with invert flips each row and leaves the box ticked while
// any row is. It runs on the click, before the change that recounts.
function toggleAllOptRows(masterCheckbox, invert) {
    var table = masterCheckbox.closest('table');
    if (!table) return;
    var ticked = false;
    table.querySelectorAll('.opt-row-check').forEach(function(cb) {
        cb.checked = invert ? !cb.checked : masterCheckbox.checked;
        ticked = ticked || cb.checked;
        toggleOptRow(cb);
    });
    if (invert) masterCheckbox.checked = ticked;
}

// updateOptTotals recounts a store's cards, copies and total from the rows
// still ticked, in its header and in its entry in the list above the stores,
// and takes its share button away when none is left to share. Copies past a
// buylist's limit are not counted. Not bought and Filtered out count their
// cards alone, as the page draws them.
function updateOptTotals(section) {
    var cards = 0;
    var qty = 0;
    var total = 0;
    var sold = new Map();
    cappedRows(loadListRows(section, 'opt-removed').filter(function(r) { return !r.removed; })).forEach(function(r) {
        sold.set(r.tr, parseInt(r.qty, 10));
    });
    section.querySelectorAll('tr[data-opt-id]').forEach(function(tr) {
        if (tr.classList.contains('opt-removed')) return;
        cards++;
        var q = parseInt(tr.dataset.loadQty, 10) || 1;
        if (tr.dataset.loadLimit) q = sold.get(tr) || 0;
        qty += q;
        total += (parseFloat(tr.dataset.optPrice) || 0) * q;
    });
    // As the template's plural writes it
    var stats = cards + (cards === 1 ? ' card' : ' cards');
    if (qty !== cards && !section.classList.contains('opt-leftovers')) stats += ' (' + qty + ' total)';
    var sum = BanCurrency.money(total);

    var places = [[section.querySelector('.opt-count'), section.querySelector('.opt-total')]];
    document.querySelectorAll('.opt-toc-item').forEach(function(item) {
        if (item.getAttribute('href') === '#' + section.id) {
            places.push([item.querySelector('.toc-stats'), item.querySelector('.toc-total')]);
        }
    });
    places.forEach(function(p) {
        if (p[0]) p[0].textContent = stats;
        if (p[1]) p[1].textContent = sum;
    });
    var share = section.querySelector('.opt-share-btn');
    if (share) share.hidden = !cards;
}

// After the row's own handler has marked it, as wireLoadLists does
document.addEventListener('change', function(e) {
    var section = e.target.closest && e.target.closest('.opt-store');
    if (section) {
        updateOptTotals(section);
        saveOptUnticked();
        var t = e.target;
        if (t.classList && t.classList.contains('opt-row-check')) {
            if (window.BAN && window.BAN.track) window.BAN.track('ui.optimizer', 'row_check');
        } else if (t.type === 'checkbox' && t.closest('.opt-store thead')) {
            if (window.BAN && window.BAN.track) window.BAN.track('ui.optimizer', 'check_all');
        }
    }
});

wireLoadLists({section: '.opt-store', removed: 'opt-removed'});

// The order the rows stand in picks which copies a limit leaves out, and so
// what the rest add up to
document.querySelectorAll('.opt-store').forEach(function(section) {
    if (needsRebuild(section)) updateOptTotals(section);
});
document.addEventListener('rowsmoved', function(e) {
    var section = e.target.closest('.opt-store');
    if (section && needsRebuild(section)) updateOptTotals(section);
});

// The unticked rows, by card, condition, store and price, are kept in the
// tab's session so a reload of the page (a move, a store dropped or added,
// the Reload button or the browser's) unticks them again; a new list starts
// ticked. A card's lines at two prices are two rows.
function optRowKey(tr) {
    var section = tr.closest('.opt-store');
    var price = 'sharePrice' in tr.dataset ? '\t' + tr.dataset.sharePrice : '';
    return tr.dataset.optId + '\t' + (tr.dataset.optCond || '') + '\t' + section.id.replace(/^opt-/, '') + price;
}

function saveOptUnticked() {
    var keys = [];
    document.querySelectorAll('.opt-store tr.opt-removed[data-opt-id]').forEach(function(tr) {
        keys.push(optRowKey(tr));
    });
    try {
        if (keys.length) sessionStorage.setItem('uploadOptUnticked', JSON.stringify(keys));
        else sessionStorage.removeItem('uploadOptUnticked');
    } catch (e) {}
}

// Unticks the rows kept from before the reload, then has each section they
// sit in recount its totals and rebuild its lists, as a change does.
function restoreOptUnticked() {
    var keys = null;
    try {
        if (window.BAN_UPLOAD_RELOAD) keys = JSON.parse(sessionStorage.getItem('uploadOptUnticked') || 'null');
        else sessionStorage.removeItem('uploadOptUnticked');
    } catch (e) {}
    if (!Array.isArray(keys) || !keys.length) return;
    var unticked = {};
    keys.forEach(function(k) { unticked[k] = true; });
    document.querySelectorAll('.opt-store').forEach(function(section) {
        var any = false;
        var ticked = false;
        section.querySelectorAll('tr[data-opt-id]').forEach(function(tr) {
            var cb = tr.querySelector('.opt-row-check');
            if (cb && unticked[optRowKey(tr)]) {
                cb.checked = false;
                toggleOptRow(cb);
                any = true;
            } else if (cb) {
                ticked = true;
            }
        });
        if (!any) return;
        var all = section.querySelector('thead input[type="checkbox"]');
        if (all) all.checked = ticked;
        section.dispatchEvent(new Event('change', {bubbles: true}));
    });
}

// A row's Move to menu is built when it opens, from the row's data-move:
// the page's other stores that offer for the card, best first, then Not
// bought on a buylist, which has that section, and in a store's section a
// way to keep the card out of that store, then, apart, the other
// backpacks while the card is in the open one. It opens beside its button,
// on the side toward the middle of the window, level with the button's top,
// or its bottom in the lower part of the window; where that side has no
// room, as on a phone, it opens under the button, or over it lower down,
// reaching toward the middle. It is held to the room on the side it opens
// to and scrolls past that. It closes on a pick or on a scroll outside it,
// which would leave it behind its row. A store's backpack menu is placed
// the same way and filled by backpack.js.
document.addEventListener('beforetoggle', function(e) {
    var menu = e.target;
    if (!menu.classList || !menu.classList.contains('opt-move-menu')) return;
    if (e.newState !== 'open') {
        // The next opens at the top of its list: a hidden menu takes no scroll
        menu.scrollTop = 0;
        return;
    }
    var btn = document.querySelector('[popovertarget="' + menu.id + '"]');
    if (!btn) return;
    if (menu.classList.contains('pack-move-menu')) {
        if (window.fillPackMoveMenu) fillPackMoveMenu(menu);
    } else {
        if (!fillMoveMenu(menu, btn.closest('tr'), btn.hasAttribute('data-pack-only'))) {
            e.preventDefault();
            return;
        }
    }
    var r = btn.getBoundingClientRect();
    var w = window.innerWidth, h = window.innerHeight;
    var onLeft = r.left < w / 2;
    // Less the gap, the margin, and the menu's own padding and border
    var room = (onLeft ? w - r.right : r.left) - 22;
    var beside = room >= 180;
    var low = r.bottom > h * 0.6;
    menu.style.left = menu.style.right = menu.style.top = menu.style.bottom = 'auto';
    menu.style.maxWidth = beside ? room + 'px' : '';
    if (onLeft) {
        menu.style.left = (beside ? r.right + 4 : Math.max(8, r.left)) + 'px';
    } else {
        menu.style.right = (beside ? w - r.left + 4 : Math.max(8, w - r.right)) + 'px';
    }
    // The edge it reaches toward, less the margin and the padding and border
    var reach;
    if (beside && low) {
        menu.style.bottom = (h - r.bottom) + 'px';
        reach = r.bottom;
    } else if (beside) {
        menu.style.top = r.top + 'px';
        reach = h - r.top;
    } else if (low) {
        menu.style.bottom = (h - r.top + 4) + 'px';
        reach = r.top - 4;
    } else {
        menu.style.top = (r.bottom + 4) + 'px';
        reach = h - r.bottom - 4;
    }
    menu.style.maxHeight = (reach - 18) + 'px';
}, true);

// fillMoveMenu fills a row's Move to menu, saying whether it has anything to
// list; packOnly is a row with no store to go to, whose button is there for the
// backpacks alone, which another tab may have changed since it was drawn.
function fillMoveMenu(menu, row, packOnly) {
    var names = window.BAN_OPT_STORE_NAMES || {};
    var items = [];
    menu.textContent = '';
    (row.dataset.move || '').split(',').forEach(function(pair) {
        var at = pair.lastIndexOf(':');
        if (at <= 0) return;
        var store = pair.slice(0, at);
        items.push(moveMenuItem(names[store] || store, BanCurrency.money(parseFloat(pair.slice(at + 1))), store));
    });
    var mode = document.getElementById('res_mode');
    var buylist = mode && mode.value === 'true';
    if (!packOnly && buylist && row.dataset.optMoved !== '-') {
        items.push(moveMenuItem('Not bought', '', '-'));
    }
    var section = row.closest('.opt-store:not(.opt-leftovers)');
    if (!packOnly && section && (buylist || storeLeft(row))) {
        var here = section.id.slice('opt-'.length);
        var exclude = moveMenuItem('Exclude from ' + (names[here] || here), '', '');
        exclude.dataset.exclude = here;
        items.push(exclude);
    }
    if (row.hasAttribute('data-opt-moved') || row.hasAttribute('data-opt-excluded') || optPinned(row)) {
        items.push(moveMenuItem('Let the optimizer place it', '', ''));
    }
    var packs = window.rowPackMoves ? window.rowPackMoves(row) : [];
    if (!items.length && !packs.length) return false;
    if (items.length) {
        menu.appendChild(moveMenuTitle('Move to', ''));
        items.forEach(function(item) { menu.appendChild(item); });
    }
    if (!packs.length) return true;
    menu.appendChild(moveMenuTitle('Move to backpack', items.length ? ' opt-move-group' : ''));
    packs.forEach(function(t) {
        var item = moveMenuItem(t.name, '', '');
        item.dataset.pack = String(t.pack);
        menu.appendChild(item);
    });
    return true;
}

// storeLeft says a row can go to a store it is not excluded from. Retail has
// no Not bought, so a row excluded from its last store would leave the page.
function storeLeft(row) {
    var excluded = (row.dataset.optExcluded || '').split(',');
    return (row.dataset.move || '').split(',').some(function(pair) {
        var at = pair.lastIndexOf(':');
        return at > 0 && excluded.indexOf(pair.slice(0, at)) < 0;
    });
}

function moveMenuTitle(text, extra) {
    var title = document.createElement('div');
    title.className = 'opt-move-title' + extra;
    title.textContent = text;
    return title;
}

function moveMenuItem(label, price, store) {
    var item = document.createElement('button');
    item.type = 'button';
    item.dataset.store = store;
    item.appendChild(document.createTextNode(label));
    if (price) {
        var span = document.createElement('span');
        span.textContent = price;
        item.appendChild(span);
    }
    return item;
}

// optMode is the side the page priced, as the backpack's stores name it.
function optMode() {
    var mode = document.getElementById('res_mode');
    return mode && mode.value === 'true' ? 'buylist' : 'retail';
}

// optPinned says whether the backpack the list was sent from keeps a store
// for the row's card, which a store not offering for it leaves unshown.
function optPinned(row) {
    return !!(window.Backpack && window.Backpack.pinned(row.dataset.optId, row.dataset.optCond || '', optMode()));
}

// moveOptRow puts the row's line in store whatever the optimizer's rules
// say, in Not bought when store is '-', or back in the optimizer's hands
// when store is empty, which also lifts the stores it was kept from, and
// prices the list again, landing back in the section it left. The next
// re-post carries the move (ensureHashesLoaded), and the backpack the list
// was sent from keeps it for the card's next send.
function moveOptRow(row, store) {
    var line = optLineKey(row);
    document.querySelectorAll('.opt-store tr[data-opt-id]').forEach(function(tr) {
        if (optLineKey(tr) !== line) return;
        tr.removeAttribute('data-opt-moved');
        setOptExcluded(tr, store ? optExcluded(tr).filter(function(s) { return s !== store; }) : []);
    });
    if (store) row.setAttribute('data-opt-moved', store);
    // No grade on the row: the settings ignore them, so every grade moves
    if (window.Backpack) window.Backpack.pin(row.dataset.optId, row.dataset.optCond || '', optMode(), store);
    if (window.BAN && window.BAN.track) {
        if (store) window.BAN.track('ui.optimizer', 'row_move');
        else window.BAN.track('ui.optimizer', 'row_unmove');
    }
    repriceOptRows(row);
}

// excludeOptRow keeps the row's line out of store, and out of a move there,
// and prices the list again for the optimizer to place it elsewhere, as
// moveOptRow does; the backpack the list was sent from keeps it too.
function excludeOptRow(row, store) {
    var line = optLineKey(row);
    var stores = optExcluded(row).filter(function(s) { return s !== store; }).concat(store);
    document.querySelectorAll('.opt-store tr[data-opt-id]').forEach(function(tr) {
        if (optLineKey(tr) !== line) return;
        if (tr.dataset.optMoved === store) tr.removeAttribute('data-opt-moved');
        setOptExcluded(tr, stores);
    });
    if (window.Backpack) window.Backpack.exclude(row.dataset.optId, row.dataset.optCond || '', optMode(), store);
    if (window.BAN && window.BAN.track) window.BAN.track('ui.optimizer', 'row_exclude');
    repriceOptRows(row);
}

// optExcluded is the stores the row's line is kept from.
function optExcluded(tr) {
    return tr.dataset.optExcluded ? tr.dataset.optExcluded.split(',') : [];
}

function setOptExcluded(tr, stores) {
    if (stores.length) tr.setAttribute('data-opt-excluded', stores.join(','));
    else tr.removeAttribute('data-opt-excluded');
}

// repriceOptRows prices the list again after a change to row's line, to
// land back where it was.
function repriceOptRows(row) {
    try {
        sessionStorage.setItem('uploadOptFocus', JSON.stringify(optMoveFocus(row)));
        sessionStorage.setItem('uploadResView', 'optimizer');
    } catch (e) {}
    if (window.reprocessUploadResults) reprocessUploadResults();
}

// optMoveFocus is where the page lands after a move: the row next to the
// moved one in its section, where it is to be then; the next row takes the
// moved one's place, the one before stays put. Failing that, the section's
// top, or, when the move left it empty and gone, the top of the section
// after it, or the bottom of the one before.
function optMoveFocus(row) {
    var near = row.nextElementSibling || row.previousElementSibling;
    var at = row.nextElementSibling ? row : (near || row);
    var section = row.closest('.opt-store');
    var sections = Array.prototype.slice.call(document.querySelectorAll('.opt-store'));
    var i = sections.indexOf(section);
    return {
        card: optLineKey(row),
        near: near ? optRowKey(near) : '',
        section: section.id,
        after: sections[i + 1] ? sections[i + 1].id : '',
        before: sections[i - 1] ? sections[i - 1].id : '',
        top: Math.round(at.getBoundingClientRect().top),
    };
}

// optLineKey names a row's line, its card, grade and loaded price, in
// whichever section it is.
function optLineKey(tr) {
    var price = 'sharePrice' in tr.dataset ? '\t' + tr.dataset.sharePrice : '';
    return tr.dataset.optId + '\t' + (tr.dataset.optCond || '') + price;
}

// landOptMove scrolls the page back to where a move left it, and marks the
// moved line where it went.
function landOptMove(focus) {
    var near = null;
    document.querySelectorAll('.opt-store tr[data-opt-id]').forEach(function(tr) {
        if (focus.near && optRowKey(tr) === focus.near) near = tr;
        if (optLineKey(tr) === focus.card) tr.classList.add('opt-move-landed');
    });
    if (near) {
        window.scrollBy(0, near.getBoundingClientRect().top - focus.top);
        return;
    }
    var section = document.getElementById(focus.section) || (focus.after && document.getElementById(focus.after));
    if (section) {
        section.scrollIntoView({block: 'start'});
        return;
    }
    var before = focus.before && document.getElementById(focus.before);
    if (before) before.scrollIntoView({block: 'end'});
}

// A pick in a store's phone menu closes it, so what the pick opens or says
// is not behind it. Share says its piece on its own button, and the backpack
// menu opens over this one, its picks closing both. Captured, as
// upload-edit.js stops the clicks on an edited page.
document.addEventListener('click', function(e) {
    var btn = e.target.closest && e.target.closest('.opt-header-actions .opt-btn, .opt-header-actions .opt-move-menu button');
    if (!btn || btn.hasAttribute('popovertarget') || btn.classList.contains('opt-share-btn')) return;
    var menu = btn.closest('.opt-header-actions');
    if (menu.matches('[popover]') && menu.matches(':popover-open')) menu.hidePopover();
}, true);

document.addEventListener('click', function(e) {
    var pick = e.target.closest && e.target.closest('.opt-move-menu button');
    if (pick) {
        var menu = pick.closest('.opt-move-menu');
        var btn = document.querySelector('[popovertarget="' + menu.id + '"]');
        menu.hidePopover();
        if (btn && menu.classList.contains('pack-move-menu')) {
            if (window.moveRowsToPack) moveRowsToPack(btn, parseInt(pick.dataset.pack, 10));
        } else if (btn && pick.dataset.pack) {
            if (window.moveRowToPack) moveRowToPack(btn.closest('tr'), parseInt(pick.dataset.pack, 10));
        } else if (btn && pick.dataset.exclude) {
            excludeOptRow(btn.closest('tr'), pick.dataset.exclude);
        } else if (btn) {
            moveOptRow(btn.closest('tr'), pick.dataset.store);
        }
    }
    if (e.target.closest && e.target.closest('.opt-copy')) {
        if (window.BAN && window.BAN.track) window.BAN.track('ui.optimizer', 'copy_name');
    }
});

// Captured, so a scroll inside any container closes it too, but the menu's
// own, which only moves its list
document.addEventListener('scroll', function(e) {
    if (e.target.closest && e.target.closest('.opt-move-menu')) return;
    document.querySelectorAll('.opt-move-menu:popover-open').forEach(function(menu) {
        menu.hidePopover();
    });
}, {capture: true, passive: true});

// After a move the page lands back in the section the card left.
// Run after upload-tabs.js has opened the optimizer.
document.addEventListener('DOMContentLoaded', function() {
    restoreOptUnticked();
    var focus = null;
    try {
        focus = JSON.parse(sessionStorage.getItem('uploadOptFocus') || 'null');
        sessionStorage.removeItem('uploadOptFocus');
    } catch (e) {}
    if (focus) landOptMove(focus);
});

// resubmitOptStores prices the rows on the page again against these stores,
// back on the optimizer. The list goes the way the exports send it.
function resubmitOptStores(stores, sealed) {
    ensureHashesLoaded('all');
    resExportFields.forEach(function(id) {
        document.getElementById(id).value = "";
    });
    var scope = document.getElementById("res_csvscope");
    if (scope) scope.value = "";
    var form = document.getElementById("upload_form");
    form.querySelectorAll('input[name="stores"], input[name="sealed_stores"]').forEach(function(el) {
        el.remove();
    });
    [['stores', stores], ['sealed_stores', sealed]].forEach(function(field) {
        field[1].forEach(function(key) {
            var input = document.createElement("input");
            input.type = "hidden";
            input.name = field[0];
            input.value = key;
            form.appendChild(input);
        });
    });
    try {
        sessionStorage.setItem('uploadReload', '1');
        sessionStorage.setItem('uploadResView', 'optimizer');
    } catch (e) {}
    form.target = '';
    if (window.showUploadProcessing) showUploadProcessing();
    form.submit();
}

function optStores() {
    var picked = window.BAN_OPT_STORES || {};
    return {stores: (picked.stores || []).slice(), sealed: (picked.sealed || []).slice()};
}

// dropOptStore prices the list again without the button's store.
function dropOptStore(button) {
    var key = button.dataset.store;
    var picked = optStores();
    var keep = function(k) { return k !== key; };
    resubmitOptStores(picked.stores.filter(keep), picked.sealed.filter(keep));
}

// addByName puts a store in the list after the one its name follows, in the
// order uploadStoreLists keeps, or ahead of the one that follows its own; the
// rest, dragged or not, keep their order.
function addByName(list, key) {
    var names = window.BAN_OPT_STORE_NAMES || {};
    var name = function(k) { return (names[k] || k).toLowerCase(); };
    var before = null, after = null;
    list.forEach(function(k) {
        if (name(k) > name(key)) {
            if (after === null || name(k) < name(after)) after = k;
        } else if (before === null || name(k) >= name(before)) {
            before = k;
        }
    });
    var at = before !== null ? list.indexOf(before) + 1 : after !== null ? list.indexOf(after) : 0;
    list.splice(at, 0, key);
}

// addOptStore prices the list again with the store picked from the menu.
function addOptStore(select) {
    var option = select.options[select.selectedIndex];
    if (!option || !option.value) return;
    var picked = optStores();
    if (option.hasAttribute('data-sealed')) {
        addByName(picked.sealed, option.value);
    } else {
        addByName(picked.stores, option.value);
    }
    if (window.BAN && window.BAN.track) window.BAN.track('ui.optimizer', 'store_add');
    resubmitOptStores(picked.stores, picked.sealed);
}
