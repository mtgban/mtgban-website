// The phone search page's script: the filter pills, the set picker, the
// actions menus and the settings drawer.

// Filter pills: toggle active within each group
document.querySelectorAll('.m-filter-pills').forEach(function(group) {
    group.querySelectorAll('.m-filter-pill').forEach(function(pill) {
        pill.addEventListener('click', function() {
            group.querySelectorAll('.m-filter-pill').forEach(function(p) { p.classList.remove('active'); });
            this.classList.add('active');
            group.dataset.picked = 'true';
        });
    });
});

function selectSet(e) {
    var li = e.currentTarget;
    var picker = document.getElementById('m-filter-set');
    var current = document.getElementById('m-filter-set-current');
    picker.dataset.value = li.dataset.value;
    picker.dataset.picked = 'true';
    current.textContent = li.dataset.name;
    closeSetPicker();
}

function openSetPicker() {
    var overlay = document.getElementById('m-setpicker-overlay');
    overlay.classList.add('open');
    document.body.classList.add('m-setpicker-lock');
    var input = document.getElementById('m-setpicker-search-input');
    if (input) { input.value = ''; filterSetList(''); }
}

function closeSetPicker() {
    document.getElementById('m-setpicker-overlay').classList.remove('open');
    document.body.classList.remove('m-setpicker-lock');
}

function filterSetList(term) {
    term = (term || '').toLowerCase();
    var list = document.getElementById('m-filter-set-list');
    if (!list) return;
    list.querySelectorAll('li').forEach(function(li) {
        var name = (li.dataset.name || '').toLowerCase();
        li.style.display = (!term || name.indexOf(term) !== -1) ? '' : 'none';
    });
}

(function() {
    var input = document.getElementById('m-setpicker-search-input');
    if (input) input.addEventListener('input', function() { filterSetList(this.value); });
})();

function applyFilters() {
    var query = document.getElementById('searchbox').value.trim();
    var picker = document.getElementById('m-filter-set');
    // The sheet always opens on All Sets and All, so only a choice made in it
    // replaces the query's own set or finish.
    if (picker.dataset.picked) query = query.replace(/(^|\s)s:(?:"[^"]*"|[^\s"])+/g, '');
    if (document.getElementById('m-finish-pills').dataset.picked) query = query.replace(/(^|\s)f:(?:"[^"]*"|[^\s"])+/g, '');

    var setVal = (picker.dataset.value || '').trim();
    var finishPill = document.querySelector('#m-finish-pills .m-filter-pill.active');
    var finish = finishPill ? finishPill.getAttribute('data-val') : '';
    if (window.BAN && window.BAN.track) window.BAN.track('ui.mfilter.apply', setVal && finish ? 'both' : setVal ? 'set' : finish ? 'finish' : 'none');

    if (setVal) {
        // If it has spaces, quote it; otherwise use as set code
        if (setVal.indexOf(' ') !== -1) {
            query += ' s:"' + setVal + '"';
        } else {
            query += ' s:' + setVal;
        }
    }
    if (finish) query += ' f:' + finish;

    // Close sheet
    document.getElementById('m-filter-overlay').classList.remove('open');
    document.getElementById('m-filter-sheet').classList.remove('open');

    // Navigate, keeping the pinned filters, the store and the sort
    var url = new URL(window.location.href);
    url.searchParams.set('q', query.trim());
    url.searchParams.delete('p');
    url.searchParams.delete('chart');
    window.location.href = url.toString();
}

// Per-card actions menu
function toggleActionsMenu(btn) {
    var card = btn.closest('.m-card');
    var menu = card.querySelector('.m-actions-menu');
    if (!menu) return;
    var wasOpen = menu.classList.contains('open');
    closeActionsMenus();
    if (!wasOpen) {
        var rect = btn.getBoundingClientRect();
        menu.style.right = Math.max(8, window.innerWidth - rect.right) + 'px';
        menu.classList.add('open');
        // Scrolling the page closes the menu, so all of it has to fit on screen.
        var top = Math.min(rect.bottom + 4, window.innerHeight - menu.offsetHeight - 8);
        menu.style.top = Math.max(8, top) + 'px';
    }
}

function closeActionsMenus() {
    document.querySelectorAll('.m-actions-menu.open').forEach(function(m) {
        m.classList.remove('open');
    });
}

document.addEventListener('click', function(e) {
    if (!e.target.closest('.m-actions-menu') && !e.target.closest('.m-actions-btn')) {
        closeActionsMenus();
    }
});
window.addEventListener('scroll', closeActionsMenus, { passive: true });
window.addEventListener('resize', closeActionsMenus);

// Settings drawer open/close
function openSettings() {
    loadSettings();
    markDrawerOpened();
    document.getElementById('m-settings-overlay').classList.add('open');
    var sheet = document.getElementById('m-settings-sheet');
    sheet.classList.add('open');
    // Only the sheet's own icons: the default root is the whole document, and
    // a results page carries hundreds.
    lucide.createIcons({root: sheet});
}

function closeSettings() {
    document.getElementById('m-settings-overlay').classList.remove('open');
    document.getElementById('m-settings-sheet').classList.remove('open');
}

// Settings pill switching (mutually exclusive within each group)
document.querySelectorAll('.m-settings-pills').forEach(function(group) {
    group.querySelectorAll('.m-settings-pill').forEach(function(pill) {
        pill.addEventListener('click', function() {
            group.querySelectorAll('.m-settings-pill').forEach(function(p) { p.classList.remove('active'); });
            this.classList.add('active');
        });
    });
});

// Bulk select/clear for store checkboxes
function mSettingsBulk(containerId, selectAll) {
    var container = document.getElementById(containerId);
    container.querySelectorAll('input[type="checkbox"]').forEach(function(cb) {
        cb.checked = selectAll;
    });
}

// Load current cookie values into the settings UI
function loadSettings() {
    // Listing Priority, absent while the server locks it to store order
    var lp = getCookie('SearchListingPriority');
    var lpGroup = document.getElementById('m-set-listing-priority');
    if (lp && lpGroup) {
        lpGroup.querySelectorAll('.m-settings-pill').forEach(function(p) {
            p.classList.toggle('active', p.getAttribute('data-val') === lp);
        });
    }

    // Sealed Contents
    var contents = getCookie('SearchSealedContents');
    if (contents) {
        var group = document.getElementById('m-set-sealed-contents');
        group.querySelectorAll('.m-settings-pill').forEach(function(p) {
            p.classList.toggle('active', p.getAttribute('data-val') === contents);
        });
    }

    var cur = getCookie('DisplayCurrency') || 'USD';
    document.querySelectorAll('#m-set-currency .m-settings-pill').forEach(function(p) {
        p.classList.toggle('active', p.getAttribute('data-val') === cur);
    });

    // Sales Velocity, absent for a reader who sees no rates
    var market = getCookie('SalesVelocityMarket') || 'default';
    document.querySelectorAll('#m-set-velocity-market .m-settings-pill').forEach(function(p) {
        p.classList.toggle('active', p.getAttribute('data-val') === market);
    });

    // Preferred Stores
    var sp = getCookie('SearchSellersPriority');
    if (sp) document.getElementById('m-set-sellers-priority').value = sp;

    var vp = getCookie('SearchVendorsPriority');
    if (vp) document.getElementById('m-set-vendors-priority').value = vp;

    // Display Options (misc opts, comma-separated)
    var misc = getCookie('SearchMiscOpts');
    var opts = misc ? misc.split(',') : [];
    document.querySelectorAll('#m-set-misc-opts .m-settings-toggle').forEach(function(toggle) {
        var val = toggle.getAttribute('data-val');
        if (opts.indexOf(val) !== -1) {
            toggle.classList.add('on');
        } else {
            toggle.classList.remove('on');
        }
    });

    // Show Sellers / Vendors: ticked unless the cookie skips the store
    tickShown('m-set-sellers', getCookie('SearchSellersList'));
    tickShown('m-set-vendors', getCookie('SearchVendorsList'));
    tickShown('m-set-graded-sellers', getCookie('SearchGradedSellersList'));

    var factors = document.getElementById('m-set-store-factors');
    if (factors && window.StoreFactors) window.StoreFactors.render(factors, window.StoreFactors.read());
}

// writeDrawer hands set each cookie name and the value the drawer's controls hold for it.
function writeDrawer(set) {
    // Listing Priority, absent while the server locks it to store order
    if (document.getElementById('m-set-listing-priority')) {
        var lpPill = document.querySelector('#m-set-listing-priority .m-settings-pill.active');
        set('SearchListingPriority', lpPill ? lpPill.getAttribute('data-val') : 'prices');
    }

    // Sealed Contents
    var contentsPill = document.querySelector('#m-set-sealed-contents .m-settings-pill.active');
    set('SearchSealedContents', contentsPill ? contentsPill.getAttribute('data-val') : 'contents');

    var curPill = document.querySelector('#m-set-currency .m-settings-pill.active');
    set('DisplayCurrency', curPill ? curPill.getAttribute('data-val') : 'USD');

    // Sales Velocity, absent for a reader who sees no rates
    var marketPill = document.querySelector('#m-set-velocity-market .m-settings-pill.active');
    if (marketPill) set('SalesVelocityMarket', marketPill.getAttribute('data-val'));

    // Preferred Stores
    set('SearchSellersPriority', document.getElementById('m-set-sellers-priority').value);
    set('SearchVendorsPriority', document.getElementById('m-set-vendors-priority').value);

    // Display Options (collect active toggles into comma-separated string)
    var miscList = '';
    document.querySelectorAll('#m-set-misc-opts .m-settings-toggle.on').forEach(function(toggle) {
        miscList += toggle.getAttribute('data-val') + ',';
    });
    set('SearchMiscOpts', miscList);

    // Show Sellers / Vendors: the cookie holds the unticked stores
    set('SearchSellersList', unticked('m-set-sellers', getCookie('SearchSellersList')));
    set('SearchVendorsList', unticked('m-set-vendors', getCookie('SearchVendorsList')));
    set('SearchGradedSellersList', unticked('m-set-graded-sellers', getCookie('SearchGradedSellersList')));
}

// tickShown ticks each store box the skip list saved does not name.
function tickShown(containerId, saved) {
    var skip = saved ? saved.split(',') : [];
    document.querySelectorAll('#' + containerId + ' input[type="checkbox"]').forEach(function(cb) {
        cb.checked = skip.indexOf(cb.name) === -1;
    });
}

// unticked is the skip list a store grid holds: its unticked boxes, plus the
// saved entries with no box, so a store missing from this load stays skipped.
function unticked(containerId, saved) {
    var shown = {};
    var names = [];
    document.querySelectorAll('#' + containerId + ' input[type="checkbox"]').forEach(function(cb) {
        shown[cb.name] = true;
        if (!cb.checked && names.indexOf(cb.name) === -1) names.push(cb.name);
    });
    (saved || '').split(',').forEach(function(n) {
        if (n && !shown[n] && names.indexOf(n) === -1) names.push(n);
    });
    return names.length ? names.join(',') + ',' : '';
}

// What the drawer's controls held when it opened, so a save counts only what the reader moved.
var drawerOpened = null;

function markDrawerOpened() {
    drawerOpened = {};
    writeDrawer(function(name, value) { drawerOpened[name] = value; });
}

// The settings a save may count: each control moved since the drawer opened, and the factors editor.
function drawerTouched(saved) {
    var touched = ['SearchStoreFactors'];
    Object.keys(saved).forEach(function(name) {
        if (!drawerOpened || saved[name] !== drawerOpened[name]) touched.push(name);
    });
    return touched;
}

// Save all settings to cookies and show toast
function saveSettings() {
    var before = window.SettingsChanges ? SettingsChanges.snapshot(getCookie) : null;
    var saved = {};
    writeDrawer(function(name, value) {
        saved[name] = value;
        setCookie(name, value, 1000);
    });

    // Close drawer
    closeSettings();

    var factors = document.getElementById('m-set-store-factors');
    if (factors && window.StoreFactors) window.StoreFactors.saveEditor(factors);
    if (before) SettingsChanges.report(before, SettingsChanges.snapshot(getCookie), 'mobile_drawer', drawerTouched(saved));

    // Show toast
    var toast = document.getElementById('m-fav-toast');
    if (toast) {
        toast.textContent = 'Settings saved';
        toast.classList.add('show');
        setTimeout(function() {
            toast.classList.remove('show');
            // Reload to apply settings
            window.location.reload();
        }, 1500);
    }
}
