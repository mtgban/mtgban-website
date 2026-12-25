const PRINTINGS_THRESHOLD = 6;
// The overflow filter is counted once a page: the panel is rebuilt on every hover.
var printingsFilterCounted = false;
// The panel needs at least this many editions to hold: a "+1"
// button would open a whole panel to show one symbol.
const PRINTINGS_MIN_OVERFLOW = 2;

// The two ways out of the overflow panel that are not the
// button itself. Both hooked up once: collapsePrintings runs
// on every hover - the sidebar rebuilds its printings per
// result the pointer crosses - so a listener registered
// inside it would stack one per hover, each closing over a
// dropdown that had already been removed.
document.addEventListener('click', function(e) {
    const container = document.getElementById('printings');
    if (!container || container.contains(e.target)) return;
    closePrintings(container);
});
// Escape belongs to the panel, not to the input: it has to
// answer with the caret on a symbol inside the panel, or on
// the button, and not only where it was left on opening.
// Whether it hands focus back is a separate question - the
// key still reaches here from the main search box, and a
// panel closing out of the corner of the eye is no reason to
// pull the caret out of what is being typed.
document.addEventListener('keydown', function(e) {
    if (e.key !== 'Escape') return;
    const container = document.getElementById('printings');
    if (!container) return;
    closePrintings(container, container.contains(document.activeElement));
});

// Closing empties the filter with the panel, so every way out
// leaves the same thing behind: the next open starts on the
// whole list rather than dropping the caret into a stale query
// half the symbols are still hidden by.
function closePrintings(container, refocus) {
    const dropdown = container.querySelector('.sidebar-printings-dropdown.open');
    if (!dropdown) return;
    dropdown.classList.remove('open');
    const filter = dropdown.querySelector('.sidebar-printings-filter');
    if (filter) filter.value = '';
    dropdown.querySelectorAll('a.printing-symbol').forEach(a => { a.style.display = ''; });
    const trigger = container.querySelector('.sidebar-printings-more');
    if (!trigger) return;
    setTriggerState(trigger, false);
    if (refocus) trigger.focus();
}

// Available In collapses to its title bar when the column runs
// short, and presses open over the Export box. The attribute
// is what a press leaves behind: absent means "whatever the
// column's height calls for", which is what a fresh card and
// a click-away both go back to.
// Whether the title is a control at all is the stylesheet's
// call, not this script's: it becomes one only where the
// column is too short to show the list outright, and the
// caret is the rule that says so. Reading it back keeps the
// two from disagreeing - and stops a stray press collapsing
// a list on a tall window, where there would be no caret
// left to press to bring it back.
function productsIsCollapsible() {
    const caret = document.querySelector('.sidebar-products-caret');
    return !!caret && getComputedStyle(caret).display !== 'none';
}

function productsListOpen() {
    const list = document.getElementById('products');
    return !!list && getComputedStyle(list).display !== 'none';
}

// What a reader can see, not what was last pressed: with no
// attribute the stylesheet decides, so the list's own display
// is the only honest answer either way.
function syncProductsToggle() {
    const toggle = document.getElementById('productsToggle');
    if (!toggle) return;
    toggle.setAttribute('aria-expanded', productsListOpen() ? 'true' : 'false');
}

function setProductsExpanded(state) {
    const card = document.getElementById('productsCard');
    if (!card) return;
    if (state === null) {
        card.removeAttribute('data-expanded');
    } else {
        card.setAttribute('data-expanded', state ? 'true' : 'false');
    }
    syncProductsToggle();
}

// A resize moves the column's height across the threshold
// without anyone pressing anything, so the label has to be
// re-read rather than remembered.
window.addEventListener('resize', function() {
    setTimeout(syncProductsToggle, 0);
});
window.addEventListener('load', syncProductsToggle);

document.addEventListener('click', function(e) {
    const card = document.getElementById('productsCard');
    if (!card) return;
    const toggle = document.getElementById('productsToggle');
    if (toggle && toggle.contains(e.target)) {
        if (productsIsCollapsible()) {
            var open = !productsListOpen();
            setProductsExpanded(open);
            if (open && window.BAN && window.BAN.track) window.BAN.track('ui.sidebar.products', 'expand');
        }
        return;
    }
    // Clicked away. Only worth acting on while it is holding
    // a state of its own - otherwise every click on the page
    // would be writing the same attribute back.
    if (card.hasAttribute('data-expanded') && !card.contains(e.target)) {
        setProductsExpanded(null);
    }
});

document.addEventListener('keydown', function(e) {
    if (e.key !== 'Escape') return;
    const card = document.getElementById('productsCard');
    if (card && card.hasAttribute('data-expanded')) setProductsExpanded(null);
});

// What the panel is comfortable at, and the least it can be
// and still read as a list rather than a sliver.
// Placed against the viewport, because position: fixed leaves
// the panel with no offsets of its own. Where it goes is
// arithmetic and lives in js/printings-panel.js, where it can
// be tested; this is the DOM half. Measured at open time and
// again on resize: the row it hangs from moves with every
// hovered result, and the room under it moves with the window.
function positionPrintings(container, dropdown) {
    const at = self.PrintingsPanel.placement(
        container.getBoundingClientRect(), window.innerHeight);
    dropdown.style.left = at.left + 'px';
    dropdown.style.width = at.width + 'px';
    dropdown.style.top = at.top + 'px';
    dropdown.style.maxHeight = at.maxHeight + 'px';
}

// Deferred: a resize moves the card too (its cap is in vh), so
// the row this hangs from is still where it was when the event
// fires. Reading it a task later reads where it ended up.
window.addEventListener('resize', function() {
    setTimeout(function() {
        const container = document.getElementById('printings');
        if (!container) return;
        const dropdown = container.querySelector('.sidebar-printings-dropdown.open');
        if (dropdown) positionPrintings(container, dropdown);
    }, 0);
});

// The label says what pressing the button will do, so it has
// to turn over with the panel: left alone, an open panel goes
// on offering to show what is already on screen.
function setTriggerState(trigger, open) {
    trigger.setAttribute('aria-expanded', open ? 'true' : 'false');
    trigger.setAttribute('aria-label',
        (open ? 'Hide ' : 'Show ') + trigger.dataset.count + ' more editions');
}

function collapsePrintings() {
    const container = document.getElementById('printings');
    if (!container) return;

    // A rebuild starts from the markup as it was served, so
    // the note goes back on the row before we decide again
    // whether there is a panel for it to move into. Taken out
    // first: on a rebuild with the panel still open it is a
    // child of that panel, and would go in the bin with it.
    const oldNote = container.querySelector('.sidebar-printings-note');
    if (oldNote) container.appendChild(oldNote);


    // Clean up previous collapse elements
    const oldDropdown = container.querySelector('.sidebar-printings-dropdown');
    if (oldDropdown) oldDropdown.remove();
    const oldTrigger = container.querySelector('.sidebar-printings-more');
    if (oldTrigger) oldTrigger.remove();
    // Unhide any previously hidden links (from prior hover)
    container.querySelectorAll('a.sidebar-printings-hidden').forEach(a => a.classList.remove('sidebar-printings-hidden'));

    const links = Array.from(container.querySelectorAll('a.printing-symbol'));
    if (links.length < PRINTINGS_THRESHOLD + PRINTINGS_MIN_OVERFLOW) return;

    const overflow = links.slice(PRINTINGS_THRESHOLD);
    overflow.forEach(a => a.classList.add('sidebar-printings-hidden'));

    // The panel: the filter on top, the overflow icons under it.
    const dropdown = document.createElement('div');
    dropdown.className = 'sidebar-printings-dropdown';
    // Only ever one panel on the page - the teardown above
    // drops the last one - so the id the button points at
    // stays unique.
    dropdown.id = 'printings-overflow';
    dropdown.setAttribute('role', 'dialog');
    dropdown.setAttribute('aria-label', 'More editions');

    const filter = document.createElement('input');
    filter.type = 'text';
    filter.className = 'sidebar-printings-filter';
    filter.placeholder = 'Filter editions';
    filter.setAttribute('aria-label', 'Filter editions');
    filter.autocomplete = 'off';
    dropdown.appendChild(filter);

    const list = document.createElement('div');
    list.className = 'sidebar-printings-list';
    overflow.forEach(a => {
        const clone = a.cloneNode(true);
        clone.classList.remove('sidebar-printings-hidden');
        clone.setAttribute('data-track-value', 'overflow');
        list.appendChild(clone);
    });
    dropdown.appendChild(list);

    // The truncation note reads as a footnote to the list it
    // is about, so it travels with it into the panel rather
    // than sitting under the six symbols on the row outside.
    // Moved, not cloned: leaving a copy behind would say
    // there is more to see next to the very row that is not
    // showing it.
    const note = container.querySelector('.sidebar-printings-note');
    if (note) dropdown.appendChild(note);

    // The count is a button that stays the size it reads, so
    // opening the panel does not shove the symbols beside it
    // along the row the way a growing input did.
    const trigger = document.createElement('button');
    trigger.type = 'button';
    trigger.className = 'sidebar-printings-more';
    trigger.textContent = '+' + overflow.length;
    trigger.dataset.count = overflow.length;
    trigger.setAttribute('aria-controls', dropdown.id);
    setTriggerState(trigger, false);
    trigger.addEventListener('click', function() {
        if (dropdown.classList.contains('open')) {
            closePrintings(container);
            return;
        }
        positionPrintings(container, dropdown);
        dropdown.classList.add('open');
        setTriggerState(trigger, true);
        if (window.BAN && window.BAN.track) window.BAN.track('ui.sidebar.printings_more', 'open');
        // The filter is the reason the panel opened: take the
        // caret there so a set can be typed without reaching
        // for it. preventScroll because the panel hangs below
        // this row over the boxes underneath: any scrollable
        // ancestor would otherwise "reveal" it by scrolling
        // the column, dragging the card off the top.
        filter.focus({ preventScroll: true });
    });

    filter.addEventListener('input', function() {
        const q = this.value.trim().toLowerCase();
        if (this.value && !printingsFilterCounted) {
            printingsFilterCounted = true;
            if (window.BAN && window.BAN.track) window.BAN.track('ui.sidebar.printings_more', 'filter_used');
        }
        list.querySelectorAll('a.printing-symbol').forEach(function(a) {
            const title = (a.getAttribute('title') || a.getAttribute('data-ban-title') || '').toLowerCase();
            const href = (a.getAttribute('href') || '').toLowerCase();
            const matches = !q || title.indexOf(q) !== -1 || href.indexOf(q) !== -1;
            a.style.display = matches ? '' : 'none';
        });
    });

    container.appendChild(trigger);
    container.appendChild(dropdown);
}

// The sidebar follows the result under the pointer via mouseenter.
// Pressing a modifier (Cmd/Ctrl) makes the browser re-hit-test
// under the still cursor and fire a phantom `mouseenter` — and
// with the stacked sticky headers that resolves to the pinned
// first card, snapping the panel to the wrong result. Chrome
// fires it with no preceding mousemove; Firefox re-emits a
// same-position mousemove first. Guard against both: require a
// recent *real* (position-changing) move, and ignore any hover
// glued to a keystroke (the phantom's actual cause). A scroll is
// not a move: the scroll handler hit-tests the pointer itself.
var __lastMove = 0, __mx = null, __my = null, __lastKey = 0;
// Set while the scroll handler calls a row's handler after
// hit-testing the pointer itself: that update is trusted by
// construction and must not be filtered as a phantom.
var __hoverTrusted = false;
document.addEventListener('mousemove', function(e) {
    if (e.clientX !== __mx || e.clientY !== __my) {
        __mx = e.clientX; __my = e.clientY; __lastMove = performance.now();
    }
}, true);
['keydown', 'keyup'].forEach(function(ev) {
    document.addEventListener(ev, function() { __lastKey = performance.now(); }, true);
});
function hoverSidebar() {
    var now = performance.now();
    if (!__hoverTrusted && (now - __lastMove > 100 || now - __lastKey < 120)) return;
    updateSidebar.apply(null, arguments);
}
window.hoverSidebar = hoverSidebar;

// The set value tables render inline in the pinned printings
// slot while the column is tall enough; only when inline
// tables would squeeze the scrolling products list below a
// useful height are they stashed behind the hover trigger.
// Measured by un-stashing and reading the body's flex
// leftover, so it tracks the actual image and table heights.
// The threshold and the rule live in js/printings-panel.js.
function updateSetValueMode() {
    var printings = document.getElementById('printings');
    if (!printings) return;
    printings.classList.remove('setvalue-stashed');
    if (!printings.querySelector('.sidebar-setvalue')) return;
    var sidebar = printings.closest('.search-sidebar');
    var body = sidebar ? sidebar.querySelector('.sidebar-body') : null;
    if (body && self.PrintingsPanel.shouldStashSetValue(body.clientHeight)) {
        printings.classList.add('setvalue-stashed');
    }
}

// What tells one card on show from another, so updateSidebar leaves the
// card it already shows alone. Two finishes of a card can share all but
// the card id.
function sidebarCardKey(src, isFoil, isEtched, setCode, cardName, cardId) {
    return [src || '', isFoil ? 'foil' : '', isEtched ? 'etched' : '', setCode || '', cardName || '', cardId || ''].join('\u001f');
}

function updateSidebar(src, printings, products, isFoil, isEtched, setCode, hasWarning, productsCount, releaseDate, cardName, velocity, graded, cardId) {
    var img = document.getElementById('cardImage');
    var cardKey = sidebarCardKey(src, isFoil, isEtched, setCode, cardName, cardId);
    if (img && img.__sidebarCardKey === cardKey) return;
    if (img) img.__sidebarCardKey = cardKey;
    // The sidebar image is reused across hover targets; let a
    // newly assigned source trigger the fallback independently.
    window.setCardArtSource(img, src);
    // The image height feeds the space measurement but only
    // settles on load; resizes move the 52vh cap too.
    if (!img.__setValueHooked) {
        img.__setValueHooked = true;
        img.addEventListener('load', function() {
            updateSetValueMode();
        });
        window.addEventListener('resize', updateSetValueMode);
    }
    var wrapper = document.getElementById('cardImageWrapper');
    if (wrapper) {
        wrapper.setAttribute('data-foil', isFoil ? 'true' : 'false');
        wrapper.setAttribute('data-etched', isEtched ? 'true' : 'false');
        wrapper.setAttribute('data-set', setCode);
        wrapper.setAttribute('data-date', releaseDate || '');
        wrapper.setAttribute('data-name', cardName || '');
        // A revealed warning stays revealed, and a click on it does nothing, so it counts nothing.
        if (hasWarning && wrapper.classList.contains('cw-revealed')) {
            wrapper.classList.add('content-warning');
            wrapper.removeAttribute('data-track');
        } else if (hasWarning) {
            wrapper.classList.add('content-warning');
            wrapper.setAttribute('data-track', 'ui.result.image');
            wrapper.setAttribute('data-track-value', 'reveal_warning');
        } else {
            wrapper.classList.remove('content-warning');
            wrapper.setAttribute('data-track', 'ui.result.image');
            wrapper.setAttribute('data-track-value', 'focus_search');
        }
    }
    // printings/products are DOM nodes cloned from the result's own
    // <template> (never HTML text - CodeQL js/xss-through-dom), or null.
    // Insert their childNodes, not the wrapper div, so markup lands flat.
    var printingsEl = document.getElementById('printings');
    if (printings) {
        printingsEl.replaceChildren(...printings.childNodes);
    } else {
        printingsEl.replaceChildren();
    }
    collapsePrintings();
    updateSetValueMode();

    // A different card, so whatever the last one was pressed
    // into does not carry over to a list it was not about.
    setProductsExpanded(null);

    let productDiv = document.getElementById('products');
    if (productDiv) {
        if (products && products.firstChild) {
            productDiv.replaceChildren(...products.childNodes);
        } else {
            productDiv.textContent = 'n/a';
        }
    }
    let productCountSpan = document.getElementById('productsCount');
    if (productCountSpan) {
        productCountSpan.textContent = productsCount > 0 ? productsCount : '';
    }
    // The Graded page's Sales Velocity row, cloned like the products.
    let velocityDiv = document.getElementById('sidebarVelocity');
    if (velocityDiv) {
        if (velocity && velocity.firstChild) {
            velocityDiv.replaceChildren(...velocity.childNodes);
        } else {
            velocityDiv.replaceChildren();
        }
    }
    // The link to this card's graded copies, or back to its singles.
    let switchDiv = document.getElementById('sidebarSwitch');
    if (switchDiv) {
        if (graded && graded.firstChild) {
            switchDiv.replaceChildren(...graded.childNodes);
        } else {
            switchDiv.replaceChildren();
        }
    }
}

// The sort row's grid button and chart link wrap, when they do not fit,
// onto a line search.css clips away. Make those inert as well, so a
// clipped one also leaves the tab order and the accessibility tree.
function markClippedSortExtras(extras) {
    const line = extras.getBoundingClientRect();
    extras.querySelectorAll('a, button').forEach(function(el) {
        el.inert = el.getBoundingClientRect().top >= line.bottom;
    });
}
document.addEventListener('DOMContentLoaded', function() {
    const extras = document.querySelector('.search-sort-extras');
    if (!extras) return;
    new ResizeObserver(function() { markClippedSortExtras(extras); }).observe(extras);
});

// data-hover holds eight scalars; the printings/products HTML lives in
// the header's <template class="result-hover"> child instead. Header,
// template and body are siblings, so walk back from inside the body.
// An image grid tile's header is the one at its place among the rows.
function headerFor(el) {
    var tile = el.closest && el.closest('.result-tile');
    if (tile) {
        var at = Array.prototype.indexOf.call(tile.parentElement.children, tile);
        return document.querySelectorAll('.search-results .result-header')[at] || null;
    }
    var node = el;
    while (node && node.nodeType === 1) {
        if (node.classList.contains('result-header')) return node;
        if (node.classList.contains('result-body')) break;
        node = node.parentElement;
    }
    if (!node) return null;
    var sib = node.previousElementSibling;
    while (sib && !sib.classList.contains('result-header')) sib = sib.previousElementSibling;
    return sib;
}

function hoverDataFor(el) {
    var header = headerFor(el);
    if (!header) return null;
    if (header.__hoverData) return header.__hoverData;
    var raw = header.getAttribute('data-hover');
    if (!raw) return null;
    var args;
    try { args = JSON.parse(raw); } catch (e) { return null; }
    var cardId = header.getAttribute('data-card-id');
    header.__hoverData = {
        args: args,
        cardId: cardId,
        tpl: header.querySelector('.result-hover'),
        key: sidebarCardKey(httpURL(args[0]), args[1], args[2], args[3], args[7], cardId),
    };
    return header.__hoverData;
}
window.hoverDataFor = hoverDataFor;
window.updateSidebar = updateSidebar;

// Builds updateSidebar's argument list from hoverDataFor's eight
// scalars: clones the result's template for the printings/products/velocity/switch
// nodes, and runs the image URL through httpURL so a tampered attribute
// can reach img.src as nothing but http(s).
function hoverArgsFrom(data) {
    var a = data.args;
    var printings = null, products = null, velocity = null, graded = null;
    if (data.tpl && data.tpl.content) {
        var frag = data.tpl.content.cloneNode(true);
        printings = frag.querySelector('.hover-printings');
        // The page sends each printings row once; the result names its row.
        var row = printings && document.getElementById('printings-row-' + printings.getAttribute('data-row'));
        if (row) printings.appendChild(row.content.cloneNode(true));
        products = frag.querySelector('.hover-products');
        velocity = frag.querySelector('.hover-velocity');
        graded = frag.querySelector('.hover-switch');
    }
    return [httpURL(a[0]), printings, products, a[1], a[2], a[3], a[4], a[5], a[6], a[7], velocity, graded, data.cardId];
}

// The result header whose card the sidebar shows, for the backpack keys.
var shownHeader = null;

// Shared by callers that used to rely on the removed inline
// onmouseenter (keyboard paging, the scroll hit-test, chart legend
// hover). trusted bypasses the phantom-hover guard; returns whether a row was found.
function showHoverFor(el, trusted) {
    var header = headerFor(el);
    var data = header && hoverDataFor(header);
    if (!data) return false;
    // Every bubbling mouseover lands here: the card on show already is
    // not worth cloning its template for updateSidebar to ignore
    var img = document.getElementById('cardImage');
    if (img && img.__sidebarCardKey === data.key) {
        shownHeader = header;
        return true;
    }
    var args = hoverArgsFrom(data);
    if (trusted) {
        __hoverTrusted = true;
        try {
            window.hoverSidebar.apply(null, args);
        } finally {
            __hoverTrusted = false;
        }
    } else {
        window.hoverSidebar.apply(null, args);
    }
    // The phantom guard may have turned the hover away
    if (img && img.__sidebarCardKey === data.key) shownHeader = header;
    return true;
}
window.showHoverFor = showHoverFor;

// Ctrl/Cmd+B adds a copy of the card on show to the active backpack and
// Alt/Option+B takes one out, as the buttons on its header do. A held
// key adds once, and a hidden sidebar shows no card to act on. The search
// box is autofocused, so it passes the keys on; other fields keep them.
document.addEventListener('keydown', function(e) {
    var add = (e.ctrlKey || e.metaKey) && !e.altKey;
    var take = e.altKey && !e.ctrlKey && !e.metaKey;
    if (e.shiftKey || !(add || take)) return;
    // Option+B types "∫" on a Mac, so its keyCode names the key
    if (e.key !== 'b' && e.key !== 'B' && e.keyCode !== 66) return;
    var t = e.target;
    var searchBox = t.id === 'nav-searchbox' || t.id === 'searchbox';
    if (t.isContentEditable || (!searchBox && /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
    // The "∫" Option+B types would replace the query even with nothing to take
    if (take && e.key !== 'b' && e.key !== 'B') e.preventDefault();
    // An open dialog or backpack panel covers the card, wherever the focus
    // is; a browser too old for the check goes by the focus
    if ((window.banDialogOpen && window.banDialogOpen()) || document.querySelector('#backpack-panel.open')) return;
    if (t.closest && t.closest('[role="dialog"], #backpack-panel')) return;
    var img = document.getElementById('cardImage');
    if (!shownHeader || !shownHeader.isConnected || !img) return;
    // checkVisibility is missing before Safari 17.4 and Firefox 125
    if (typeof img.checkVisibility === 'function' ? !img.checkVisibility() : !img.getClientRects().length) return;
    var btn = shownHeader.querySelector(take ? '.pack-minus-btn' : '.pack-btn');
    var act = take ? window.takeFromBackpack : window.addToBackpack;
    // A hidden minus means no NM copy to take
    if (!btn || btn.hidden || typeof act !== 'function') return;
    e.preventDefault();
    if (e.repeat) return;
    if (window.BAN && window.BAN.track) window.BAN.track('ui.search.key', take ? 'pack_take' : 'pack_add');
    act(btn);
});

document.addEventListener('DOMContentLoaded', function() {
    var results = document.querySelector('.search-results');
    if (!results) return;
    results.addEventListener('mouseover', function(e) {
        showHoverFor(e.target, false);
    });
    // Seed the sidebar with the first result, as the inline call used to;
    // with no results, the empty src still reaches updateSidebar so
    // setCardArtSource falls back to the game's card back.
    var first = results.querySelector('.result-header');
    var seed = first ? hoverDataFor(first) : null;
    if (seed) shownHeader = first;
    updateSidebar.apply(null, seed ? hoverArgsFrom(seed) : ['', null, null, false, false, '', false, 0, '', '']);
});
