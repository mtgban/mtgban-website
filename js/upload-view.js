// The card view: rows drawn as card images, in the Results and in each
// Optimizer store. The toolbar's button sets both tabs and is kept per
// browser; a store's own button sets that store alone, for this page. With
// nothing kept, a phone starts the Optimizer on cards, and the Results
// start on rows unless the page names its own start view (a shared list's
// public page starts on cards).
var UPLOAD_VIEW_STORE = 'mtgban_upload_view';

(function () {
    var results = document.getElementById('panel-results');
    var panel = document.getElementById('panel-optimizer');
    if (!results && !panel) return;
    var all = document.querySelector('.res-view-btn');
    var stores = panel ? panel.querySelectorAll('.opt-store') : [];

    function press(btn, cards) {
        if (!btn) return;
        btn.setAttribute('aria-pressed', cards ? 'true' : 'false');
        btn.classList.toggle('on', cards);
    }

    // A card's name link is stretched over its image, so only the cards'
    // link names the printing: a row has it in its Set column already
    function show(store, cards) {
        store.classList.toggle('opt-cards', cards);
        press(store.querySelector('.opt-view-btn'), cards);
        store.querySelectorAll('.opt-name-text a').forEach(function (a) {
            if (cards) {
                a.setAttribute('title', a.getAttribute('data-card-title'));
            } else {
                a.removeAttribute('title');
                a.removeAttribute('data-ban-title');
            }
        });
    }

    function optimizerOpen() {
        return !!(panel && panel.classList.contains('active'));
    }

    // The toolbar's button reads the open tab: the Results' view, or on only
    // while every store shows cards. It is counted as that tab's control.
    function showAll() {
        if (!all) return;
        var opt = optimizerOpen();
        press(all, opt
            ? stores.length > 0 && !panel.querySelector('.opt-store:not(.opt-cards)')
            : !!results && results.classList.contains('ures-cards'));
        if (opt) all.setAttribute('data-track', 'ui.optimizer');
        else all.setAttribute('data-track', 'ui.upload.result');
    }

    var saved = '';
    try { saved = localStorage.getItem(UPLOAD_VIEW_STORE) || ''; } catch (e) {}
    // A store's table is wider than a phone; the Results have rows made for one
    var phone = window.matchMedia('(max-width: 560px)').matches;
    var start = results ? results.getAttribute('data-start-view') : '';
    if (results) results.classList.toggle('ures-cards', saved ? saved === 'cards' : start === 'cards');
    stores.forEach(function (store) { show(store, saved ? saved === 'cards' : phone); });
    showAll();

    if (all) {
        all.addEventListener('click', function () {
            var cards = !all.classList.contains('on');
            if (results) results.classList.toggle('ures-cards', cards);
            stores.forEach(function (store) { show(store, cards); });
            showAll();
            try { localStorage.setItem(UPLOAD_VIEW_STORE, cards ? 'cards' : 'rows'); } catch (e) {}
        });
    }
    // A tab's own onclick has switched the panel by the time this runs
    document.addEventListener('click', function (e) {
        if (e.target.closest && e.target.closest('.res-tab')) showAll();
    });
    if (panel) {
        panel.addEventListener('click', function (e) {
            var btn = e.target.closest('.opt-view-btn');
            if (!btn) return;
            var store = btn.closest('.opt-store');
            show(store, !store.classList.contains('opt-cards'));
            showAll();
        });
    }
})();
