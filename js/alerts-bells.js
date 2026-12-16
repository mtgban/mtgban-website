// The price alert bells on search and upload rows: fills the ones whose card
// already has an alert, and loads the alert dialog's script and stylesheets
// the first time one is pressed, rather than with every page.
(function () {
    'use strict';

    var BELLS = '.alert-link[data-card-id], .m-actions-alert[data-card-id]';

    // A bell fills in, like the star, for a card that already has an alert;
    // one with data-side only for an alert on that side.
    function markBells(list) {
        var set = {};
        list.forEach(function (a) {
            set[a.card_id] = true;
            set[a.side + ' ' + a.card_id] = true;
        });
        Array.prototype.forEach.call(document.querySelectorAll(BELLS), function (b) {
            var id = b.getAttribute('data-card-id');
            var side = b.getAttribute('data-side');
            var on = set[side ? side + ' ' + id : id] === true;
            b.classList.toggle('active', on);
            b.title = on ? 'Price alert set' : 'Set a price alert';
        });
    }

    function markExistingBells() {
        if (!document.querySelector(BELLS)) return;
        fetch('/api/alerts/', { credentials: 'same-origin' }).then(function (res) {
            if (!res.ok) throw new Error('request failed: ' + res.status);
            return res.json();
        }).then(function (list) { markBells(list || []); }).catch(function () {});
    }

    // Upload's bells sit in Filtered out's bulk rows and in Not bought, under
    // every store's rows, so their alerts are read when the first section
    // holding one comes into view.
    function markBellsOnSight() {
        var section = document.getElementById('opt-filtered-out');
        if (!section || !section.querySelector('.alert-link')) section = document.getElementById('opt-not-bought');
        if (!section || !window.IntersectionObserver) { markExistingBells(); return; }
        var seen = new window.IntersectionObserver(function (entries) {
            if (!entries.some(function (e) { return e.isIntersecting; })) return;
            seen.disconnect();
            markExistingBells();
        });
        seen.observe(section);
    }

    var loading = false;
    var wanted = null;

    // Stands in for the dialog's own openAlertModal, which alerts.js puts in
    // its place as it runs.
    function open(opts) {
        // The last bell pressed while the files load is the one that opens
        wanted = opts;
        if (loading) return;
        loading = true;
        preloadScript('/js/alerts.js');
        // Sheets first, in this order: alerts.js unhides the dialog as it
        // opens, and alerts.css adjusts the settings modal's rules
        Promise.all([loadStylesheet('/css/settings-modal.css'), loadStylesheet('/css/alerts.css')])
            .then(function () { return loadScript('/js/alerts.js'); })
            .then(function () { window.openAlertModal(wanted); })
            .catch(function (err) {
                loading = false;
                if (window.console) window.console.error('alerts: ' + err.message);
            });
    }

    document.addEventListener('DOMContentLoaded', markBellsOnSight);
    window.markAlertBells = markExistingBells;
    window.openAlertModal = open;
})();
