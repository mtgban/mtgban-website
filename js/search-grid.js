// The results as a grid of card images, switched beside the sort pills and
// remembered in SearchResultsView. The page holds both views and the
// data-view on .search-results says which one shows.
(function () {
    var results = document.querySelector('.search-results[data-view]');
    var toggle = document.getElementById('gridToggle');
    if (!results || !toggle) return;
    var tiles = Array.from(results.querySelectorAll('.result-tile'));
    var headers = Array.from(results.querySelectorAll('.result-header'));

    function apply(view) {
        results.setAttribute('data-view', view);
        toggle.classList.toggle('active', view === 'grid');
        toggle.setAttribute('aria-pressed', view === 'grid' ? 'true' : 'false');
    }

    // topIndex is the first card of list the reader has not scrolled past:
    // the last pinned header among the rows, the first tile still
    // half on show. Past them all it is the last one.
    function topIndex(view) {
        var line = document.querySelector('.navbar-v2').getBoundingClientRect().bottom;
        if (view === 'grid') {
            var at = tiles.findIndex(function (t) {
                var box = t.getBoundingClientRect();
                return (box.top + box.bottom) / 2 > line;
            });
            return at < 0 ? tiles.length - 1 : at;
        }
        // A pinned header stays up while its own offers scroll, so the
        // offers under it say whose turn it is.
        var bodies = results.querySelectorAll('.result-body');
        for (var i = 0; i < bodies.length; i++) {
            if (bodies[i].getBoundingClientRect().bottom > line + headers[i].offsetHeight) return i;
        }
        return Math.max(0, bodies.length - 1);
    }

    toggle.addEventListener('click', function () {
        var from = results.getAttribute('data-view');
        var to = from === 'grid' ? 'rows' : 'grid';
        var at = topIndex(from);
        apply(to);
        setCookie('SearchResultsView', to, 1000);
        // The same card stays at the top; a reader at the top stays there.
        if (window.scrollY === 0 || at === 0) {
            window.scrollTo(0, 0);
            return;
        }
        // A pinned header reports where it is pinned, so measure from the top.
        window.scrollTo(0, 0);
        var line = document.querySelector('.navbar-v2').getBoundingClientRect().bottom + 21;
        window.scrollTo(0, (to === 'grid' ? tiles : headers)[at].getBoundingClientRect().top - line);
    });

    // A blurred image takes a first click to show and a second to open.
    results.addEventListener('click', function (e) {
        var art = e.target.closest('.result-tile .content-warning:not(.cw-revealed)');
        if (!art) return;
        e.preventDefault();
        art.classList.add('cw-revealed');
    });

    // Going back can bring up a copy of the page drawn before the switch.
    var saved = getCookie('SearchResultsView');
    if (saved === 'grid' || saved === 'rows') apply(saved);
})();
