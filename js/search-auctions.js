// The Graded page's Live Auctions column (templates/partials/search-columns.html,
// docs/adr/0015-auction-lots-seller.md). The server writes each lot's end as
// an absolute UTC time, which is what shows with scripts off; this turns it
// into the time left and keeps it current, so a page held open or served from
// a cache stays right. A lot whose end passes is hidden, a slab left with no
// open lot loses its header, and a column left with none says so.
//
// The Graded page's eBay block too: each listing's time element says how
// long ago it was last seen ("captured 3 hours ago"), and this keeps it current in
// the server's words. A listing past the maximum age stays until the next
// page: the server, not the reader, decides what is shown.
//
// Time is the server's: the column says when it was drawn (data-now), and the
// gap between that and the reader's clock, taken once when the script first
// runs, corrects every count after it, so a clock set fast or slow shows what
// the server would. Elapsed time is the reader's own clock. A page put back
// from the back/forward cache keeps the gap it had; one read again from the
// browser's cache on a history step carries an old data-now that would make
// the clock look fast, so there a gap that puts the time back is not taken
// (one that puts it forward still proves the clock slow).
(function () {
    'use strict';

    var MINUTE = 60 * 1000;
    // How often the counts move: they read in minutes, so twice a minute keeps
    // each within half a minute of the truth.
    var TICK = 30 * 1000;

    // left is the time from now to an end ms away in words: days and hours,
    // hours and minutes, minutes, or "ending" in its last minute.
    function left(ms) {
        if (ms < MINUTE) return 'ending';
        var minutes = Math.floor(ms / MINUTE);
        var hours = Math.floor(minutes / 60);
        var days = Math.floor(hours / 24);
        if (days > 0) return days + 'd ' + (hours % 24) + 'h';
        if (hours > 0) return hours + 'h ' + (minutes % 60) + 'm';
        return minutes + 'm';
    }

    // label is what a lot's time element says ms before its end.
    function label(ms) {
        var words = left(ms);
        return words === 'ending' ? words : 'ends in ' + words;
    }

    // ago is how long ago something was seen, ms before now, in the words
    // the server writes: minutes, hours, then days, never under a minute.
    function ago(ms) {
        var minutes = Math.floor(ms / MINUTE);
        var hours = Math.floor(minutes / 60);
        var n = Math.max(minutes, 1), unit = 'minute';
        if (hours >= 24) {
            n = Math.floor(hours / 24);
            unit = 'day';
        } else if (hours > 0) {
            n = hours;
            unit = 'hour';
        }
        return 'captured ' + n + ' ' + unit + (n === 1 ? '' : 's') + ' ago';
    }

    // offset is what to add to the reader's clock to get the server's, from
    // when the page was drawn (server) and the reader's clock then (reader);
    // 0 where the page gives no time. restored is a page read again on a
    // history step, whose drawn time may be old.
    function offset(server, reader, restored) {
        if (isNaN(server)) return 0;
        var gap = server - reader;
        return restored && gap < 0 ? 0 : gap;
    }

    // tidy hides each slab header with no open lot under it, and shows the
    // column's note where no lot is left.
    function tidy(col) {
        var open = 0;
        var head = null, shown = 0;
        var rows = col.querySelectorAll('.rows-main > *');
        function close() {
            if (head) head.hidden = shown === 0;
        }
        for (var i = 0; i < rows.length; i++) {
            var row = rows[i];
            if (row.classList.contains('auction-group')) {
                close();
                head = row;
                shown = 0;
            } else if (!row.hidden) {
                shown++;
                open++;
            }
        }
        close();
        var none = col.querySelector('.auction-none');
        if (none) none.hidden = open > 0;
    }

    // tick brings every lot under root up to now, the server's time: the
    // time left on each, and hidden once its end has passed; and every eBay
    // listing's age. A time the page cannot read is left as the server wrote
    // it.
    function tick(root, now) {
        var cols = root.querySelectorAll('.auctions-col[data-now]');
        for (var c = 0; c < cols.length; c++) {
            var rows = cols[c].querySelectorAll('[data-ends]');
            for (var i = 0; i < rows.length; i++) {
                var row = rows[i];
                var end = Date.parse(row.getAttribute('data-ends'));
                if (isNaN(end)) continue;
                var ms = end - now;
                if (ms <= 0) {
                    row.hidden = true;
                    continue;
                }
                var time = row.querySelector('time');
                if (!time) continue;
                var words = label(ms);
                if (time.textContent !== words) time.textContent = words;
            }
            tidy(cols[c]);
        }
        var ebay = root.querySelectorAll('.ebay-col[data-now]');
        for (var e = 0; e < ebay.length; e++) {
            var times = ebay[e].querySelectorAll('time[datetime]');
            for (var t = 0; t < times.length; t++) {
                var seen = Date.parse(times[t].getAttribute('datetime'));
                if (isNaN(seen)) continue;
                var said = ago(now - seen);
                if (times[t].textContent !== said) times[t].textContent = said;
            }
        }
    }

    // restoredFromHistory says whether the page was read again on a history
    // step, where the browser may hand back its cached copy.
    function restoredFromHistory() {
        if (typeof performance === 'undefined' || !performance.getEntriesByType) return false;
        var nav = performance.getEntriesByType('navigation')[0];
        return !!nav && nav.type === 'back_forward';
    }

    var first = typeof document !== 'undefined' && document.querySelector &&
        (document.querySelector('.auctions-col[data-now]') || document.querySelector('.ebay-col[data-now]'));
    if (first) {
        var gap = offset(Date.parse(first.getAttribute('data-now')), Date.now(), restoredFromHistory());
        var run = function () {
            tick(document, Date.now() + gap);
        };
        run();
        setInterval(run, TICK);
        // A tab in the background is throttled; it catches up when it is back
        document.addEventListener('visibilitychange', function () {
            if (!document.hidden) run();
        });
        // A page put back from the back/forward cache has missed its ticks
        window.addEventListener('pageshow', function (e) {
            if (e.persisted) run();
        });
    }

    self.SearchAuctions = { left: left, label: label, ago: ago, offset: offset, tick: tick };
})();
