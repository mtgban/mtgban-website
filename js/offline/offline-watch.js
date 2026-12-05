/*
 * Failover hook for online pages: when offline mode is enabled and the
 * backend stops answering, offer the /offline shell via a dismissible toast.
 */
(function () {
    'use strict';

    function buildOfflineHref(pathname, search) {
        var sealed = pathname === '/sealed';
        var graded = pathname === '/graded';
        var hasQuery = pathname === '/search' || graded || sealed;
        var q = hasQuery ? new URLSearchParams(search).get('q') : null;
        var parts = [q ? 'q=' + encodeURIComponent(q) : '', sealed ? 'sealed=1' : '', graded ? 'graded=1' : ''].filter(Boolean);
        return '/offline' + (parts.length ? '?' + parts.join('&') : '');
    }

    self.OfflineWatch = { buildOfflineHref: buildOfflineHref };

    if (location.pathname === '/offline' || document.getElementById('offline-banner')) return;

    // Already choosing offline: the "unreachable" nudge would be redundant.
    try { if (window.OfflinePrefer && OfflinePrefer.get()) return; } catch (e) {}

    // Single pref check; opted-out users pay nothing further (no timers).
    var enabled = false;
    try {
        enabled = window.OfflineMode ? OfflineMode.enabled()
            : localStorage.getItem('offline_mode') === 'true';
    } catch (e) {}
    if (!enabled) return;

    var PROBE_TIMEOUT_MS = 5000;
    var CONFIRM_MS = 20000;
    var INTERVAL_MS = 60000;
    var dismissed = false;
    var toast = null;
    var link = null;

    function probe() {
        var ctrl = new AbortController();
        var timer = setTimeout(function () { ctrl.abort(); }, PROBE_TIMEOUT_MS);
        return fetch('/healthz', { cache: 'no-store', signal: ctrl.signal })
            .then(function (res) { return res.ok; })
            .catch(function () { return false; })
            .then(function (ok) { clearTimeout(timer); return ok; });
    }

    // A laptop waking from sleep fails its first probes until Wi-Fi is
    // back, so a failure counts only when a second probe agrees.
    function confirmedProbe() {
        return probe().then(function (ok) {
            if (ok) return true;
            return new Promise(function (r) { setTimeout(r, CONFIRM_MS); }).then(probe);
        });
    }

    function buildToast() {
        toast = document.createElement('div');
        toast.className = 'offline-watch-toast';
        toast.setAttribute('role', 'status');

        var msg = document.createElement('span');
        msg.textContent = 'BAN is unreachable.';

        link = document.createElement('a');
        link.href = '/offline';
        link.textContent = 'Browse offline';
        link.setAttribute('data-track', 'ui.offline.banner');
        link.setAttribute('data-track-value', 'browse_offline');

        var close = document.createElement('button');
        close.type = 'button';
        close.setAttribute('aria-label', 'Dismiss');
        close.textContent = '×';
        close.setAttribute('data-track', 'ui.offline.banner');
        close.setAttribute('data-track-value', 'dismiss');
        close.addEventListener('click', function () {
            dismissed = true;
            hideToast();
        });

        toast.appendChild(msg);
        toast.appendChild(link);
        toast.appendChild(close);
        document.body.appendChild(toast);
    }

    function showToast() {
        if (dismissed) return;
        if (!toast) buildToast();
        link.href = buildOfflineHref(location.pathname, location.search);
        // Force reflow so the show transition runs on first append.
        void toast.offsetWidth;
        toast.classList.add('show');
    }

    function hideToast() {
        if (toast) toast.classList.remove('show');
    }

    var latest = 0;

    function check() {
        // Only the newest check decides, so a slow failure cannot
        // reopen the toast after a later probe saw the site back.
        var id = ++latest;
        confirmedProbe().then(function (ok) {
            if (id !== latest) return;
            if (ok) {
                // Recovery re-arms the toast for the next outage.
                dismissed = false;
                hideToast();
            } else {
                showToast();
            }
        });
    }

    window.addEventListener('offline', check);
    window.addEventListener('online', check);
    setInterval(function () {
        // Visibility gate: background tabs stay quiet.
        if (document.hidden) return;
        check();
    }, INTERVAL_MS);
})();
