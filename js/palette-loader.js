/* Command palette loader. The palette's files (command-palette.js, the
   chips, the guide data and its stylesheet) load on the first Ctrl/Cmd+K
   or "/" rather than with every page; until then this holds the shortcuts
   and, once the files are in, replays the keystroke that fetched them so
   the palette opens the way it would have. */
(function () {
    'use strict';

    if (!window.__BAN_PALETTE) return;

    var loading = null;

    function load() {
        if (loading) return loading;
        // command-palette.js reads the other two as it runs, so it goes last;
        // the guide page already carries its own guide-data.js.
        var scripts = ['/js/palette-chips.js'];
        if (!window.__BAN_GUIDE) scripts.push('/js/guide-data.js');
        scripts.push('/js/command-palette.js');
        scripts.forEach(preloadScript);
        // The palette builds its overlay as its script runs, so the
        // stylesheet has to be in place before any script executes.
        loading = loadStylesheet('/css/command-palette.css').then(function () {
            var runs = scripts.map(loadScript);
            // The palette runs without the others, and once it ran a retry
            // would run it twice, so only its own failure is one
            runs.slice(0, -1).forEach(function (run) { run.catch(failed); });
            return runs[runs.length - 1];
        }).catch(function (err) {
            loading = null;
            throw err;
        });
        return loading;
    }

    // The palette's own shortcuts: Ctrl/Cmd+K anywhere, "/" outside a field.
    function wanted(e) {
        if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.keyCode === 75)) return true;
        if (e.key !== '/') return false;
        var el = document.activeElement;
        var tag = el ? el.tagName.toLowerCase() : '';
        if (tag === 'input' || tag === 'textarea' || tag === 'select') return false;
        return !(el && el.isContentEditable);
    }

    function failed(err) {
        if (window.console) window.console.error('command palette: ' + err.message);
    }

    function onKeydown(e) {
        if (!wanted(e) || window.innerWidth < 768) return;
        e.preventDefault();
        // A press while the files load is the browser's no more than the first
        if (loading) return;
        // A Ctrl+K matched by keyCode alone (a non-Latin layout) replays as 'k'
        var replay = new KeyboardEvent('keydown', {
            key: e.key === '/' ? '/' : 'k', keyCode: e.keyCode,
            ctrlKey: e.ctrlKey, metaKey: e.metaKey, bubbles: true, cancelable: true
        });
        load().then(function () {
            document.removeEventListener('keydown', onKeydown);
            document.dispatchEvent(replay);
        }, failed);
    }

    document.addEventListener('keydown', onKeydown);
})();
