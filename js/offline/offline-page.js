// What the desktop and mobile offline pages share: the database, the search
// box, the browser history and running a query. Each page's own script draws.
(function (root) {
    'use strict';

    // Mirrors MaxSearchResults; no pagination in v1.
    var PAGE_SIZE = 100;
    // What a keystroke prices and draws, a screen and some to spare. The pause
    // fills in the rest of the page.
    var TYPING_ROWS = 10;
    // How long the box stays still before the answer settles.
    var PAUSE_MS = 350;

    function hiddenList(name) {
        return (getCookie(name) || '').split(',').filter(Boolean);
    }

    // sealedURL says the URL asks for sealed products: the shell's own mode, or
    // the sealed page it stands in for.
    function sealedURL() {
        return location.pathname === '/sealed' || new URLSearchParams(location.search).get('sealed') === '1';
    }

    // start runs a page. hooks names its surface, its search boxes (the ids of
    // each and its form) and resultsId, and how it draws: render(el, page, exec,
    // ctx). page.typing says an answer is still being typed. Optional are ready()
    // at page load, cleared() when the box empties, queryChanged(q) when the query
    // or the singles or sealed mode may have, page load included, move(step) for an
    // arrow key, recount(total, shown) when only an answer's size changed, toTop()
    // where the results scroll rather than the page, and closeKeyboard to give up
    // the box on Enter.
    function start(hooks) {
        var dicts = null;
        var env = null;
        var exec = null;
        var ctx = null;
        var sealedMode = sealedURL();
        // Suggestions read the current mode off this shared deps object.
        var searchDeps = null;
        // The latest search. One still running when a newer one starts, or the
        // box empties, is left to finish unseen.
        var latestSearch = 0;
        // The latest draw, as a new sort of the same answer also has to price
        // rows and can be overtaken.
        var latestDraw = 0;
        var lastQuery = '';
        // The last query counted as a search, so a reload or a sync of it is not another.
        var countedQuery = '';
        // Whether the box is ahead of the last answer that settled.
        var typing = false;
        var pauseTimer = null;
        // The top of what is on screen, null until something is.
        var shownTop = null;
        // The rows on screen, in order, whether they settled, and their notices.
        var shown = null;
        var boxes = [];
        var sortMode = getCookie('SearchDefaultSort') || 'chrono';
        var reverse = false;
        if (sortMode === 'hybrid') sortMode = 'alpha';

        function countSearch(q) {
            if (!q || q === countedQuery) return;
            countedQuery = q;
            if (window.BAN && window.BAN.track) window.BAN.track('ui.offline.search');
        }

        function live() {
            return root.OfflineLive.on(hooks.surface);
        }

        function call(name) {
            if (hooks[name]) hooks[name]();
        }

        function queryChanged(q) {
            if (hooks.queryChanged) hooks.queryChanged(q);
        }

        function urlQuery() {
            return new URLSearchParams(location.search).get('q') || '';
        }

        function resultsEl() {
            return document.getElementById(hooks.resultsId);
        }

        // Every box but the one being typed in shows the query too.
        function fillBoxes(q, typedIn) {
            boxes.forEach(function (box) {
                if (box !== typedIn) box.value = q;
            });
        }

        function sortPills() {
            return document.querySelectorAll('[data-sort]');
        }

        function paintPills() {
            sortPills().forEach(function (b) {
                b.classList.toggle('active', b.getAttribute('data-sort') === sortMode);
                b.classList.toggle('reversed', b.getAttribute('data-sort') === sortMode && reverse);
            });
        }

        function needsAllPrices() {
            return sortMode === 'retail' || sortMode === 'buylist';
        }

        // A price sort needs every row priced, so it waits for the pause.
        function order(results, draft) {
            if (draft && needsAllPrices()) OfflineQuery.sortResults(results, 'chrono', false, ctx.sets);
            else OfflineQuery.sortResults(results, sortMode, reverse, ctx.sets, ctx.preferred);
        }

        // Draw the last answer again, as a new sort asks, which also ends typing.
        function repaint() {
            if (typing) settle(lastQuery.trim()).catch(showErrorNotice);
            else if (exec) redraw().catch(showErrorNotice);
        }

        // Compose a shell URL carrying the query and active mode, and the mark
        // of the Graded page the exits lead back to.
        function buildUrl(q) {
            var parts = [];
            if (q) parts.push('q=' + encodeURIComponent(q));
            if (sealedMode) parts.push('sealed=1');
            if (new URLSearchParams(location.search).get('graded') === '1') parts.push('graded=1');
            return parts.length ? '?' + parts.join('&') : location.pathname;
        }

        // A sync, here or in another tab, can bring new sets and stores.
        async function readDicts() {
            dicts = await OfflineUtil.loadCatalogDicts();
            if (ctx) {
                ctx.sets = dicts.sets;
                ctx.stores = dicts.stores;
            }
            if (searchDeps) searchDeps.sets = dicts.sets;
        }

        async function setup() {
            // Warm the shared connection; rejects when IndexedDB is unavailable.
            await OfflineDB.open();
            await readDicts();
            var version;
            var cards = null;
            var reads = 0;
            var applied = 0;
            var sync;
            env = {
                normName: OfflineUtil.normName,
                // A slower, older read must not take a newer search back to the
                // catalog it replaced.
                searchState: async function () {
                    var read = ++reads;
                    var state = await OfflineDB.searchState();
                    var loaded = await OfflineDB.catalog(state.catalogVersion);
                    if (read > applied) {
                        applied = read;
                        version = state.catalogVersion;
                        cards = loaded;
                        var synced = sync !== undefined && sync !== state.syncStamp;
                        sync = state.syncStamp;
                        if (synced) await readDicts();
                    }
                    return state;
                },
                lookupName: OfflineDB.lookupName,
                allNames: function () { return OfflineDB.allNames(version); },
                getCard: function (uuid) { return cards.byId.get(uuid); },
                allCards: function () { return cards.list; },
                loadSetPayload: OfflineUtil.loadSetPayload
            };
            // In the background, so the first search doesn't wait on it.
            env.searchState().then(function () { return env.allNames(); }).catch(function () {});
            var graded = new URLSearchParams(location.search).get('graded') === '1';
            ctx = {
                sets: dicts.sets,
                stores: dicts.stores,
                hiddenSellers: hiddenList(graded ? 'SearchGradedSellersList' : 'SearchSellersList'),
                hiddenVendors: hiddenList('SearchVendorsList'),
                byStore: getCookie('SearchListingPriority') === 'stores',
                preferred: {seller: getCookie('SearchSellersPriority'), vendor: getCookie('SearchVendorsPriority')},
                buylistSecondary: getCookie('SearchBuylistSecondary') || '',
                graded: graded
            };
        }

        // What this page shows of an answer, read when it is priced. stale says
        // nobody is waiting for it any more.
        function view(draft, stale) {
            return {
                size: draft ? TYPING_ROWS : PAGE_SIZE,
                order: function (results) { order(results, draft); },
                bestMatch: !draft && live(),
                allPrices: draft ? null : needsAllPrices,
                stale: stale
            };
        }

        // A new answer starts from the top, however far down the last one was read.
        function followTop(answer) {
            var top = answer.results.length + ':' +
                answer.results.slice(0, TYPING_ROWS).map(function (row) { return row.uuid; }).join();
            if (live() && shownTop !== null && top !== shownTop) {
                if (hooks.toTop) hooks.toTop();
                else window.scrollTo(0, 0);
            }
            shownTop = top;
        }

        function notices(answer) {
            return (answer.unsupported || []).join('\n') + (answer.truncated ? '+' : '');
        }

        // unchanged says an answer would only draw what is on screen again. A
        // draft with the same rows keeps them in the order shown, which a settled
        // one has to match row for row.
        function unchanged(answer, draft) {
            if (!shown || shown.ids.length !== answer.results.length) return false;
            if (draft) {
                var have = new Set(shown.ids);
                return answer.results.every(function (row) { return have.has(row.uuid); });
            }
            return shown.settled && shown.notices === notices(answer) &&
                answer.results.every(function (row, i) { return row.uuid === shown.ids[i]; });
        }

        // samePage says a draft would draw the rows a typed screen already has,
        // leaving only the count to change.
        function samePage(answer) {
            return !!shown && !shown.settled && answer.page.length === Math.min(shown.ids.length, TYPING_ROWS) &&
                answer.page.every(function (row, i) { return row.uuid === shown.ids[i]; });
        }

        function remember(answer, draft) {
            exec = answer;
            shown = {
                ids: answer.results.map(function (row) { return row.uuid; }),
                settled: !draft,
                notices: notices(answer)
            };
        }

        function draw(draft) {
            remember(exec, draft);
            var page = Object.assign({}, exec, {
                results: exec.page,
                typing: draft,
                pageRows: Math.min(exec.results.length, PAGE_SIZE)
            });
            hooks.render(resultsEl(), page, exec, ctx);
            paintPills();
            followTop(exec);
        }

        async function redraw() {
            var turn = ++latestDraw;
            var answer = exec;
            var complete = await OfflineQuery.showPage(answer, env, view(false));
            if (turn !== latestDraw || answer !== exec) return;
            // A set that could not be opened changes the answer itself
            if (complete) {
                draw(false);
                call('toTop');
            }
            else runQuery(lastQuery).catch(showErrorNotice);
        }

        function read(q, draft) {
            var parsed = OfflineQuery.parse(q, dicts.finishes, dicts.rarities, dicts.sets, {draft: draft});
            parsed.sealed = sealedMode;
            return parsed;
        }

        // keep leaves the screen alone when the answer would not change it, as
        // typing asks; anything else draws, as new prices or a new sort may.
        async function runQuery(q, keep) {
            var search = ++latestSearch;
            var draft = typing;
            latestDraw++;
            lastQuery = q;
            if (!q) {
                exec = null;
                shownTop = null;
                shown = null;
                resultsEl().innerHTML = '';
                call('cleared');
                return;
            }
            var parsed = read(q, draft);
            // What is on screen stays up until there is something better to show
            if (draft && !OfflineQuery.answerable(parsed, env)) return;
            var answer;
            try {
                answer = await OfflineQuery.execute(parsed, env, view(draft, function () {
                    return search !== latestSearch;
                }));
            } catch (err) {
                if (search === latestSearch) throw err;
                return;
            }
            if (search !== latestSearch) return;
            latestDraw++;
            if (draft && !answer.results.length) return;
            if (keep && unchanged(answer, draft)) return;
            if (keep && draft && samePage(answer)) {
                remember(answer, draft);
                if (hooks.recount) hooks.recount(answer.results.length, Math.min(answer.results.length, PAGE_SIZE));
                followTop(answer);
                return;
            }
            exec = answer;
            draw(draft);
        }

        // settle gives the exact answer to q: read as finished, in best-match
        // order, the whole page. Back lands here rather than on a half-typed query.
        function settle(q, keep) {
            clearTimeout(pauseTimer);
            typing = false;
            history.replaceState(null, '', buildUrl(q));
            queryChanged(q);
            countSearch(q);
            return runQuery(q, keep);
        }

        // The URL waits for the pause: Safari throws on over 100 history changes
        // in 30 seconds.
        function typed(value) {
            var q = value.trim();
            clearTimeout(pauseTimer);
            if (!q) {
                settle(q).catch(showErrorNotice);
                return;
            }
            if (!typing) {
                typing = true;
                history.pushState(null, '', buildUrl(q));
            }
            queryChanged(q);
            pauseTimer = setTimeout(function () {
                // A letter or two can't be said to find nothing; Enter still asks
                if (OfflineQuery.answerable(read(value, true), env)) settle(q, true).catch(showErrorNotice);
                else history.replaceState(null, '', buildUrl(q));
            }, PAUSE_MS);
            runQuery(value, true).catch(showErrorNotice);
        }

        // Runs fn once what is being typed has settled, as a key that moves
        // through the results needs the whole page under it.
        function afterTyping(fn) {
            var ready = typing ? settle(lastQuery.trim(), true) : Promise.resolve();
            ready.then(fn).catch(showErrorNotice);
        }

        function showErrorNotice(err) {
            shown = null;
            call('cleared');
            resultsEl().innerHTML =
                '<div class="offline-notice offline-notice-warn">Offline data is not ready. Enable offline mode in Settings and let a sync finish.</div>';
            console.error('offline shell setup failed', err);
        }

        document.addEventListener('DOMContentLoaded', function () {
            // The shell served at another path stands in for a page the network could not reach.
            if (location.pathname !== '/offline' && window.BAN && window.BAN.track) window.BAN.track('ui.offline.failover');
            call('ready');
            queryChanged(urlQuery());
            boxes = hooks.boxes.map(function (ids) { return document.getElementById(ids[0]); }).filter(Boolean);
            sortPills().forEach(function (b) {
                b.addEventListener('click', function () {
                    var mode = b.getAttribute('data-sort');
                    reverse = (mode === sortMode) ? !reverse : false;
                    sortMode = mode;
                    repaint();
                });
            });

            window.addEventListener('popstate', function () {
                var q = urlQuery();
                clearTimeout(pauseTimer);
                typing = false;
                sealedMode = sealedURL();
                queryChanged(q);
                if (searchDeps) searchDeps.sealed = sealedMode;
                fillBoxes(q);
                runQuery(q).catch(showErrorNotice);
            });

            // A sync brings new prices, so a settled answer is read again, and one
            // still being typed draws afresh rather than keeping the screen
            document.addEventListener('offline:synced', function () {
                if (typing) shown = null;
                else if (exec) runQuery(lastQuery).catch(showErrorNotice);
            });

            setup().then(function () {
                searchDeps = {
                    normName: OfflineUtil.normName,
                    allNames: OfflineDB.allNames,
                    getCard: OfflineDB.getCard,
                    sets: dicts.sets,
                    sealed: sealedMode
                };
                hooks.boxes.forEach(function (ids) {
                    mountBox(document.getElementById(ids[0]), document.getElementById(ids[1]));
                });
                var q = urlQuery();
                fillBoxes(q);
                countSearch(q.trim());
                return runQuery(q);
            }).catch(showErrorNotice);

            function mountBox(box, form) {
                OfflineSearch.mount({
                    input: box,
                    form: form,
                    deps: searchDeps,
                    live: live,
                    onType: function (value) {
                        fillBoxes(value, box);
                        typed(value);
                    },
                    onArrow: function (step) {
                        afterTyping(function () {
                            if (hooks.move) hooks.move(step);
                        });
                    },
                    onSubmit: function (q) {
                        if (live() && hooks.closeKeyboard) box.blur();
                        fillBoxes(q, box);
                        if (typing) {
                            settle(q, true).catch(showErrorNotice);
                            return;
                        }
                        // Live, Enter on what has already settled has nothing to add
                        if (live() && q === lastQuery) return;
                        history.pushState(null, '', buildUrl(q));
                        queryChanged(q);
                        countSearch(q);
                        runQuery(q).catch(showErrorNotice);
                    }
                });
            }
        });

        return {
            sealed: function () { return sealedMode; },
            afterTyping: afterTyping
        };
    }

    root.OfflinePage = {start: start};
})(typeof self !== 'undefined' ? self : globalThis);
