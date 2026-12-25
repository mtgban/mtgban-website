// Offline price sync worker: manifest diff, catalog rebuild, encrypted set blobs, image bundles.
// The page's ?hash= rides on this script's url, so the imports are this build's.
var build = self.location.search;
importScripts('/js/offline/offline-util.js' + build, '/js/offline/offline-db.js' + build, '/js/offline/offline-format.js' + build);
importScripts('/js/vendor/fflate.min.js' + build, '/js/offline/offline-images.js' + build);

var cancelled = false;

self.onmessage = function(ev) {
    var msg = ev.data || {};
    if (msg.type === 'cancel') {
        cancelled = true;
    } else if (msg.type === 'sync') {
        cancelled = false;
        syncInTurn(msg);
    }
};

// One tab syncs at a time. The next one reads what the last one stored, so
// it fetches only what is still missing. Without locks, a tab syncs at once.
function syncInTurn(msg) {
    var locks = self.navigator && self.navigator.locks;
    if (!locks) return runSync(msg);
    return locks.request('mtgban-offline-sync', function() { return runSync(msg); });
}

function post(m) { self.postMessage(m); }

function forbidden(stage) {
    var err = new Error('forbidden');
    err.stage = stage;
    return err;
}

// Same-origin credentials carry the BAN_SIG cookie; 403 means lapsed access.
function fetchChecked(url, stage, opts) {
    var options = Object.assign({ credentials: 'same-origin' }, opts);
    return fetch(url, options).then(function(resp) {
        if (resp.status === 403) throw forbidden(stage);
        if (!resp.ok) {
            var err = new Error('http ' + resp.status);
            err.stage = stage;
            throw err;
        }
        return resp;
    });
}

// Images stage: runs after prices within the same sync message.
// Asks the site for permission to read the image tree from the bucket. This
// is the only image-related request that goes to the site; the bytes never do.
async function fetchBucketAuth() {
    var resp = await fetch('/api/offline/bucket-auth', { credentials: 'same-origin' });
    if (!resp.ok) throw new Error('bucket authorization: HTTP ' + resp.status);
    return await resp.json();
}

async function runImagesStage(manifest, imgEditions, isCancelled) {
    var sel = Array.isArray(imgEditions) ? imgEditions : [];
    // Deselected editions release their cached images before new work starts.
    await OfflineImages.evictImages({
        sel: sel,
        getImgStates: function () { return OfflineDB.getAllRows('imgstate'); },
        deleteImgState: function (code) { return OfflineDB.deleteRow('imgstate', code); },
    });
    if (sel.length === 0) {
        await OfflineDB.setMeta('imgCount', 0);
        return { bytes: 0, missing: [], failed: 0 };
    }
    var rows = await OfflineDB.getAllRows('imgstate');
    var states = {};
    rows.forEach(function (r) { states[r.code] = r; });
    var res = await OfflineImages.syncImages({
        images: (manifest && manifest.images) || {},
        sel: sel,
        states: states,
        cancelled: isCancelled,
        putImgState: function (row) { return OfflineDB.putRow('imgstate', row); },
        getBucketAuth: fetchBucketAuth,
        post: function (msg) { self.postMessage(msg); },
    });
    // Refresh the status snapshot: imgCount is per-image, summed from manifest.
    var after = await OfflineDB.getAllRows('imgstate');
    var imgMap = (manifest && manifest.images) || {};
    var imgCount = after.filter(function (r) { return r.done; }).reduce(function (sum, r) {
        return sum + (imgMap[r.code] ? imgMap[r.code].n : 1);
    }, 0);
    await OfflineDB.setMeta('imgCount', imgCount);
    return { bytes: res.bytes, missing: res.missing || [], failed: res.failed || 0 };
}

async function runSync(msg) {
    var stage = 'manifest';
    try {
        post({ type: 'progress', stage: 'manifest', done: 0, total: 1 });
        var manifest = await fetchChecked('/api/offline/manifest.json', 'manifest', { cache: 'no-cache' })
            .then(function(r) { return r.json(); });
        post({ type: 'progress', stage: 'manifest', done: 1, total: 1 });

        // msg.full is the settings "force resync" button: take everything the
        // manifest lists rather than only what changed since last time.
        var fullResync = !!msg.full;
        var key = await self.OfflineDB.ensureKey();

        stage = 'catalog';
        var catalogVersion = await self.OfflineDB.getMeta('catalogVersion');
        if (manifest.catalog && indexStamp(manifest.catalog) !== catalogVersion) {
            post({ type: 'progress', stage: 'catalog', done: 0, total: 1 });
            var catalog = await fetchChecked('/api/offline/catalog.json', 'catalog', { cache: 'no-cache' })
                .then(function(r) { return r.json(); });
            await rebuildCatalog(catalog);
            await self.OfflineDB.setMeta('catalogVersion', indexStamp(catalog.version));
            post({ type: 'progress', stage: 'catalog', done: 1, total: 1 });
        }

        stage = 'prices';
        var stores = msg.stores || [];
        var editions = msg.editions || [];
        // A different store subset changes payload content: resync everything.
        var storesKey = stores.slice().sort().join(',');
        fullResync = fullResync || storesKey !== await self.OfflineDB.getMeta('storesKey');

        var have = {};
        (await self.OfflineDB.listSetVersions()).forEach(function(row) { have[row.code] = row.version; });

        var changed = Object.keys(manifest.sets || {}).filter(function(code) {
            if (editions.length > 0 && editions.indexOf(code) < 0) return false;
            return fullResync || have[code] !== manifest.sets[code];
        }).sort();

        var state = { done: 0, failed: 0, bytes: 0, idx: 0 };
        var forbiddenErr = null;
        var pump = async function() {
            for (;;) {
                if (cancelled || forbiddenErr) return;
                var i = state.idx++;
                if (i >= changed.length) return;
                var code = changed[i];
                try {
                    state.bytes += await syncSet(code, manifest.sets[code], stores, key);
                    have[code] = manifest.sets[code];
                    state.done++;
                } catch (e) {
                    // Lapsed access fails every set alike; anything else costs
                    // only this one, which keeps its old version and retries
                    // on the next sync
                    if (e && e.message === 'forbidden') {
                        forbiddenErr = e;
                        return;
                    }
                    state.failed++;
                    // A full resync can leave the failed set's row stamped with
                    // this version, which the next sync would skip: unstamp it,
                    // keeping its prices for offline use
                    if (fullResync) {
                        try { await unstampSet(code); } catch (e2) {}
                    }
                }
                post({ type: 'progress', stage: 'prices', done: state.done + state.failed, total: changed.length, code: code });
            }
        };
        // Two lanes: modest parallelism without hammering the server.
        await Promise.all([pump(), pump()]);
        if (forbiddenErr) throw forbiddenErr;

        // Whether every set now has the manifest's prices: no set failed, and no
        // cancel left one unfetched.
        var current = state.done === changed.length;

        // The banner's warning. A failed refresh of a stored set is not one of
        // these: its cards are still there, at their old prices.
        await self.OfflineDB.setMeta('missingSets', Object.keys(manifest.sets || {}).filter(function(code) {
            return (editions.length === 0 || editions.indexOf(code) >= 0) && !(code in have);
        }).length);

        if (!cancelled) {
            // Edition-filtered runs must not record storesKey as fully resynced.
            if (editions.length === 0) await self.OfflineDB.setMeta('storesKey', storesKey);
            await self.OfflineDB.setMeta('manifest', manifest);
            await self.OfflineDB.setMeta('authLapsed', false);
        }
        var imgMissing = [];
        var imgFailed = 0;
        // A sync that did not ask for images leaves the downloaded ones be:
        // its empty selection would read as every edition deselected.
        if (msg.images) {
            try {
                var imgResult = await runImagesStage(manifest, msg.imgEditions, function() { return cancelled; });
                state.bytes += imgResult.bytes;
                imgMissing = imgResult.missing;
                imgFailed = imgResult.failed;
            } catch (err) {
                if (err && err.message === 'forbidden') {
                    try { await self.OfflineDB.setMeta('authLapsed', true); } catch (e) {}
                }
                post({ type: 'error', stage: 'images', message: err.message });
                return;
            }
        }
        post({ type: 'done', images: !!msg.images, changedSets: state.done, failedSets: state.failed, current: current, bytes: state.bytes, imgMissing: imgMissing, imgFailed: imgFailed });
    } catch (err) {
        if (err && err.message === 'forbidden') await self.OfflineDB.setMeta('authLapsed', true);
        post({ type: 'error', stage: (err && err.stage) || stage, message: (err && err.message) || String(err) });
    }
}

// unstampSet makes the next sync fetch a set again: its row loses its version.
// The row keeps the prices of the stores it was last fetched for, until that
// next sync replaces them.
async function unstampSet(code) {
    var row = await self.OfflineDB.getSet(code);
    if (!row) return;
    row.version = null;
    await self.OfflineDB.putSet(row);
}

// Download, re-gzip, encrypt, and store one set payload; returns stored bytes.
async function syncSet(code, version, stores, key) {
    var url = '/api/offline/prices/' + encodeURIComponent(code) + '.bin';
    if (stores.length > 0) url += '?stores=' + encodeURIComponent(stores.join(','));
    var resp = await fetchChecked(url, 'prices');
    // fetch already undid the transport Content-Encoding: this is raw OFP1.
    var raw = await resp.arrayBuffer();
    var gz = await self.OfflineUtil.gzipCompress(raw);
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var blob = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, gz);
    await self.OfflineDB.putSet({ code: code, version: version, iv: iv.buffer, blob: blob });
    return blob.byteLength;
}

// The catalogVersion stamp of an index built from catalog version v by this
// normName, so a new fold rebuilds the index and readers rescan it.
function indexStamp(v) { return v + ':' + self.OfflineUtil.NAME_FOLD; }

// Swap the cards and names stores to a new catalog version.
async function rebuildCatalog(catalog) {
    var cards = [];
    var names = {};
    Object.keys(catalog.cards || {}).forEach(function(uuid) {
        var c = catalog.cards[uuid];
        cards.push({ uuid: uuid, n: c.n, num: c.num, pn: c.pn, r: c.r, set: c.set, f: c.f, e: c.e, s: c.s, p: c.p, i: c.i, fin: c.fin });
        var k = self.OfflineUtil.normName(c.n || '');
        if (!k) return;
        if (!names[k]) names[k] = [];
        names[k].push(uuid);
    });
    // A card's other spellings find it too, as they do online. One no card
    // is named by is suggested as spelled.
    var spelled = {};
    Object.keys(catalog.cards || {}).forEach(function(uuid) {
        (catalog.cards[uuid].a || []).forEach(function(spelling) {
            var k = self.OfflineUtil.normName(spelling);
            if (!k) return;
            if (!names[k]) {
                names[k] = [];
                spelled[k] = spelling;
            }
            if (names[k].indexOf(uuid) === -1) names[k].push(uuid);
        });
    });
    // A name only token pairs carry is marked, for the suggestions to offer last
    var nameRows = Object.keys(names).map(function(k) {
        var row = { key: k, uuids: names[k] };
        if (names[k].every(function(uuid) { return catalog.cards[uuid].tp; })) row.tp = true;
        if (spelled[k]) row.label = spelled[k];
        return row;
    });

    await self.OfflineDB.clearCatalog();
    var CHUNK = 2000;
    for (var i = 0; i < cards.length; i += CHUNK) {
        await self.OfflineDB.putCards({ cards: cards.slice(i, i + CHUNK), names: [] });
    }
    for (var j = 0; j < nameRows.length; j += CHUNK) {
        await self.OfflineDB.putCards({ cards: [], names: nameRows.slice(j, j + CHUNK) });
    }

    // Display dictionaries for the offline shell (OfflineUtil.loadCatalogDicts reads these).
    await self.OfflineDB.setMeta('catalogSets', catalog.sets || {});
    await self.OfflineDB.setMeta('catalogStores', catalog.stores || {});
    await self.OfflineDB.setMeta('catalogFinishes', catalog.finishes || []);
    await self.OfflineDB.setMeta('catalogRarities', catalog.rarities || []);
}
