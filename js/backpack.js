// The backpack: cards collected across searches with a count each, kept in
// localStorage (synced by user-state.js), shown in a side panel from the
// navbar, and sent to Upload as one list.
(function () {
    "use strict";

    var KEY = "mtgban_backpack";
    var PENDING_KEY = "mtgban_backpack_pending_clear";
    var SENT_KEY = "mtgban_backpack_sent";
    var UNDO_KEY = "mtgban_backpack_undo";
    var ACTIVE_KEY = "mtgban_backpack_active";
    var TABS_KEY = "mtgban_backpack_tabs";
    var PANEL_KEY = "mtgban_backpack_panel";
    var NAME_MAX = 40;
    // A dragged panel row carries its key under this type, which only the
    // backpack tabs take.
    var DRAG_TYPE = "application/x-mtgban-backpack";
    var TAB_DRAG_TYPE = "application/x-mtgban-backpack-tab";
    var UNDO_MAX = 20;
    // The reader's tier sets each backpack's size and how many backpacks
    // they keep; the page's base template hands both over.
    var MAX = window.BAN_BACKPACK_MAX > 0 ? window.BAN_BACKPACK_MAX : 100;
    var TABS = window.BAN_BACKPACK_TABS > 0 ? window.BAN_BACKPACK_TABS : 1;
    var MAX_QTY = 999;
    // The most Upload's own price menu takes.
    var MAX_PAID = 1000000;

    var CONDS = ListStorage.backpackConds;

    // read drops entries without a string id, holds each qty to 1..999 and
    // gives each a grade, NM when it has none, and a backpack, 1 when it
    // has none. paid, what each copy cost, is there only once known.
    function read() {
        return ListStorage.read(KEY).filter(function (e) { return e && typeof e.id === "string" && e.id !== ""; }).map(function (e) {
            e.qty = Math.max(1, Math.min(MAX_QTY, parseInt(e.qty, 10) || 1));
            e.cond = ListStorage.backpackCond(e);
            e.pack = ListStorage.backpackPack(e);
            e.paid = paidOf(e.paid);
            return e;
        });
    }
    // paidOf is v as a price paid, in cents, undefined when it is none.
    function paidOf(v) {
        var n = Math.round(Number(v) * 100) / 100;
        return n > 0 && n <= MAX_PAID ? n : undefined;
    }
    // blend averages into e's price paid that of n copies about to join it;
    // copies with no price take the others'.
    function blend(e, n, paid) {
        if (!paid) return;
        e.paid = e.paid ? paidOf((e.paid * e.qty + paid * n) / (e.qty + n)) : paid;
    }
    // pinField is the entry's field for the store a Move to on Upload put
    // its card in on mode's side, retail or buylist: one shorthand names a
    // store's two sides, so each side keeps its own. "-" is Not bought.
    function pinField(mode) { return mode === "buylist" ? "buylistStore" : "retailStore"; }
    // exclField is the entry's field for the stores an Exclude on Upload
    // kept its card from on mode's side, a list of shorthands.
    function exclField(mode) { return mode === "buylist" ? "buylistExcluded" : "retailExcluded"; }
    // joinPins gives entry to the stores from keeps for a side to has none
    // on, and the stores from is kept from on top of to's, less the store
    // the side keeps it in, as a move there lifts an Exclude of it.
    function joinPins(to, from) {
        ["retail", "buylist"].forEach(function (mode) {
            var f = pinField(mode), x = exclField(mode);
            if (!to[f] && from[f]) to[f] = from[f];
            var kept = (to[x] || []).concat(from[x] || []).filter(function (st, i, all) {
                return st !== to[f] && all.indexOf(st) === i;
            });
            if (kept.length) to[x] = kept; else delete to[x];
        });
    }
    // An entry is one card in one grade in one backpack; key names it.
    var key = ListStorage.backpackKey;
    // idOf is the card a key names, and packOf its backpack.
    function idOf(k) { return String(k).split("/").pop().split("|")[0]; }
    function packOf(k) {
        var cut = String(k).indexOf("/");
        return cut < 0 ? 1 : ListStorage.backpackPack({ pack: k.slice(0, cut) });
    }
    function find(list, k) {
        for (var i = 0; i < list.length; i++) { if (key(list[i]) === k) return i; }
        return -1;
    }
    // now stamps on the server's clock when user-state.js has one.
    function now() { return window.UserState && typeof window.UserState.now === "function" ? window.UserState.now() : Date.now(); }
    function live() { return read().filter(ListStorage.isLive); }
    // tabs lists the backpacks in strip order, each {pack, name}: the synced
    // list, backpack 1 alone when there is none, then any backpack holding
    // cards the list does not name, so no card is out of reach.
    function tabs() {
        var saved = storedTabs().filter(function (t) { return t && !t.del; });
        if (!saved.length) saved = [{ pack: 1 }];
        var out = [], seen = {};
        saved.forEach(function (t) {
            var p = t && ListStorage.backpackPack(t);
            if (!p || seen[p]) return;
            seen[p] = true;
            out.push({ pack: p, name: String(t.name || "").slice(0, NAME_MAX) || "Backpack " + p });
        });
        live().map(function (e) { return e.pack; }).sort(function (a, b) { return a - b; }).forEach(function (p) {
            if (seen[p]) return;
            seen[p] = true;
            out.push({ pack: p, name: "Backpack " + p });
        });
        return out;
    }
    function storedTabs() {
        try {
            var saved = JSON.parse(localStorage.getItem(TABS_KEY) || "[]");
            return Array.isArray(saved) ? saved : [];
        } catch (e) { return []; }
    }
    // saveTabs stores the strip's list stamped for the sync merge: a tab
    // added or renamed takes now as m, one dropped from the strip stays as
    // {pack, del, m}, and o, on every tab, is when it was last reordered.
    function saveTabs(list) {
        var t = now(), was = {}, before = [], o = 0;
        var shown = tabs().map(function (x) { return x.pack; });
        storedTabs().forEach(function (x) {
            var p = x && ListStorage.backpackPack(x);
            if (!p || was[p]) return;
            was[p] = x;
            if (!x.del) before.push(p);
            o = Math.max(o, x.o || 0);
        });
        var packs = list.map(function (x) { return x.pack; });
        var kept = packs.filter(function (p) { return before.indexOf(p) >= 0; });
        if (kept.join() !== before.filter(function (p) { return packs.indexOf(p) >= 0; }).join()) o = t;
        var out = list.map(function (x) {
            var cur = was[x.pack];
            var m = cur && !cur.del && cur.name === x.name ? cur.m : t;
            return { pack: x.pack, name: x.name, m: m, o: o };
        });
        shown.forEach(function (p) {
            if (packs.indexOf(p) < 0) out.push({ pack: p, del: true, m: t });
        });
        Object.keys(was).forEach(function (p) {
            if (was[p].del && packs.indexOf(+p) < 0 && shown.indexOf(+p) < 0) out.push(was[p]);
        });
        try { localStorage.setItem(TABS_KEY, JSON.stringify(out)); } catch (e) {}
    }

    // active is the backpack the search buttons and the panel act on, the
    // first tab when the one last picked is gone.
    function active() {
        var p;
        try { p = ListStorage.backpackPack({ pack: localStorage.getItem(ACTIVE_KEY) }); } catch (e) { p = 1; }
        var list = tabs();
        return list.some(function (t) { return t.pack === p; }) ? p : list[0].pack;
    }
    function setActive(p) { try { localStorage.setItem(ACTIVE_KEY, String(p)); } catch (e) {} }

    // sentPack is, on the Upload page showing a send's cards, the backpack
    // that send came from.
    var sentPack = 0;
    function packName(p) {
        var list = tabs();
        if (list.length < 2) return "the backpack";
        var t = list.filter(function (x) { return x.pack === p; })[0];
        return t ? t.name : "the backpack";
    }
    // shownName is the active backpack's name wherever the panel's strip
    // shows one, which the buttons that act on it say; none without a strip.
    function shownName() {
        var list = tabs(), p = active();
        if (TABS < 2 && list.length < 2) return "";
        return list.filter(function (t) { return t.pack === p; })[0].name;
    }
    function inPack(p) { return live().filter(function (e) { return e.pack === p; }); }
    // ordered is backpack p's own order, the active one's by default,
    // newest first and a card's grades best first, which Clear, a send and
    // the Upload list follow; the panel shows it under the reader's sort.
    function ordered(p) {
        var list = inPack(p || active()), at = cardAt(list);
        return list.sort(function (a, b) { return (b.t || 0) - (a.t || 0) || at[a.id] - at[b.id] || CONDS.indexOf(a.cond) - CONDS.indexOf(b.cond); });
    }
    // cardIn is where list holds a live entry of e's card in e's backpack.
    function cardIn(list, e) {
        for (var i = 0; i < list.length; i++) {
            if (!list[i].del && list[i].id === e.id && list[i].pack === e.pack) return i;
        }
        return -1;
    }
    // nth is where list holds backpack p's n-th live entry, past its last
    // one when it holds fewer, and the front for an n not given.
    function nth(list, p, n) {
        var seen = 0, end = 0;
        for (var i = 0; i < list.length && typeof n === "number"; i++) {
            if (list[i].del || list[i].pack !== p) continue;
            if (seen++ === n) return i;
            end = i + 1;
        }
        return end;
    }
    // cardAt is where each card first shows in list: cards added at once
    // share their time, and keep the order they were stored in.
    function cardAt(list) {
        var at = {};
        list.forEach(function (e, i) { if (!(e.id in at)) at[e.id] = i; });
        return at;
    }
    // A Clear tombstones every card, so keep as many tombstones as cards,
    // more than the limits allow on a backpack kept over a lowered tier.
    function save(list) {
        var kept = ListStorage.backpackOrder(list).map(function (e) { return e.del ? ListStorage.backpackGone(e) : e; });
        ListStorage.save(KEY, kept, kept.length, Math.max(MAX * TABS, kept.length));
    }
    // full says, with a toast, when backpack p or all of them together have
    // no room for another product.
    function full(p) {
        if (inPack(p).length >= MAX) toast("Backpack is full (" + MAX + " products)");
        else if (live().length >= MAX * TABS) toast("Backpacks are full (" + MAX * TABS + " products in all)");
        else return false;
        return true;
    }

    function count() {
        var copies = 0, cards = 0;
        inPack(active()).forEach(function (e) { copies += e.qty || 1; cards++; });
        return { copies: copies, cards: cards };
    }

    function toast(msg) {
        var t = document.getElementById("m-fav-toast") || document.getElementById("desktop-fav-toast") || document.getElementById("backpack-toast");
        if (!t) {
            t = document.createElement("div");
            t.setAttribute("class", "search-toast");
            t.setAttribute("id", "backpack-toast");
            document.body.appendChild(t);
        }
        t.textContent = msg;
        t.classList.add("show");
        setTimeout(function () { t.classList.remove("show"); }, 2000);
    }

    // ---- undo ----

    // The tab's undo steps, oldest first: each holds the entries one change
    // touched as they were before it, {k, gone: true} for one not in, and
    // {tabs} for the backpack list when the change was to it.
    function undoSteps() {
        try {
            var s = JSON.parse(sessionStorage.getItem(UNDO_KEY) || "[]");
            return Array.isArray(s) ? s : [];
        } catch (e) { return []; }
    }
    function saveUndoSteps(steps) {
        try { sessionStorage.setItem(UNDO_KEY, JSON.stringify(steps.slice(-UNDO_MAX))); } catch (e) {}
    }

    // remember records the entries keys name in list before a change to
    // them, and the backpack list when given it.
    function remember(list, keys, tabsBefore) {
        var step = keys.map(function (k) {
            var i = find(list, k);
            if (i >= 0 && !list[i].del) return placed(list, i);
            return { k: k, gone: true };
        });
        if (tabsBefore) step.push({ tabs: tabsBefore });
        var steps = undoSteps();
        steps.push(step);
        saveUndoSteps(steps);
    }

    // placed is a copy of list[i] holding its place among its backpack's
    // cards, which undo puts it back at.
    function placed(list, i) {
        var was = JSON.parse(JSON.stringify(list[i]));
        was.pos = 0;
        for (var j = 0; j < i; j++) if (!list[j].del && list[j].pack === was.pack) was.pos++;
        return was;
    }

    // undo puts back the cards the last change touched, stamped now so the
    // sync merge keeps them over what that change wrote, and opens the
    // backpack they are in.
    function undo() {
        var steps = undoSteps();
        var step = steps.pop();
        if (!step) return false;
        saveUndoSteps(steps);
        var list = read();
        var t = now();
        var pack = 0;
        step.forEach(function (was) {
            if (was.tabs) { saveTabs(was.tabs); return; }
            var k = was.k || key(was);
            pack = pack || packOf(k);
            var idx = find(list, k);
            if (was.gone) {
                if (idx >= 0 && !list[idx].del) { list[idx].del = t; list[idx].m = t; }
                return;
            }
            if (idx >= 0) list.splice(idx, 1);
            was.m = t;
            var pos = was.pos;
            delete was.pos;
            // Back beside the card's other grades, or at its place
            var at = cardIn(list, was);
            list.splice(at >= 0 ? at : nth(list, was.pack, pos), 0, was);
        });
        save(list);
        if (pack) setActive(pack);
        return true;
    }

    // addTab opens a new, empty backpack numbered past every one shown or
    // deleted, so a deleted backpack's tombstone keeps its number to itself.
    function addTab() {
        var list = tabs();
        if (list.length >= TABS) return false;
        var p = list.concat(storedTabs()).reduce(function (n, t) {
            return t ? Math.max(n, ListStorage.backpackPack(t)) : n;
        }, 0) + 1;
        list.push({ pack: p, name: "Backpack " + p });
        saveTabs(list);
        setActive(p);
        return true;
    }

    // moveTab puts backpack p where backpack q is in the strip, q stepping
    // aside toward where p was.
    function moveTab(p, q) {
        var list = tabs();
        var packs = list.map(function (t) { return t.pack; });
        var from = packs.indexOf(p), to = packs.indexOf(q);
        if (from < 0 || to < 0 || from === to) return false;
        list.splice(to, 0, list.splice(from, 1)[0]);
        saveTabs(list);
        return true;
    }

    // renameTab names backpack p; a blank name keeps the one it has.
    function renameTab(p, name) {
        name = String(name || "").trim().slice(0, NAME_MAX);
        if (!name) return;
        saveTabs(tabs().map(function (t) { return t.pack === p ? { pack: t.pack, name: name } : t; }));
    }

    // deleteTab drops backpack p and its cards as one undo step; the last
    // backpack stays.
    function deleteTab(p) {
        var before = tabs();
        if (before.length < 2) return;
        var list = read();
        var t = now();
        var gone = list.filter(function (e) { return !e.del && e.pack === p; });
        remember(list, gone.map(key), before);
        // Before the cards go, while the strip still shows p
        saveTabs(before.filter(function (x) { return x.pack !== p; }));
        gone.forEach(function (e) { e.del = t; e.m = t; });
        save(list);
    }

    function toastCeiling() { toast(MAX_QTY + " copies is the most for one product"); }

    // add puts one more copy of the row's card in the active backpack, NM
    // unless cond names a grade; a removed card comes back as one copy.
    function add(data, cond) {
        if (!data || !data.id) return false;
        var list = read();
        var t = now();
        var p = active();
        var k = key({ id: data.id, cond: cond, pack: p });
        var idx = find(list, k);
        if (idx >= 0 && !list[idx].del) {
            var next = Math.min(MAX_QTY, list[idx].qty + 1);
            if (next === list[idx].qty) { toastCeiling(); return false; }
            remember(list, [k]);
            list[idx].qty = next;
            list[idx].m = t;
        } else {
            if (full(p)) return false;
            remember(list, [k]);
            if (idx >= 0) list.splice(idx, 1);
            list.unshift({
                id: data.id, name: data.name || "", edition: data.edition || "", set: data.set || "",
                number: data.number || "", finishTag: data.finishTag || "", finishClass: data.finishClass || "",
                img: data.img || "", cw: !!data.cw, cond: cond || "NM", pack: p, qty: 1, t: t, m: t
            });
        }
        save(list);
        return true;
    }

    // setQty sets the copies of the entry k names; below one removes it.
    function setQty(k, qty) {
        var list = read();
        var t = now();
        for (var i = 0; i < list.length; i++) {
            if (key(list[i]) !== k || list[i].del) continue;
            var next = Math.min(MAX_QTY, qty);
            if (qty >= 1 && next === list[i].qty) { if (qty > MAX_QTY) toastCeiling(); return; }
            remember(list, [k]);
            if (qty < 1) { list[i].del = t; list[i].m = t; }
            else { list[i].qty = next; list[i].m = t; }
        }
        save(list);
    }

    function remove(k) { setQty(k, 0); }

    // setPaid sets what each copy of the entry k names cost; blank or zero
    // takes the price away, and one it cannot use leaves it. It says whether
    // the price changed.
    function setPaid(k, v) {
        var list = read();
        var i = find(list, k);
        var paid = paidOf(v);
        if (i < 0 || list[i].del || list[i].paid === paid) return false;
        if (!paid && Math.round(Number(v) * 100) !== 0) return false;
        remember(list, [k]);
        list[i].paid = paid;
        list[i].m = now();
        save(list);
        return true;
    }

    // setCond moves the entry k names to grade cond, keeping its copies and
    // its place; when the card already holds that grade the copies join it.
    function setCond(k, cond) { relocate(k, cond, 0); }

    // moveTo moves the entry k names, every copy, to backpack p; when p holds
    // the card in that grade the copies join it.
    function moveTo(k, p) { return relocate(k, "", p); }

    // relocate moves the entry k names to grade cond in backpack p, each
    // left as it is when not given, keeping its copies, its place and its
    // stores; copies joining an entry keep that entry's. A new
    // entry in another backpack needs room there, and copies joining one
    // must stay within 999; says whether it moved.
    function relocate(k, cond, p) {
        var list = read();
        var i = find(list, k);
        if (i < 0 || list[i].del) return false;
        var e = list[i];
        cond = cond || e.cond;
        p = p || e.pack;
        if (cond === e.cond && p === e.pack) return false;
        var to = key({ id: e.id, cond: cond, pack: p });
        var j = find(list, to);
        var joining = j >= 0 && !list[j].del;
        if (!joining && p !== e.pack && inPack(p).length >= MAX) {
            toast(packName(p) + " is full (" + MAX + " products)");
            return false;
        }
        if (joining && list[j].qty + e.qty > MAX_QTY) { toastCeiling(); return false; }
        var t = now();
        remember(list, [k, to]);
        if (j >= 0 && !list[j].del) {
            blend(list[j], e.qty, e.paid);
            joinPins(list[j], e);
            list[j].qty += e.qty;
            list[j].m = t;
        } else {
            var moved = JSON.parse(JSON.stringify(e));
            moved.cond = cond;
            moved.pack = p;
            moved.m = t;
            if (j >= 0) list.splice(j, 1);
            list.splice(find(list, k), 0, moved);
        }
        e.del = t; e.m = t;
        save(list);
        return true;
    }

    // addCond adds one copy of the card k names in grade cond, a grade the
    // card does not hold yet.
    function addCond(k, cond) {
        var list = read();
        var i = find(list, k);
        if (i < 0 || list[i].del) return false;
        var to = key({ id: list[i].id, cond: cond, pack: list[i].pack });
        var j = find(list, to);
        if (j >= 0 && !list[j].del) return false;
        if (full(list[i].pack)) return false;
        remember(list, [to]);
        var dup = JSON.parse(JSON.stringify(list[i]));
        dup.cond = cond;
        dup.qty = 1;
        dup.m = now();
        if (j >= 0) list.splice(j, 1);
        list.splice(find(list, k) + 1, 0, dup);
        save(list);
        return true;
    }

    // split leaves qty copies paid paid in the entry k names and puts qtyTo
    // copies paid paidTo in the card's grade cond, as one undo step; a blank
    // price takes it away. A new entry needs room; says whether it split.
    function split(k, qty, paid, cond, qtyTo, paidTo) {
        var list = read();
        var i = find(list, k);
        if (i < 0 || list[i].del) return false;
        var to = key({ id: list[i].id, cond: cond, pack: list[i].pack });
        if (to === k) return false;
        var j = find(list, to);
        if ((j < 0 || list[j].del) && full(list[i].pack)) return false;
        remember(list, [k, to]);
        if (j < 0 || list[j].del) {
            var dup = JSON.parse(JSON.stringify(list[i]));
            dup.cond = cond;
            if (j >= 0) list.splice(j, 1);
            list.splice(find(list, k) + 1, 0, dup);
        }
        var t = now();
        fill(list[find(list, k)], qty, paid, t);
        fill(list[find(list, to)], qtyTo, paidTo, t);
        save(list);
        return true;
    }
    // fill sets entry e to qty copies paid paid, removing it below one.
    function fill(e, qty, paid, t) {
        if (qty < 1) e.del = t;
        else e.qty = Math.min(MAX_QTY, qty);
        e.paid = paidOf(paid);
        e.m = t;
    }

    // take takes counts[key] copies of each entry out as one undo step, the
    // entry itself once none is left, and says how many copies went.
    function take(counts) {
        var list = read();
        var t = now();
        var hit = list.filter(function (e) { return !e.del && counts[key(e)] > 0; });
        if (!hit.length) return 0;
        remember(list, hit.map(key));
        var copies = 0;
        hit.forEach(function (e) {
            var n = Math.min(e.qty, counts[key(e)]);
            copies += n;
            if (n === e.qty) e.del = t; else e.qty -= n;
            e.m = t;
        });
        save(list);
        return copies;
    }

    // takable is how many copies take would take out.
    function takable(counts) {
        return live().reduce(function (n, e) { return n + Math.min(e.qty, counts[key(e)] || 0); }, 0);
    }

    // shift moves counts[key] copies of each entry to backpack p as one undo
    // step, joining the card in that grade there or starting it where there
    // is room, and says how many copies went: none when one entry does not fit.
    function shift(counts, p) {
        var list = read();
        var packRoom = MAX - inPack(p).length, allRoom = MAX * TABS - live().length;
        var plan = [], blocked = "";
        list.forEach(function (e) {
            var k = key(e);
            if (e.del || e.pack === p || !(counts[k] > 0)) return;
            var n = Math.min(e.qty, counts[k]);
            var to = key({ id: e.id, cond: e.cond, pack: p });
            var j = find(list, to);
            var joining = j >= 0 && !list[j].del;
            if (joining && list[j].qty + n > MAX_QTY) { blocked = MAX_QTY + " copies is the most for one product"; return; }
            if (!joining) {
                // A split leaves the card in both, one more product in all
                if (packRoom < 1) { blocked = packName(p) + " is full (" + MAX + " products)"; return; }
                if (n < e.qty && allRoom < 1) { blocked = "Backpacks are full (" + MAX * TABS + " products in all)"; return; }
                packRoom--;
                if (n < e.qty) allRoom--;
            }
            plan.push({ e: e, k: k, to: to, n: n });
        });
        if (blocked) { toast(blocked); return 0; }
        if (!plan.length) return 0;
        remember(list, plan.reduce(function (ks, x) { return ks.concat([x.k, x.to]); }, []));
        var t = now(), copies = 0;
        plan.forEach(function (x) {
            var j = find(list, x.to);
            if (j >= 0 && !list[j].del) {
                blend(list[j], x.n, x.e.paid);
                joinPins(list[j], x.e);
                list[j].qty += x.n;
                list[j].m = t;
            } else {
                var moved = JSON.parse(JSON.stringify(x.e));
                moved.pack = p;
                moved.qty = x.n;
                moved.m = t;
                if (j >= 0) list.splice(j, 1);
                list.splice(find(list, x.k), 0, moved);
            }
            if (x.n === x.e.qty) x.e.del = t; else x.e.qty -= x.n;
            x.e.m = t;
            copies += x.n;
        });
        save(list);
        return copies;
    }

    // pin keeps store as where the sent backpack's card id in grade cond
    // goes on mode's side, every grade of it with cond "", as a Move to on
    // the send's Upload page put it, lifting an Exclude of it; "" leaves it
    // to the optimizer again, every Exclude lifted. Not an undo step, as the
    // move itself is not; says whether it changed.
    function pin(id, cond, mode, store) {
        return eachSent(id, cond, function (e) {
            var f = pinField(mode), x = exclField(mode), was = JSON.stringify([e[f], e[x]]);
            if (store) e[f] = store; else delete e[f];
            var left = store ? (e[x] || []).filter(function (st) { return st !== store; }) : [];
            if (left.length) e[x] = left; else delete e[x];
            return JSON.stringify([e[f], e[x]]) !== was;
        });
    }

    // exclude keeps the sent backpack's card id in grade cond, every grade
    // of it with cond "", from store on mode's side, as an Exclude on the
    // send's Upload page did, and from a move there; says whether it changed.
    function exclude(id, cond, mode, store) {
        return eachSent(id, cond, function (e) {
            var f = pinField(mode), x = exclField(mode), moved = e[f] === store;
            if (moved) delete e[f];
            if ((e[x] || []).indexOf(store) !== -1) return moved;
            e[x] = (e[x] || []).concat(store);
            return true;
        });
    }

    // eachSent runs change on the sent backpack's entries of card id in grade
    // cond, every grade with cond "", saving those it says it changed.
    function eachSent(id, cond, change) {
        if (!sentPack) return false;
        var list = read(), t = now(), changed = false;
        list.forEach(function (e) {
            if (e.del || e.id !== id || e.pack !== sentPack || (cond && e.cond !== ListStorage.backpackCond({ cond: cond }))) return;
            if (!change(e)) return;
            e.m = t;
            changed = true;
        });
        if (changed) save(list);
        return changed;
    }

    // pinned is the store the sent backpack keeps its card id in grade
    // cond in on mode's side, any grade's with cond "", or "".
    function pinned(id, cond, mode) {
        if (!sentPack) return "";
        var f = pinField(mode);
        var e = inPack(sentPack).filter(function (x) {
            return x.id === id && x[f] && (!cond || x.cond === ListStorage.backpackCond({ cond: cond }));
        })[0];
        return e ? e[f] : "";
    }

    // unpin clears the store the entry k names keeps on mode's side, as an
    // undo step; says whether it held one.
    function unpin(k, mode) {
        var list = read();
        var i = find(list, k), f = pinField(mode);
        if (i < 0 || list[i].del || !list[i][f]) return false;
        remember(list, [k]);
        delete list[i][f];
        list[i].m = now();
        save(list);
        return true;
    }

    // unexclude lifts the entry k names' Exclude of store on mode's side, as
    // an undo step; says whether it held one.
    function unexclude(k, mode, store) {
        var list = read();
        var i = find(list, k), x = exclField(mode);
        if (i < 0 || list[i].del || (list[i][x] || []).indexOf(store) === -1) return false;
        remember(list, [k]);
        var left = list[i][x].filter(function (st) { return st !== store; });
        if (left.length) list[i][x] = left; else delete list[i][x];
        list[i].m = now();
        save(list);
        return true;
    }

    // clear removes the entries keys names, or every entry in every backpack
    // without it.
    function clear(keys) {
        var list = read();
        var t = now();
        var gone = list.filter(function (e) { return !e.del && (!keys || keys.indexOf(key(e)) !== -1); });
        if (!gone.length) return;
        remember(list, gone.map(key));
        gone.forEach(function (e) { e.del = t; e.m = t; });
        save(list);
    }

    // The entries a send asked to empty after, by key, held in this tab
    // until Upload shows their results; every send replaces or removes them.
    function setPending(keys) {
        try {
            if (keys) sessionStorage.setItem(PENDING_KEY, JSON.stringify(keys));
            else sessionStorage.removeItem(PENDING_KEY);
        } catch (e) {}
    }
    function takePending() {
        try {
            var s = sessionStorage.getItem(PENDING_KEY);
            sessionStorage.removeItem(PENDING_KEY);
            return s ? JSON.parse(s) : null;
        } catch (e) { return null; }
    }

    // sendForm builds the Upload POST the search sidebar and favorites use,
    // with a quantity, a grade and any price paid beside each card, and the
    // stores the entries keep on mode's side as the moves Upload reads.
    function sendForm(mode) {
        var entries = ordered();
        var form = document.createElement("form");
        form.setAttribute("method", "post");
        form.setAttribute("action", "/upload?from=backpack");
        form.style.display = "none";
        var m = document.createElement("input");
        m.type = "hidden"; m.name = "mode"; m.value = mode === "buylist" ? "true" : "false";
        form.appendChild(m);
        entries.forEach(function (e) {
            var h = document.createElement("input");
            h.type = "hidden"; h.name = "hashes"; h.value = e.id;
            form.appendChild(h);
            var q = document.createElement("input");
            q.type = "hidden"; q.name = "hashesQtys"; q.value = String(e.qty || 1);
            form.appendChild(q);
            var c = document.createElement("input");
            c.type = "hidden"; c.name = "hashesCond"; c.value = e.cond;
            form.appendChild(c);
            var p = document.createElement("input");
            p.type = "hidden"; p.name = "hashesPrice"; p.value = e.paid ? String(e.paid) : "";
            form.appendChild(p);
        });
        var side = mode === "buylist" ? "buylist" : "retail", f = pinField(side), x = exclField(side);
        var moves = [];
        entries.forEach(function (e) {
            if (e[f]) moves.push(e.id + "\t" + e.cond + "\t" + e[f]);
            (e[x] || []).forEach(function (st) { moves.push(e.id + "\t" + e.cond + "\t!" + st); });
        });
        if (moves.length) {
            var mv = document.createElement("input");
            mv.type = "hidden"; mv.name = "opt_moves"; mv.value = side + "\n" + moves.join("\n");
            form.appendChild(mv);
        }
        return form;
    }

    // searchQuery is the search for backpack p's cards: on:backpack for a
    // reader keeping one, else its name without the quotes and commas a
    // filter value cannot carry, as search_backpacks.go reads it.
    function searchQuery(p) {
        var list = tabs();
        var t = list.filter(function (x) { return x.pack === p; })[0];
        if (list.length < 2 || !t) return "on:backpack";
        return 'on:"' + t.name.replace(/[",]/g, "").trim() + '"';
    }

    // searchBackpack opens the search for the open backpack once the sync
    // has saved it, or after a few seconds of waiting on that.
    function searchBackpack() {
        if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack", "search");
        var url = "/search?q=" + encodeURIComponent(searchQuery(active()));
        var go = function () { leaving = true; window.location.href = url; };
        var sync = window.UserStateSync && window.UserStateSync.flush;
        var wait = new Promise(function (done) { setTimeout(done, 3000); });
        Promise.race([sync ? window.UserStateSync.flush() : null, wait]).then(go, go);
    }

    // The base template says whether the navbar offers Upload, and Upload
    // checks its own grant too.
    function canUpload() { return !(window.BAN_BACKPACK && window.BAN_BACKPACK.canUpload === false); }
    // onUpload says whether this is Upload, the one page naming what it priced.
    function onUpload() { return !!window.BAN_BACKPACK && "priced" in window.BAN_BACKPACK; }

    // lastMode is the side last picked on Upload, as upload-form.js keeps it.
    function lastMode() {
        try { return localStorage.getItem("uploadMode") === "buylist" ? "buylist" : "retail"; } catch (e) { return "retail"; }
    }

    function send(mode) {
        if (!canUpload() || !ordered().length) return;
        var form = sendForm(mode);
        setPending(emptySwitch && emptySwitch.checked ? ordered().map(key) : null);
        // A send from a send's own page: the ids below are the next page's, not keepSent's
        sentPack = 0;
        try { sessionStorage.setItem(SENT_KEY, JSON.stringify({ pack: active(), ids: ordered().map(function (e) { return e.id; }) })); } catch (e) {}
        document.body.appendChild(form);
        if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack.upload", mode === "buylist" ? "buylist" : "retail");
        leaving = true;
        form.submit();
    }

    // clearIfPriced empties the backpack on the Upload page whose results
    // are the cards a send asked to empty after. Any other Upload page, an
    // error or the bare form, drops the request and keeps the backpack.
    function clearIfPriced() {
        var ban = window.BAN_BACKPACK;
        if (!ban || !("priced" in ban)) return;
        var sent = null;
        try { sent = JSON.parse(sessionStorage.getItem(SENT_KEY) || "null"); } catch (e) {}
        // A re-price posts the rows in the table's order, so the order may differ
        if (sent && Array.isArray(sent.ids) && Array.isArray(ban.priced) && sent.ids.slice().sort().join(",") === ban.priced.slice().sort().join(",")) sentPack = ListStorage.backpackPack(sent);
        var pending = takePending();
        if (!Array.isArray(pending) || !Array.isArray(ban.priced)) return;
        var ids = pending.map(idOf);
        if (ids.join(",") === ban.priced.join(",")) clear(pending);
    }

    // keepSent leaves the send the rows its page would post, as it goes: a
    // card added in another condition, less the rows struck, so the
    // re-price that follows is still the send's.
    function keepSent() {
        if (!sentPack || typeof window.exportRows !== "function") return;
        var ids = [];
        Array.prototype.forEach.call(window.exportRows("all"), function (tr) {
            var id = tr.getAttribute("data-hash");
            if (id && !tr.classList.contains("ures-removed-row")) ids.push(id);
        });
        try { sessionStorage.setItem(SENT_KEY, JSON.stringify({ pack: sentPack, ids: ids })); } catch (e) {}
    }

    // keepPanel notes, as the page goes, that the panel is open and how far
    // its list is scrolled, for a reload of the same page to put it back.
    // A page the panel's own Search or Upload opens starts with it shut.
    var leaving = false;
    function here() { return window.location.pathname + (window.location.search || ""); }
    function keepPanel() {
        try {
            if (leaving || !panel || !panel.classList.contains("open")) sessionStorage.removeItem(PANEL_KEY);
            else sessionStorage.setItem(PANEL_KEY, JSON.stringify({ url: here(), top: listEl.scrollTop }));
        } catch (e) {}
    }

    // restorePanel opens the panel where keepPanel left it, in place rather
    // than sliding in, when this page is the one it was open on.
    function restorePanel() {
        var s = null;
        try {
            s = JSON.parse(sessionStorage.getItem(PANEL_KEY) || "null");
            sessionStorage.removeItem(PANEL_KEY);
        } catch (e) { s = null; }
        if (!s || s.url !== here()) return;
        open(true);
        listEl.scrollTop = Number(s.top) || 0;
    }

    // ---- result rows and the navbar ----

    // describe sets a button's title, its accessible name, which the copy
    // count it shows would otherwise become, and the text labels the phone
    // menu and the collapsed desktop menu give it.
    function describe(b, s) {
        b.setAttribute("title", s);
        b.setAttribute("aria-label", s);
        b.querySelectorAll(".pack-btn-label, .qi-label").forEach(function (n) { n.textContent = s; });
    }

    // markRows marks each card's buttons, which add and take NM copies in the
    // active backpack: the count is those NM copies, and a card held there
    // only in other grades shows no minus and words the add for NM. Where
    // backpacks have names the words end in the active one's.
    function markRows() {
        var nm = {}, other = {};
        inPack(active()).forEach(function (e) { if (e.cond === "NM") nm[e.id] = e.qty; else other[e.id] = true; });
        var name = shownName();
        var suffix = name ? ": " + name : "";
        document.querySelectorAll(".pack-btn").forEach(function (b) {
            var id = b.getAttribute("data-card-id");
            var qty = nm[id], grade = other[id] ? " NM" : "";
            b.classList.toggle("active", !!(qty || other[id]));
            describe(b, (qty ? "Add another" + grade : other[id] ? "Add NM" : "Add to backpack") + suffix);
            var span = b.querySelector(".pack-btn-count");
            if (span) { span.textContent = qty ? String(qty) : ""; span.hidden = !qty; }
        });
        document.querySelectorAll(".pack-minus-btn").forEach(function (b) {
            var id = b.getAttribute("data-card-id");
            var qty = nm[id];
            b.hidden = !qty;
            describe(b, (qty > 1 ? "Remove one" + (other[id] ? " NM" : "") : other[id] ? "Remove NM" : "Remove from backpack") + suffix);
        });
        var held = {};
        inPack(active()).forEach(function (e) { held[e.id + "|" + e.cond] = e.qty; });
        document.querySelectorAll(".pack-grades").forEach(function (list) {
            var id = list.getAttribute("data-card-id");
            var rows = list.querySelectorAll(".pack-grade");
            var open = list.getAttribute("data-open") !== null, folded = false;
            Array.prototype.forEach.call(rows, function (row, i) {
                var cond = row.getAttribute("data-cond");
                var qty = held[id + "|" + cond];
                row.hidden = i > 0 && !open && !qty && row.getAttribute("data-kept") === null;
                folded = folded || row.hidden;
                row.classList.toggle("held", !!qty);
                var less = row.children[0], n = row.children[1].children[0], more = row.children[2];
                less.hidden = !qty;
                describe(less, "Remove one " + cond + suffix);
                describe(more, "Add one " + cond + suffix);
                n.textContent = qty ? String(qty) : "";
                n.hidden = !qty;
            });
            var all = list.querySelector(".pack-grade-all");
            if (all) all.hidden = !folded;
        });
    }

    // gradeList builds the list under a result row's backpack button the
    // first time the pointer reaches it: a minus, the grade with its copies
    // in the active backpack, and a plus, for each grade; a sealed product
    // has the one. markRows shows NM and the grades held, and Show more under
    // them the rest, until the pointer leaves.
    function gradeList(wrap) {
        var btn = wrap.querySelector(".pack-btn");
        if (!btn || wrap.querySelector(".pack-grades")) return;
        var id = btn.getAttribute("data-card-id");
        var list = text("div", "pack-grades");
        list.setAttribute("data-card-id", id);
        var conds = wrap.getAttribute("data-sealed") === null ? CONDS : CONDS.slice(0, 1);
        conds.forEach(function (cond) {
            var row = text("div", "pack-grade");
            row.setAttribute("data-cond", cond);
            var less = text("button", "pack-grade-minus", "\u2212"), more = text("button", "pack-grade-plus", "+");
            var name = text("span", "pack-grade-name", cond);
            name.appendChild(text("span", "pack-grade-count"));
            [less, more].forEach(function (b) { b.setAttribute("type", "button"); });
            less.addEventListener("click", function () {
                var k = key({ id: id, cond: cond, pack: active() });
                var e = live().filter(function (x) { return key(x) === k; })[0];
                if (!e) return;
                if (window.BAN && window.BAN.track) window.BAN.track("ui.result.icon", "pack_grade_take", "header");
                // A grade emptied stays listed while the pointer is here
                row.setAttribute("data-kept", "");
                setQty(k, e.qty - 1);
                render();
            });
            more.addEventListener("click", function () {
                var data = window.CardRow && window.CardRow.read ? window.CardRow.read(btn) : null;
                if (!add(data && data.id ? data : { id: id, name: "" }, cond)) return;
                if (window.BAN && window.BAN.track) window.BAN.track("ui.result.icon", "pack_grade_add", "header");
                render();
            });
            row.append(less, name, more);
            list.appendChild(row);
        });
        if (conds.length > 1) {
            var all = text("button", "pack-grade-all", "Show more");
            all.setAttribute("type", "button");
            all.addEventListener("click", function () {
                if (window.BAN && window.BAN.track) window.BAN.track("ui.result.icon", "pack_grade_show", "header");
                list.setAttribute("data-open", "");
                markRows();
            });
            list.appendChild(all);
        }
        wrap.appendChild(list);
        wrap.addEventListener("mouseleave", function () {
            // Nothing to fold back unless Show more or a minus held a grade open
            var kept = Array.prototype.filter.call(list.querySelectorAll(".pack-grade"), function (row) { return row.getAttribute("data-kept") !== null; });
            if (!kept.length && list.getAttribute("data-open") === null) return;
            list.removeAttribute("data-open");
            kept.forEach(function (row) { row.removeAttribute("data-kept"); });
            markRows();
        });
        markRows();
    }

    function markNav() {
        var btn = document.getElementById("nav-backpack");
        if (!btn) return;
        var c = count();
        var span = document.getElementById("nav-backpack-count");
        if (span) { span.textContent = String(c.copies); span.hidden = c.copies === 0; }
        // Named by aria-label, which hides the badge, so the name carries it
        btn.setAttribute("aria-label", c.copies ? "Backpack, " + c.copies + (c.copies === 1 ? " copy" : " copies") : "Backpack");
        markNavMenu(btn);
    }

    // markNavMenu fills the switcher the navbar button shows on hover while
    // there are backpacks to pick from: picking one sends the result rows'
    // buttons there, without opening the panel, and picking the active one
    // opens the panel if it is shut. Its title would cover it, so markNav's
    // aria-label names the button; a rebuild keeps a focused pick.
    function markNavMenu(btn) {
        var menu = document.getElementById("nav-backpack-menu");
        if (!menu) return;
        var list = tabs(), cur = active();
        var focused = document.activeElement && document.activeElement.parentNode === menu ? document.activeElement.getAttribute("data-pack") : null;
        menu.hidden = list.length < 2;
        if (menu.hidden) btn.setAttribute("title", "Backpack"); else btn.removeAttribute("title");
        while (menu.children.length) menu.children[0].remove();
        if (menu.hidden) return;
        var copies = {};
        live().forEach(function (e) { copies[e.pack] = (copies[e.pack] || 0) + e.qty; });
        list.forEach(function (t) {
            var on = t.pack === cur;
            var b = text("button", "nav2-backpack-pick" + (on ? " active" : ""));
            b.setAttribute("type", "button");
            b.setAttribute("aria-pressed", on ? "true" : "false");
            b.setAttribute("data-pack", String(t.pack));
            b.append(text("span", "nav2-backpack-pick-name", t.name), text("span", "nav2-backpack-pick-count", String(copies[t.pack] || 0)));
            b.addEventListener("click", function () {
                if (on) {
                    if (!panel || !panel.classList.contains("open")) open();
                    return;
                }
                if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack", "switch_menu");
                setActive(t.pack);
                render();
            });
            menu.appendChild(b);
            if (focused === String(t.pack)) b.focus();
        });
    }

    window.addToBackpack = function (btn) {
        var data = window.CardRow && window.CardRow.read ? window.CardRow.read(btn) : null;
        if (!data || !data.id) {
            var id = btn.getAttribute("data-card-id");
            if (!id) return;
            data = { id: id, name: "" };
        }
        if (add(data)) render();
    };

    // takeFromBackpack takes one NM copy of the button's card out, the last
    // one with the entry. Taking the last hides the minus, so a focused minus
    // hands focus to the add button beside it.
    window.takeFromBackpack = function (btn) {
        var id = btn.getAttribute("data-card-id");
        var k = key({ id: id, pack: active() });
        var e = live().filter(function (x) { return key(x) === k; })[0];
        if (!e) return;
        var focused = document.activeElement === btn;
        setQty(k, e.qty - 1);
        render();
        if (!focused || !btn.hidden || !btn.parentNode) return;
        btn.parentNode.querySelectorAll(".pack-btn").forEach(function (add) {
            if (add.getAttribute("data-card-id") === id) add.focus();
        });
    };

    // ---- the Upload results and optimizer ----

    // rowCard reads an Upload row, an optimizer store's or a result's, into
    // the card, grade, copies and loaded price it lists: the grade the row
    // was loaded with, even where the upload ignored grades in pricing. A
    // market price, marked with an "m", is not one that was paid.
    function rowCard(tr) {
        var attr = function (n) { return tr.getAttribute(n) || ""; };
        if (tr.getAttribute("data-opt-id") !== null) {
            var edited = tr.getAttribute("data-qty-edited") !== null;
            return {
                id: attr("data-opt-id"), cond: attr("data-opt-cond") || attr("data-share-cond"), qty: edited ? editedShare(tr, listedCopies(attr("data-opt-id"), attr("data-opt-cond"), tr.getAttribute("data-share-price"))) : parseInt(attr("data-load-qty"), 10) || 1,
                name: attr("data-load-name"), edition: attr("data-opt-edition"), set: attr("data-load-set"), number: attr("data-load-number"),
                finishTag: attr("data-opt-finish-tag"), finishClass: attr("data-opt-finish-class"), img: attr("data-opt-img"), cw: attr("data-opt-cw") === "true",
                paid: paidOf(attr("data-share-price"))
            };
        }
        return {
            id: attr("data-hash"), cond: attr("data-cond"), qty: parseInt(attr("data-qtys"), 10) || 1,
            name: attr("data-card-name"), edition: attr("data-edition"), set: attr("data-set-code"), number: attr("data-number"),
            finishTag: attr("data-finish-tag"), finishClass: attr("data-finish-class"), img: attr("data-image-url"), cw: attr("data-has-warning") === "true",
            paid: paidOf(attr("data-price"))
        };
    }

    // listedCopies is the list's copies of a card in a grade at a price,
    // as a card's lines at two prices are two optimizer rows, its lines
    // struck on the page left out but not the ones struck as the card left
    // the backpack, which come back with it. A null price takes any.
    function listedCopies(id, cond, price) {
        if (typeof window.exportRows !== "function") return 0;
        return Array.prototype.reduce.call(window.exportRows("all"), function (n, tr) {
            if (tr.getAttribute("data-hash") !== id || (tr.getAttribute("data-grade") || "") !== cond) return n;
            if (price !== null && (tr.getAttribute("data-price") || "") !== price) return n;
            if (tr.classList.contains("ures-removed-row") && tr.getAttribute("data-pack-struck") === null) return n;
            return n + (parseInt(tr.getAttribute("data-qtys"), 10) || 1);
        }, 0);
    }

    // editedShare is an optimizer row's copies once the list's copies of
    // its card, grade and price were edited: the ticked rows of that line
    // take the list in page order, each at most what its store had.
    function editedShare(tr, listed) {
        var id = tr.getAttribute("data-opt-id"), cond = tr.getAttribute("data-opt-cond"), price = tr.getAttribute("data-share-price");
        var rows = document.querySelectorAll("tr[data-opt-id]");
        for (var i = 0; i < rows.length; i++) {
            var r = rows[i];
            if (r.getAttribute("data-opt-id") !== id || r.getAttribute("data-opt-cond") !== cond) continue;
            if (r.getAttribute("data-share-price") !== price) continue;
            if (r !== tr && r.classList.contains("opt-removed")) continue;
            var n = Math.min(parseInt(r.getAttribute("data-load-qty"), 10) || 1, listed);
            if (r === tr) return n;
            listed -= n;
        }
        return 0;
    }

    // picked adds up the copies of each entry in rows, in backpack p, by
    // each row's grade. A row without one, from a list that named none,
    // takes the card's copies in any grade, best first. entries,
    // when given, are p's in bestFirst's order, read once for many calls.
    function picked(rows, p, entries) {
        var counts = {}, any = {};
        rows.forEach(function (tr) {
            var c = rowCard(tr);
            if (!c.cond) { any[c.id] = (any[c.id] || 0) + c.qty; return; }
            var k = key({ id: c.id, cond: c.cond, pack: p });
            counts[k] = (counts[k] || 0) + c.qty;
        });
        (entries || bestFirst(inPack(p))).forEach(function (e) {
            var k = key(e);
            var n = Math.min(any[e.id] || 0, e.qty - (counts[k] || 0));
            if (n <= 0) return;
            counts[k] = (counts[k] || 0) + n;
            any[e.id] -= n;
        });
        return counts;
    }

    // bestFirst is entries, a copy, best grade first.
    function bestFirst(entries) {
        return entries.slice().sort(byGrade);
    }

    // markSections shows an add and take pair's take button while one of
    // its rows is a card in the backpack, and its add button while it has a
    // row; an optimizer store's move button as its take button, while there
    // is another backpack. Each add and take names the active backpack after
    // the words the page gave it.
    function markSections() {
        var by = {};
        live().forEach(function (e) { by[key(e)] = true; });
        // An empty backpack has nothing to take, which spares reading every row
        var empty = !inPack(active()).length;
        var name = shownName();
        document.querySelectorAll(".pack-take-btn").forEach(function (b) {
            var rows = empty ? null : rowsFor(b);
            b.hidden = !rows || !Object.keys(picked(rows, active())).some(function (k) { return by[k]; });
            nameSection(b, name);
        });
        document.querySelectorAll(".pack-add-btn").forEach(function (b) {
            var rows = rowsFor(b);
            b.hidden = !rows || !rows.length;
            nameSection(b, name);
        });
        // The move button wants another backpack too
        var several = tabs().length > 1;
        document.querySelectorAll(".pack-move-btn").forEach(function (b) {
            var rows = several && !empty ? rowsFor(b) : null;
            b.hidden = !rows || !Object.keys(picked(rows, active())).some(function (k) { return by[k]; });
        });
        markRowMoves(several && !empty);
    }

    // markRowMoves shows the Move to button of an optimizer row with no
    // other store to go to while its menu has a backpack to list.
    function markRowMoves(any) {
        var p = active(), entries = any ? bestFirst(inPack(p)) : [];
        document.querySelectorAll(".opt-move-btn[data-pack-only]").forEach(function (b) {
            b.hidden = !any || !holdsRow(b.closest("tr"), p, entries);
        });
    }

    // nameSection words an add or take button as its title first did, then
    // the backpack's name, keeping that first title in data-pack-title.
    function nameSection(b, name) {
        var base = b.getAttribute("data-pack-title");
        if (base === null) {
            base = b.getAttribute("title") || "";
            b.setAttribute("data-pack-title", base);
        }
        var s = name ? base + ": " + name : base;
        b.setAttribute("title", s);
        b.setAttribute("aria-label", s);
    }

    // heldIds is the cards held at the last draw on Upload: those in the
    // backpack sent on a send's page, otherwise those in any backpack.
    var heldIds = null;
    // struckFor is the backpack active at that draw.
    var struckFor = 0;

    // strikeLeftRows strikes the result rows of a card no longer held
    // (removed, or on a send's page moved to another backpack), so a re-post
    // of the list leaves it out, and puts back the ones it struck when the
    // card returns or the reader switches backpacks, to act on them there.
    function strikeLeftRows() {
        if (!onUpload()) return;
        var held = {};
        var sent = sentPack && tabs().some(function (t) { return t.pack === sentPack; });
        (sent ? inPack(sentPack) : live()).forEach(function (e) { held[e.id] = true; });
        var before = heldIds;
        heldIds = held;
        var p = active();
        var switched = struckFor !== p;
        struckFor = p;
        if (!before || typeof window.exportRows !== "function" || typeof window.setRowRemoved !== "function") return;
        var moved = Object.keys(before).some(function (id) { return !held[id]; }) || Object.keys(held).some(function (id) { return !before[id]; });
        if (!moved && !switched) return;
        Array.prototype.forEach.call(window.exportRows("all"), function (tr) {
            var id = tr.getAttribute("data-hash");
            if (before[id] && !held[id] && !tr.classList.contains("ures-removed-row")) {
                tr.setAttribute("data-pack-struck", "");
                window.setRowRemoved(tr, true);
            } else if ((held[id] || switched) && tr.getAttribute("data-pack-struck") !== null) {
                tr.removeAttribute("data-pack-struck");
                window.setRowRemoved(tr, false);
            }
        });
    }

    function ticked(section) {
        return Array.prototype.filter.call(section.querySelectorAll("tr[data-opt-id]"), function (tr) { return !tr.classList.contains("opt-removed"); });
    }

    // rowsFor is the rows a pair's button acts on: its optimizer store's
    // ticked ones with copies to give, or the results tab's own, the removed
    // left out.
    function rowsFor(btn) {
        var section = btn.closest(".opt-store");
        // Only a row whose copies were edited can be left with none
        if (section) return ticked(section).filter(function (tr) { return tr.getAttribute("data-qty-edited") === null || rowCard(tr).qty > 0; });
        if (btn.getAttribute("data-pack-rows") !== "results" || typeof window.exportRows !== "function") return null;
        var view = window.currentExportView();
        if (view === "notfound") return [];
        return Array.prototype.filter.call(window.exportRows(view), function (tr) { return !tr.classList.contains("ures-removed-row"); });
    }

    // put adds rows to backpack p as one undo step, each row's copies in
    // its grade at its price, NM for a row without one, held to 999 a card
    // and new cards only while there is room. It says how many copies went
    // in and how many did not fit.
    function put(rows, p) {
        var list = read();
        var t = now();
        var want = {}, cards = {}, order = [];
        rows.forEach(function (tr) {
            var c = rowCard(tr);
            var k = key({ id: c.id, cond: c.cond, pack: p });
            if (!(k in want)) { want[k] = 0; cards[k] = c; order.push(k); }
            else { blend(cards[k], c.qty, c.paid); cards[k].qty += c.qty; }
            want[k] += c.qty;
        });
        var room = Math.min(MAX - inPack(p).length, MAX * TABS - live().length);
        var plan = [], copies = 0, left = 0;
        order.forEach(function (k) {
            var i = find(list, k);
            var had = i >= 0 && !list[i].del ? list[i].qty : 0;
            var n = had || room > 0 ? Math.min(want[k], MAX_QTY - had) : 0;
            if (!had && n > 0) room--;
            if (n > 0) plan.push({ k: k, n: n });
            copies += n;
            left += want[k] - n;
        });
        if (!copies) return { copies: 0, left: left };
        remember(list, plan.map(function (x) { return x.k; }));
        // Unshifted last row first, so the new cards keep the section's order
        plan.reverse().forEach(function (x) {
            var i = find(list, x.k), c = cards[x.k];
            if (i >= 0 && !list[i].del) {
                blend(list[i], x.n, c.paid);
                list[i].qty += x.n;
                list[i].m = t;
                return;
            }
            if (i >= 0) list.splice(i, 1);
            list.unshift({
                id: c.id, name: c.name, edition: c.edition, set: c.set,
                number: c.number, finishTag: c.finishTag, finishClass: c.finishClass,
                img: c.img, cw: c.cw, cond: ListStorage.backpackCond({ cond: c.cond }),
                pack: p, qty: x.n, paid: c.paid, t: t, m: t
            });
        });
        save(list);
        return { copies: copies, left: left };
    }

    // addRowsToBackpack adds the button's rows, a store section's ticked
    // ones or the results tab's, to the active backpack.
    window.addRowsToBackpack = function (btn) {
        var rows = rowsFor(btn);
        if (!rows) return;
        var p = active();
        var r = put(rows, p);
        if (!r.copies) {
            if (r.left && !full(p)) toastCeiling();
            return;
        }
        if (window.BAN && window.BAN.track) {
            if (btn.closest(".opt-store")) window.BAN.track("ui.optimizer", "pack_add");
            else window.BAN.track("ui.upload.result", "pack_add");
        }
        render();
        toast("Added " + r.copies + (r.copies === 1 ? " copy" : " copies") + " to " + packName(p) + (r.left ? "; " + r.left + " did not fit" : ""));
    };

    // takeRowsFromBackpack takes the copies the button's rows list out of
    // the open backpack, once the reader confirms it; the question warns
    // when the list was sent from another one. Taking the last hides the
    // button, so a focused one hands focus to the section's fold button, or
    // to the results' add button.
    window.takeRowsFromBackpack = function (btn) {
        var rows = rowsFor(btn);
        if (!rows) return;
        var section = btn.closest(".opt-store");
        var p = active();
        var doTake = function () {
            var focused = document.activeElement === btn;
            var copies = take(picked(rows, p));
            if (!copies) return;
            if (window.BAN && window.BAN.track) {
                if (section) window.BAN.track("ui.optimizer", "pack_take");
                else window.BAN.track("ui.upload.result", "pack_take");
            }
            render();
            toast("Removed " + copies + (copies === 1 ? " copy" : " copies") + " from " + packName(p));
            var next = section ? section.querySelector(".section-fold") : btn.parentNode.querySelector(".pack-add-btn");
            if (focused && btn.hidden && next) next.focus();
        };
        var n = takable(picked(rows, p));
        var ask = "Remove " + n + (n === 1 ? " item" : " items") + " from " + packName(p) + "?";
        var other = sentPack !== p && tabs().some(function (t) { return t.pack === sentPack; });
        if (other) ask += " These items were sent from " + packName(sentPack) + ".";
        // The dialog hands focus back to the button before it calls doTake
        if (typeof window.confirmDialog === "function") window.confirmDialog(ask, doTake, { confirmLabel: "Remove" });
        else if (window.confirm(ask)) doTake();
    };

    // fillPackMoveMenu lists, in an optimizer store's move menu, the
    // backpacks other than the active one.
    window.fillPackMoveMenu = function (menu) {
        menu.textContent = "";
        menu.appendChild(text("div", "opt-move-title", "Move to backpack"));
        tabs().forEach(function (t) {
            if (t.pack === active()) return;
            var b = text("button", null, t.name);
            b.type = "button";
            b.setAttribute("data-pack", String(t.pack));
            menu.appendChild(b);
        });
    };

    // moveRowsToPack moves the copies the button's store section's ticked
    // rows list from the active backpack to backpack p, as one undo step.
    window.moveRowsToPack = function (btn, p) {
        var rows = rowsFor(btn);
        if (rows) moveRows(rows, p, "pack_move");
    };

    // rowPackMoves is the backpacks an optimizer row's Move to menu lists:
    // the others, while the row's card is in the active one.
    window.rowPackMoves = function (tr) {
        var p = active();
        if (!holdsRow(tr, p, bestFirst(inPack(p)))) return [];
        return tabs().filter(function (t) { return t.pack !== p; });
    };

    // holdsRow says whether backpack p, whose entries are given in bestFirst's
    // order, holds copies an optimizer row lists.
    function holdsRow(tr, p, entries) {
        var held = picked([tr], p, entries);
        return entries.some(function (e) { return held[key(e)] > 0; });
    }

    // moveRowToPack moves one optimizer row's copies from the active
    // backpack to backpack p, as one undo step.
    window.moveRowToPack = function (tr, p) { moveRows([tr], p, "row_pack_move"); };

    function moveRows(rows, p, what) {
        var copies = shift(picked(rows, active()), p);
        if (!copies) return;
        if (window.BAN && window.BAN.track) window.BAN.track("ui.optimizer", what);
        render();
        toast("Moved " + copies + (copies === 1 ? " copy" : " copies") + " to " + packName(p));
    }

    // ---- sorting the panel ----

    // The panel's sorts, each with its label, the way it runs when picked
    // and what each way reads as, which names the arrow that reverses it.
    // They order the panel only; Clear and a send keep the backpack's own
    // order.
    var SORTS = {
        added: { label: "Added", dir: "desc", asc: "Oldest first", desc: "Newest first" },
        name: { label: "Name", dir: "asc", asc: "A–Z", desc: "Z–A" },
        edition: { label: "Edition", dir: "asc", asc: "A–Z", desc: "Z–A" },
        retail: { label: "Retail $", dir: "desc", asc: "Lowest first", desc: "Highest first" },
        buylist: { label: "Buylist $", dir: "desc", asc: "Lowest first", desc: "Highest first" }
    };
    var SORT_KEY = "mtgban_backpack_sort";
    var PRICES_KEY = "mtgban_backpack_prices";
    // How long the tab trusts a fetched price, the most ids /data/prices
    // takes at once, and the gap between calls, under the signed reader's
    // three requests a second.
    var PRICE_TTL = 60 * 60 * 1000;
    var PRICE_BATCH = 50;
    var PRICE_GAP = 400;

    function sortPref() {
        var s;
        try { s = JSON.parse(localStorage.getItem(SORT_KEY) || "null"); } catch (e) { s = null; }
        if (!s || !SORTS[s.by]) return { by: "added", dir: SORTS.added.dir };
        return { by: s.by, dir: s.dir === "asc" ? "asc" : "desc" };
    }
    function setSortPref(s) { try { localStorage.setItem(SORT_KEY, JSON.stringify(s)); } catch (e) {} }
    // own keeps an inherited name such as constructor out of a count.
    function own(obj, k) { return Object.prototype.hasOwnProperty.call(obj, k); }
    function isPriceSort(by) { return by === "retail" || by === "buylist"; }

    // prices are each card's NM prices as /data/prices gave them, by id,
    // stamped when fetched; a card it priced at nothing keeps the stamp.
    // pricesSaved holds the last save too, for a tab whose storage refuses
    // it, which would otherwise fetch the same prices again on every draw.
    var pricesSaved = {};
    function prices() {
        var p;
        try { p = JSON.parse(sessionStorage.getItem(PRICES_KEY) || "{}"); } catch (e) { p = null; }
        if (!p || typeof p !== "object") p = {};
        Object.keys(pricesSaved).forEach(function (id) {
            if (!(p[id] && p[id].at >= pricesSaved[id].at)) p[id] = pricesSaved[id];
        });
        return p;
    }
    function savePrices(p) {
        var t = Date.now();
        Object.keys(p).forEach(function (id) { if (!(t - p[id].at < PRICE_TTL)) delete p[id]; });
        pricesSaved = p;
        try { sessionStorage.setItem(PRICES_KEY, JSON.stringify(p)); } catch (e) {}
    }
    // priceOf is the entry's card's NM price on the side by names, with the
    // store quoting it, or null when there is none.
    function priceOf(e, by, p) {
        var got = p[e.id];
        var v = got && (by === "retail" ? got.sellPrice : got.buyPrice);
        return typeof v === "number" ? { v: v, store: by === "retail" ? got.sellVendor : got.buyVendor } : null;
    }

    function cmpText(a, b) { return String(a || "").localeCompare(String(b || ""), undefined, { numeric: true, sensitivity: "base" }); }
    // cmpCard orders cards by name and printing, and byGrade a card's
    // entries best first; byCard keeps a card's entries together, best
    // grade first, under the field a sort compares.
    function cmpCard(a, b) {
        return cmpText(a.name || a.id, b.name || b.id) || cmpText(a.edition, b.edition) || cmpText(a.number, b.number) || cmpText(a.id, b.id);
    }
    function byGrade(a, b) { return CONDS.indexOf(a.cond) - CONDS.indexOf(b.cond); }
    function byCard(a, b) { return cmpCard(a, b) || byGrade(a, b); }

    // viewOrder puts the entries in the order the reader picked; a card
    // with no price yet sorts last whichever way a price sort runs.
    function viewOrder(entries, s) {
        var dir = s.dir === "asc" ? 1 : -1;
        var p = isPriceSort(s.by) ? prices() : null;
        var at = cardAt(entries);
        return entries.slice().sort(function (a, b) {
            switch (s.by) {
            case "name":
                return dir * cmpCard(a, b) || byGrade(a, b);
            case "edition":
                return dir * (cmpText(a.edition, b.edition) || cmpText(a.number, b.number)) || byCard(a, b);
            case "retail":
            case "buylist":
                var pa = priceOf(a, s.by, p), pb = priceOf(b, s.by, p);
                if (!pa !== !pb) return pa ? -1 : 1;
                return (pa && pb && dir * (pa.v - pb.v)) || byCard(a, b);
            default:
                return dir * ((a.t || 0) - (b.t || 0) || at[b.id] - at[a.id]) || byGrade(a, b);
            }
        });
    }

    // loadPrices fetches, for a price sort in the open panel, the prices the
    // tab lacks for the open backpack's cards, one batch at a time, then
    // redraws the list once. Closing the panel stops it after the call in
    // flight; a refusal stops it until the sort is picked again or the
    // panel reopens.
    var pricesLoading = false, priceRefusal = "";
    function loadPrices() {
        if (pricesLoading || priceRefusal || !panel || !panel.classList.contains("open") || !isPriceSort(sortPref().by)) return;
        var have = prices(), t = Date.now(), seen = {};
        var ids = inPack(active()).map(function (e) { return e.id; }).filter(function (id) {
            if (seen[id] || (have[id] && t - have[id].at < PRICE_TTL)) return false;
            seen[id] = true;
            return true;
        });
        if (!ids.length || typeof window.fetch !== "function") return;
        pricesLoading = true;
        var batches = [];
        for (var i = 0; i < ids.length; i += PRICE_BATCH) batches.push(ids.slice(i, i + PRICE_BATCH));
        var done = 0;
        var note = function () { setSortNote("Loading prices" + (batches.length > 1 ? " " + (done + 1) + "/" + batches.length : "") + "…"); };
        var finish = function (refusal) {
            pricesLoading = false;
            priceRefusal = refusal || "";
            renderPanel();
        };
        var next = function (retried) {
            if (done === batches.length || !panel.classList.contains("open")) { finish(); return; }
            note();
            var batch = batches[done];
            window.fetch("/data/prices/" + encodeURIComponent(batch.join(","))).then(function (r) {
                if (r.status === 429 && !retried) { setTimeout(function () { next(true); }, 3 * PRICE_GAP); return; }
                if (!r.ok) { finish(priceRefusalText(r.status)); return; }
                return r.json().then(function (data) {
                    var p = prices(), at = Date.now();
                    batch.forEach(function (id) {
                        var got = data && data[id] || {};
                        p[id] = { sellPrice: got.sellPrice, sellVendor: got.sellVendor || "", buyPrice: got.buyPrice, buyVendor: got.buyVendor || "", at: at };
                    });
                    savePrices(p);
                    done++;
                    setTimeout(function () { next(false); }, done === batches.length ? 0 : PRICE_GAP);
                });
            }).catch(function () { finish(priceRefusalText(0)); });
        };
        next(false);
    }

    function priceRefusalText(status) {
        if (status === 429) return "Too many requests, pick the sort again in a moment";
        if (status === 401) return "Log in to sort by price";
        return "Prices could not load";
    }

    // ---- the panel ----

    var panel = null, overlay = null, stripEl = null, listEl = null, countEl = null, emptyEl = null;
    var sendBtn = null, emptySwitch = null, undoBtn = null, clearBtn = null, searchBtn = null;
    var sortBar = null, sortSel = null, sortDirBtn = null, sortNote = null;
    // draggedTab is the backpack whose tab is being dragged along the strip.
    var draggedTab = 0;

    function text(tag, cls, s) {
        var n = document.createElement(tag);
        if (cls) n.setAttribute("class", cls);
        if (s != null) n.textContent = s;
        return n;
    }

    function build() {
        if (panel) return;
        var mobile = document.body.classList.contains("mobile");

        overlay = text("div", "backpack-overlay");
        overlay.setAttribute("id", "backpack-overlay");
        overlay.addEventListener("click", close);

        panel = text("aside", "backpack-panel" + (mobile ? " backpack-sheet" : ""));
        panel.setAttribute("id", "backpack-panel");
        panel.setAttribute("role", "dialog");
        panel.setAttribute("aria-modal", "true");
        panel.setAttribute("aria-labelledby", "backpack-title");

        if (mobile) {
            var handle = text("div", "m-drawer-handle");
            handle.appendChild(text("span"));
            handle.addEventListener("click", close);
            panel.appendChild(handle);
        }

        var header = text("div", "backpack-header");
        var title = text("h2", "backpack-title", "Backpack");
        title.setAttribute("id", "backpack-title");
        countEl = text("span", "backpack-count");
        countEl.setAttribute("id", "backpack-count");
        var closeBtn = text("button", "backpack-close", "×");
        closeBtn.setAttribute("id", "backpack-close");
        closeBtn.setAttribute("type", "button");
        closeBtn.setAttribute("aria-label", "Close");
        closeBtn.addEventListener("click", close);
        // Beside the close, as the footer row has no room left on a phone.
        // The search reads the synced backpack, so a reader without sync
        // has none to search.
        searchBtn = text("button", "backpack-search");
        searchBtn.setAttribute("id", "backpack-search");
        searchBtn.setAttribute("aria-label", "Search the backpack");
        searchBtn.setAttribute("title", "Search the backpack");
        icon(searchBtn, "search");
        searchBtn.setAttribute("type", "button");
        searchBtn.hidden = document.documentElement.dataset.signedIn !== "true";
        searchBtn.addEventListener("click", searchBackpack);
        header.append(title, countEl, searchBtn, closeBtn);

        stripEl = text("div", "backpack-tabs");
        stripEl.setAttribute("id", "backpack-tabs");
        stripEl.setAttribute("role", "tablist");
        stripEl.setAttribute("aria-label", "Backpacks");
        // The strip draws no scrollbar, so a vertical wheel scrolls it sideways.
        stripEl.addEventListener("wheel", function (ev) {
            if (!ev.deltaY || Math.abs(ev.deltaX) > Math.abs(ev.deltaY) || stripEl.scrollWidth <= stripEl.clientWidth) return;
            ev.preventDefault();
            stripEl.scrollLeft += ev.deltaY * (ev.deltaMode === 1 ? 16 : ev.deltaMode === 2 ? stripEl.clientWidth : 1);
        }, { passive: false });

        listEl = text("div", "backpack-list");
        listEl.setAttribute("id", "backpack-list");
        emptyEl = text("p", "backpack-empty", "Add products from any search with the backpack button.");
        emptyEl.setAttribute("id", "backpack-empty");

        var footer = text("div", "backpack-footer");
        var label = text("label", "backpack-switch");
        emptySwitch = document.createElement("input");
        emptySwitch.type = "checkbox";
        emptySwitch.setAttribute("id", "backpack-empty-after");
        emptySwitch.addEventListener("change", function () {
            if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack", emptySwitch.checked ? "empty_after_on" : "empty_after_off");
        });
        label.append(emptySwitch, text("span", null, "Empty the backpack on submit"));

        // One row: the sort, Undo and Clear as icons, the sends taking the rest.
        buildSortBar();
        var actions = text("div", "backpack-actions");
        undoBtn = text("button", "backpack-btn backpack-btn-plain backpack-btn-icon");
        undoBtn.setAttribute("id", "backpack-undo");
        undoBtn.setAttribute("aria-label", "Undo");
        undoBtn.setAttribute("title", "Undo");
        icon(undoBtn, "undo-2");
        undoBtn.setAttribute("type", "button");
        undoBtn.addEventListener("click", function () {
            if (undo()) {
                if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack", "undo");
                render();
            }
        });
        clearBtn = text("button", "backpack-btn backpack-btn-plain backpack-btn-icon");
        clearBtn.setAttribute("id", "backpack-clear");
        clearBtn.setAttribute("aria-label", "Empty the backpack");
        clearBtn.setAttribute("title", "Empty the backpack");
        icon(clearBtn, "trash-2");
        clearBtn.setAttribute("type", "button");
        clearBtn.addEventListener("click", function () {
            var keys = ordered().map(key);
            if (!keys.length) return;
            var doClear = function () {
                if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack", "clear");
                clear(keys);
                render();
            };
            // confirm-dialog.js is callback-style; anchored, it covers just the panel.
            if (typeof window.confirmDialog === "function") window.confirmDialog("Empty the backpack?", doClear, { anchor: panel, confirmLabel: "Empty" });
            else if (window.confirm("Empty the backpack?")) doClear();
        });
        sendBtn = text("button", "backpack-btn backpack-btn-send", "Optimize");
        sendBtn.setAttribute("id", "backpack-send");
        sendBtn.setAttribute("type", "button");
        sendBtn.addEventListener("click", function () { send(lastMode()); });
        actions.append(sortBar, undoBtn, clearBtn, sendBtn);
        if (!canUpload()) {
            sendBtn.setAttribute("title", "Upload needs a higher tier");
            emptySwitch.disabled = true;
        }
        footer.append(label, sortNote, actions);

        panel.append(header, stripEl, listEl, emptyEl, footer);
        document.body.append(overlay, panel);
    }

    // buildSortBar makes the sort picker, the button that turns its order
    // around, and the line that says how fetching the prices went.
    function buildSortBar() {
        sortBar = text("div", "backpack-sort");
        sortBar.setAttribute("id", "backpack-sort");
        sortSel = text("select", "backpack-sort-by");
        sortSel.setAttribute("id", "backpack-sort-by");
        sortSel.setAttribute("aria-label", "Sort by");
        sortSel.setAttribute("title", "Sort by");
        Object.keys(SORTS).forEach(function (by) { sortSel.appendChild(option(by, SORTS[by].label, SORTS[by].label)); });
        sortSel.addEventListener("change", function () {
            if (!SORTS[sortSel.value]) return;
            if (own(SORTS, sortSel.value) && window.BAN && window.BAN.track) window.BAN.track("ui.backpack.sort", sortSel.value, SORTS[sortSel.value].dir);
            setSortPref({ by: sortSel.value, dir: SORTS[sortSel.value].dir });
            priceRefusal = "";
            renderPanel();
        });
        sortDirBtn = text("button", "backpack-sort-dir");
        sortDirBtn.setAttribute("id", "backpack-sort-dir");
        sortDirBtn.setAttribute("type", "button");
        sortDirBtn.addEventListener("click", function () {
            var s = sortPref();
            var dir = s.dir === "asc" ? "desc" : "asc";
            if (own(SORTS, s.by) && window.BAN && window.BAN.track) window.BAN.track("ui.backpack.sort", s.by, dir);
            setSortPref({ by: s.by, dir: dir });
            renderPanel();
        });
        sortNote = text("span", "backpack-sort-note");
        sortNote.setAttribute("id", "backpack-sort-note");
        sortNote.setAttribute("aria-live", "polite");
        sortBar.append(sortSel, sortDirBtn);
    }

    // The panel's and the grade list's lucide icons, drawn here because the
    // panel opens on the pages that skip the lucide bundle too.
    var ICONS = {
        "search": '<path d="m21 21-4.34-4.34"/><circle cx="11" cy="11" r="8"/>',
        "chevron-down": '<path d="m6 9 6 6 6-6"/>',
        "undo-2": '<path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 5.5 5.5a5.5 5.5 0 0 1-5.5 5.5H11"/>',
        "trash-2": '<path d="M10 11v6"/><path d="M14 11v6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M3 6h18"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>',
        "arrow-up-narrow-wide": '<path d="m3 8 4-4 4 4"/><path d="M7 4v16"/><path d="M11 12h4"/><path d="M11 16h7"/><path d="M11 20h10"/>',
        "arrow-down-wide-narrow": '<path d="m3 16 4 4 4-4"/><path d="M7 20V4"/><path d="M11 4h10"/><path d="M11 8h7"/><path d="M11 12h4"/>'
    };

    function icon(b, name) {
        b.innerHTML = '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' + ICONS[name] + "</svg>";
    }

    function setSortNote(s) {
        sortNote.textContent = s;
        sortNote.hidden = !s || sortSel.disabled;
    }

    // renderSortBar shows the sort picked, disabled until there is more than
    // one entry to order.
    function renderSortBar(s, n) {
        sortSel.disabled = n < 2;
        sortDirBtn.disabled = n < 2;
        sortSel.value = s.by;
        icon(sortDirBtn, s.dir === "asc" ? "arrow-up-narrow-wide" : "arrow-down-wide-narrow");
        sortDirBtn.setAttribute("aria-label", SORTS[s.by][s.dir] + ", reverse");
        sortDirBtn.setAttribute("title", SORTS[s.by][s.dir]);
        setSortNote(isPriceSort(s.by) ? priceRefusal || (pricesLoading ? sortNote.textContent : "") : "");
    }

    var COND_NAMES = { NM: "Near Mint", SP: "Slightly Played", MP: "Moderately Played", HP: "Heavily Played", PO: "Poor" };

    function option(value, label, title) {
        var o = text("option", null, label);
        o.value = value;
        o.setAttribute("title", title);
        return o;
    }

    // moveCard moves the entry k names to backpack p and says so, reporting whether it moved.
    function moveCard(k, p) {
        if (!moveTo(k, p)) return false;
        if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack.card", "move_pack");
        render();
        toast("Moved to " + packName(p));
        return true;
    }

    // condSelect moves the entry to a grade, or adds the card in one more,
    // never offering the grades its other entries hold, or moves it to one
    // of the other backpacks.
    function condSelect(e, held, others) {
        var sel = text("select", "backpack-cond");
        sel.setAttribute("aria-label", "Condition");
        CONDS.forEach(function (c) {
            if (c === e.cond || held.indexOf(c) === -1) sel.appendChild(option(c, c, COND_NAMES[c]));
        });
        var free = CONDS.filter(function (c) { return c !== e.cond && held.indexOf(c) === -1; });
        if (free.length) {
            var group = text("optgroup");
            group.setAttribute("label", "Add another condition");
            free.forEach(function (c) { group.appendChild(option("+" + c, "Also as " + c, COND_NAMES[c])); });
            sel.appendChild(group);
        }
        if (others.length) {
            var to = text("optgroup");
            to.setAttribute("label", "Move to");
            others.forEach(function (t) { to.appendChild(option("@" + t.pack, t.name, "Move every copy to " + t.name)); });
            sel.appendChild(to);
        }
        sel.value = e.cond;
        sel.addEventListener("change", function () {
            var v = sel.value;
            sel.value = e.cond;
            if (v.charAt(0) === "@") {
                moveCard(key(e), parseInt(v.slice(1), 10));
                focusTab(active());
                return;
            }
            var adding = v.charAt(0) === "+";
            if (adding) {
                if (addCond(key(e), v.slice(1)) && window.BAN && window.BAN.track) window.BAN.track("ui.backpack.card", "condition_add");
            } else {
                setCond(key(e), v);
                if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack.card", "condition");
            }
            render();
            // The list was rebuilt; keep the keyboard on this entry's grade.
            focusCtl(adding ? key(e) : key({ id: e.id, cond: v, pack: e.pack }), ".backpack-cond");
        });
        return sel;
    }

    // focusCtl puts focus back on control cls of the row k names, and says
    // whether that row is still there.
    function focusCtl(k, cls) {
        return Array.prototype.some.call(listEl.children, function (r) {
            var sel = r.getAttribute("data-key") === k && r.querySelector(cls);
            if (sel) sel.focus();
            return !!sel;
        });
    }

    // priceLine is the row's line under a price sort: the card's NM price and
    // who quotes it, or that it has none once the prices are in.
    function priceLine(e, by, p) {
        if (!p[e.id]) return null;
        var got = priceOf(e, by, p);
        if (!got) return text("div", "backpack-row-price none", "No NM price");
        return text("div", "backpack-row-price", "NM " + BanCurrency.money(got.v) + (got.store ? " · " + got.store : ""));
    }

    // The field askPaid has open, and whether the list was due a redraw
    // meanwhile, which would take the field with what is typed in it.
    var asking = null, redraw = false;

    // paidLine is what each copy of the row's card cost, n/a where none
    // is set, and opens the field for it.
    function paidLine(e, editPaid) {
        var line = text("button", "backpack-row-paid" + (e.paid ? "" : " none"), e.paid ? "Price $ " + e.paid.toFixed(2) : "Price n/a");
        line.setAttribute("type", "button");
        line.setAttribute("title", "What each copy cost");
        line.addEventListener("click", function () { editPaid(line); });
        return line;
    }

    // askPaid swaps the row's price paid for a field: Enter or leaving it
    // saves, blank taking the price away, and Escape keeps the price. Then
    // done, given what holds the field and told whether a key ended it,
    // redraws the row.
    function askPaid(e, line, done) {
        var edit = text("span", "backpack-paid-edit");
        var field = document.createElement("input");
        field.type = "number";
        field.setAttribute("class", "backpack-paid-field");
        field.setAttribute("aria-label", "Price paid for each copy");
        field.setAttribute("placeholder", "0.00");
        field.setAttribute("min", "0");
        field.setAttribute("max", String(MAX_PAID));
        field.setAttribute("step", "0.01");
        field.value = e.paid ? e.paid.toFixed(2) : "";
        var over = false;
        var finish = function (save, byKey) {
            if (over) return;
            over = true;
            asking = null;
            // A number field reads as blank while it holds no number
            if (field.validity && field.validity.badInput) save = false;
            if (save && setPaid(key(e), field.value) && window.BAN && window.BAN.track) window.BAN.track("ui.backpack.card", "paid");
            done(edit, byKey);
        };
        field.addEventListener("keydown", function (ev) {
            if (ev.key !== "Enter" && ev.key !== "Escape") return;
            ev.preventDefault();
            // Escape here keeps the price, not closes the panel
            ev.stopPropagation();
            finish(ev.key === "Enter", true);
        });
        field.addEventListener("blur", function () { finish(true, false); });
        edit.append(text("span", "backpack-paid-word", "Price"), text("span", null, "$"), field);
        line.replaceWith(edit);
        asking = field;
        field.focus();
        if (field.select) field.select();
    }

    // pinTag is the store a Move to keeps the row's card in on the side
    // Upload last priced, which a click clears.
    function pinTag(e) {
        var mode = lastMode(), store = e[pinField(mode)];
        if (!store) return null;
        var label = store === "-" ? "Not bought" : store;
        var tag = text("button", "backpack-row-pin", label);
        tag.setAttribute("type", "button");
        tag.setAttribute("title", (store === "-" ? "Not bought" : "Goes to " + store) + " on " + mode + ", click to clear");
        tag.setAttribute("aria-label", "Clear " + label + " on " + mode);
        tag.addEventListener("click", function () {
            if (!unpin(key(e), mode)) return;
            if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack.card", "unpin");
            render();
        });
        return tag;
    }

    // exclTags are the stores an Exclude keeps the row's card from on the
    // side Upload last priced, struck through, each cleared by a click.
    function exclTags(e) {
        var mode = lastMode();
        return (e[exclField(mode)] || []).map(function (store) {
            var tag = text("button", "backpack-row-pin backpack-row-excl", store);
            tag.setAttribute("type", "button");
            tag.setAttribute("title", "Never goes to " + store + " on " + mode + ", click to clear");
            tag.setAttribute("aria-label", "Clear the exclusion of " + store + " on " + mode);
            tag.addEventListener("click", function () {
                if (!unexclude(key(e), mode, store)) return;
                if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack.card", "unexclude");
                render();
            });
            return tag;
        });
    }

    function row(e, held, others, price) {
        var r = text("div", "backpack-row");
        r.setAttribute("data-card-id", e.id);
        r.setAttribute("data-key", key(e));
        var art = text("div", "backpack-row-art" + (e.cw ? " blurred" : ""));
        if (e.img) {
            var img = document.createElement("img");
            img.setAttribute("src", e.img);
            img.setAttribute("alt", "");
            img.setAttribute("loading", "lazy");
            img.setAttribute("draggable", "false");
            art.appendChild(img);
        }
        // The art is the handle, so the row's text stays selectable.
        if (others.length) {
            art.setAttribute("draggable", "true");
            art.addEventListener("dragstart", function (ev) {
                ev.dataTransfer.setData(DRAG_TYPE, key(e));
                ev.dataTransfer.effectAllowed = "move";
                r.classList.add("dragging");
            });
            art.addEventListener("dragend", function () { r.classList.remove("dragging"); });
        }
        var body = text("div", "backpack-row-body");
        // A bare id searches that one printing and fills the box with its query.
        var name = text("a", "backpack-row-name", e.name || e.id);
        name.setAttribute("href", "/search?q=" + encodeURIComponent(e.id));
        name.setAttribute("draggable", "false");
        // Leaving Upload loses its results, so there the name opens a tab.
        if (onUpload()) name.setAttribute("target", "_blank");
        var where = text("div", "backpack-row-where", (e.edition || "") + (e.set ? " (" + e.set + ")" : "") + (e.number ? " #" + e.number : ""));
        body.append(name, where);
        if (e.finishTag) body.appendChild(text("span", "backpack-row-finish " + (e.finishClass || ""), e.finishTag));
        var tag = pinTag(e);
        if (tag) body.appendChild(tag);
        exclTags(e).forEach(function (t) { body.appendChild(t); });
        if (price) body.appendChild(price);

        // The minus takes the last copy with the card; Undo brings it back.
        var ctl = text("div", "backpack-row-ctl");
        var minus = text("button", "backpack-minus", "−");
        minus.setAttribute("type", "button");
        minus.setAttribute("aria-label", (e.qty || 1) > 1 ? "One fewer" : "Remove");
        minus.addEventListener("click", function () {
            if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack.card", (e.qty || 1) > 1 ? "qty_down" : "remove");
            var focused = document.activeElement === minus;
            var at = Array.prototype.indexOf.call(listEl.children, r);
            setQty(key(e), (e.qty || 1) - 1);
            render();
            if (!focused || focusCtl(key(e), ".backpack-minus")) return;
            // The last copy went with its row: the row now in its place, or
            // the one above, or the close button once the list is empty.
            var next = listEl.children[at] || listEl.children[at - 1];
            var to = next ? next.querySelector(".backpack-minus") : document.getElementById("backpack-close");
            if (to) to.focus();
        });
        var qty = text("span", "backpack-qty", String(e.qty || 1));
        var plus = text("button", "backpack-plus", "+");
        plus.setAttribute("type", "button");
        plus.setAttribute("aria-label", "One more");
        plus.addEventListener("click", function () {
            if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack.card", "qty_up");
            var focused = document.activeElement === plus;
            setQty(key(e), (e.qty || 1) + 1);
            render();
            if (focused) focusCtl(key(e), ".backpack-plus");
        });
        function editPaid(line) {
            askPaid(e, line, function (edit, byKey) {
                var cur = live().filter(function (x) { return key(x) === key(e); })[0];
                if (redraw) {
                    redraw = false;
                    renderPanel();
                } else if (!cur || r.parentNode !== listEl) {
                    return;
                } else {
                    // The price alone: redrawing more would take the control
                    // a click is leaving the field for
                    e.paid = cur.paid;
                    edit.replaceWith(paidLine(e, editPaid));
                }
                undoBtn.disabled = undoSteps().length === 0;
                if (byKey) focusCtl(key(e), ".backpack-row-paid");
            });
        }
        ctl.append(condSelect(e, held, others), minus, qty, plus, paidLine(e, editPaid));

        r.append(art, body, ctl);
        return r;
    }

    // renderTabs draws the strip: a tab per backpack with its copies, a ×
    // on the open one while there are others, and a + while the tier allows
    // more. One backpack and no room for another shows no strip.
    function renderTabs() {
        var list = tabs(), cur = active();
        while (stripEl.children.length) stripEl.children[0].remove();
        stripEl.hidden = TABS < 2 && list.length < 2;
        var copies = {};
        live().forEach(function (e) { copies[e.pack] = (copies[e.pack] || 0) + e.qty; });
        list.forEach(function (t, i) {
            var on = t.pack === cur;
            // Not a button: Firefox starts no drag from one.
            var b = text("div", "backpack-tab" + (on ? " active" : ""));
            b.setAttribute("role", "tab");
            b.setAttribute("aria-selected", on ? "true" : "false");
            b.setAttribute("tabindex", on ? "0" : "-1");
            b.setAttribute("data-pack", String(t.pack));
            b.setAttribute("title", on ? "Rename" : t.name);
            b.append(text("span", "backpack-tab-name", t.name), text("span", "backpack-tab-count", String(copies[t.pack] || 0)));
            if (!on) dropOn(b, t.pack);
            if (list.length > 1) reorderBy(b, t.pack, i, list);
            b.addEventListener("click", function () {
                if (on) { rename(b, t); return; }
                if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack.tab", "switch");
                setActive(t.pack);
                render();
                focusTab(t.pack);
            });
            b.addEventListener("keydown", function (ev) {
                if (ev.key === "Enter" || ev.key === " ") {
                    ev.preventDefault();
                    b.click();
                    return;
                }
                var step = ev.key === "ArrowRight" ? 1 : ev.key === "ArrowLeft" ? -1 : 0;
                if (!step) return;
                ev.preventDefault();
                // Alt carries the tab a place along the strip instead.
                if (ev.altKey) {
                    var by = list[i + step];
                    if (by && moveTab(t.pack, by.pack)) {
                        if (!ev.repeat && window.BAN && window.BAN.track) window.BAN.track("ui.key", "backpack_tab_move");
                        render();
                        focusTab(t.pack);
                    }
                    return;
                }
                var next = list[(i + step + list.length) % list.length];
                if (!ev.repeat && next.pack !== t.pack && window.BAN && window.BAN.track) window.BAN.track("ui.key", "backpack_tab_switch");
                setActive(next.pack);
                render();
                focusTab(next.pack);
            });
            stripEl.appendChild(b);
            if (on && list.length > 1) {
                var del = text("button", "backpack-tab-del", "×");
                del.setAttribute("type", "button");
                del.setAttribute("aria-label", "Delete " + t.name);
                del.addEventListener("click", function () { askDelete(t); });
                stripEl.appendChild(del);
            }
        });
        if (list.length < TABS) {
            var add = text("button", "backpack-tab-add", "+");
            add.setAttribute("type", "button");
            add.setAttribute("id", "backpack-tab-add");
            add.setAttribute("aria-label", "Add a backpack");
            add.addEventListener("click", function () {
                if (addTab()) {
                    if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack.tab", "new");
                    render();
                    focusTab(active());
                }
            });
            stripEl.appendChild(add);
        }
    }

    // carries says whether drag event ev holds data of the given type.
    function carries(ev, type) { return !!ev.dataTransfer && Array.prototype.indexOf.call(ev.dataTransfer.types, type) !== -1; }

    // dropOn lets a panel row dragged onto tab b move to backpack p.
    function dropOn(b, p) {
        var ours = function (ev) { return carries(ev, DRAG_TYPE); };
        b.addEventListener("dragover", function (ev) {
            if (!ours(ev)) return;
            ev.preventDefault();
            ev.dataTransfer.dropEffect = "move";
            b.classList.add("drop-target");
        });
        b.addEventListener("dragleave", function () { b.classList.remove("drop-target"); });
        b.addEventListener("drop", function (ev) {
            if (!ours(ev)) return;
            ev.preventDefault();
            // A refused move renders nothing, so the outline goes here
            b.classList.remove("drop-target");
            if (moveCard(ev.dataTransfer.getData(DRAG_TYPE), p) && window.BAN && window.BAN.track) window.BAN.track("ui.backpack.drag", "card_to_tab");
        });
    }

    // reorderBy lets tab b be dragged along the strip: dropped on another
    // tab it takes that one's place, and the mark shows the side it lands.
    function reorderBy(b, p, i, list) {
        var mark = function () {
            var from = list.map(function (t) { return t.pack; }).indexOf(draggedTab);
            return from < i ? "drop-after" : "drop-before";
        };
        var unmark = function () { b.classList.remove("drop-before"); b.classList.remove("drop-after"); };
        // A tab whose drag ended unseen, removed by a render, leaves
        // draggedTab set; the drag's own type keeps a row drag from using it.
        var ours = function (ev) { return draggedTab && draggedTab !== p && carries(ev, TAB_DRAG_TYPE); };
        b.setAttribute("draggable", "true");
        b.addEventListener("dragstart", function (ev) {
            ev.dataTransfer.setData(TAB_DRAG_TYPE, String(p));
            ev.dataTransfer.effectAllowed = "move";
            draggedTab = p;
            b.classList.add("dragging");
        });
        b.addEventListener("dragend", function () { draggedTab = 0; b.classList.remove("dragging"); });
        b.addEventListener("dragover", function (ev) {
            if (!ours(ev)) return;
            ev.preventDefault();
            ev.dataTransfer.dropEffect = "move";
            b.classList.add(mark());
        });
        b.addEventListener("dragleave", unmark);
        b.addEventListener("drop", function (ev) {
            if (!ours(ev)) return;
            ev.preventDefault();
            unmark();
            var moved = draggedTab;
            draggedTab = 0;
            if (moveTab(moved, p)) {
                if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack.drag", "tab_reorder");
                render();
            }
        });
    }

    function focusTab(p) {
        Array.prototype.forEach.call(stripEl.children, function (b) {
            if (b.getAttribute("data-pack") === String(p)) b.focus();
        });
    }

    // rename swaps the open tab for a field: Enter or leaving it saves,
    // Escape keeps the name.
    function rename(b, t) {
        var field = document.createElement("input");
        field.type = "text";
        field.setAttribute("class", "backpack-tab-field");
        field.setAttribute("aria-label", "Backpack name");
        field.setAttribute("maxlength", String(NAME_MAX));
        field.value = t.name;
        var done = false;
        var finish = function (save) {
            if (done) return;
            done = true;
            var name = String(field.value || "").trim().slice(0, NAME_MAX);
            if (save && name && name !== t.name && window.BAN && window.BAN.track) window.BAN.track("ui.backpack.tab", "rename");
            if (save) renameTab(t.pack, field.value);
            render();
            focusTab(t.pack);
        };
        field.addEventListener("keydown", function (ev) {
            if (ev.key !== "Enter" && ev.key !== "Escape") return;
            ev.preventDefault();
            // Escape here cancels the rename, not the panel
            ev.stopPropagation();
            finish(ev.key === "Enter");
        });
        field.addEventListener("blur", function () { finish(true); });
        b.replaceWith(field);
        field.focus();
        if (field.select) field.select();
    }

    function askDelete(t) {
        var doDelete = function () {
            if (window.BAN && window.BAN.track) window.BAN.track("ui.backpack.tab", "delete");
            deleteTab(t.pack);
            render();
            focusTab(active());
        };
        var cards = inPack(t.pack).length;
        if (!cards) { doDelete(); return; }
        var ask = "Delete " + t.name + " and its " + cards + (cards === 1 ? " product?" : " products?");
        if (typeof window.confirmDialog === "function") window.confirmDialog(ask, doDelete, { anchor: panel, confirmLabel: "Delete" });
        else if (window.confirm(ask)) doDelete();
    }

    function countLine(c) {
        return c.copies + (c.copies === 1 ? " copy" : " copies") + " of " + c.cards + (c.cards === 1 ? " product" : " products");
    }

    function renderPanel() {
        if (!panel) return;
        if (asking && document.activeElement === asking) {
            redraw = true;
            return;
        }
        var s = sortPref();
        var entries = viewOrder(ordered(), s);
        // Removing a focused row lays the list out empty, which scrolls it
        // to the top; the rebuilt list goes back where it was.
        var top = listEl.scrollTop;
        while (listEl.children.length) listEl.children[0].remove();
        var grades = {};
        entries.forEach(function (e) { (grades[e.id] = grades[e.id] || []).push(e.cond); });
        var cur = active();
        var others = tabs().filter(function (t) { return t.pack !== cur; });
        var p = isPriceSort(s.by) ? prices() : null;
        entries.forEach(function (e) {
            listEl.appendChild(row(e, grades[e.id].filter(function (c) { return c !== e.cond; }), others, p && priceLine(e, s.by, p)));
        });
        listEl.scrollTop = top;
        renderTabs();
        renderSortBar(s, entries.length);
        if (entries.length > 1) loadPrices();
        var c = count();
        countEl.textContent = countLine(c);
        emptyEl.hidden = entries.length > 0;
        sendBtn.disabled = entries.length === 0 || !canUpload();
        if (canUpload()) sendBtn.setAttribute("title", lastMode() === "buylist" ? "Buylist, as last picked on Upload" : "Retail, as last picked on Upload");
        undoBtn.disabled = undoSteps().length === 0;
        clearBtn.disabled = entries.length === 0;
        searchBtn.disabled = entries.length === 0;
    }

    // nameSent names, beside Results and in the tab title, the backpack a
    // send's cards came from, and nothing once that backpack is deleted.
    var sentTitle = null;
    function nameSent() {
        var el = document.getElementById("upload-pack-from");
        if (!el) return;
        var kept = sentPack && tabs().some(function (t) { return t.pack === sentPack; });
        el.textContent = kept ? " from " + packName(sentPack) : "";
        el.hidden = !kept;
        // The name takes the place of the card count the title leads with,
        // where there is more than one backpack for it to tell apart.
        if (sentTitle === null) sentTitle = document.title || "";
        var cut = sentTitle.indexOf(" - ");
        var named = kept && cut >= 0 && tabs().length > 1;
        document.title = named ? packName(sentPack) + sentTitle.slice(cut) : sentTitle;
    }

    function render() {
        nameSent();
        markRows();
        strikeLeftRows();
        markSections();
        markNav();
        renderPanel();
    }
    window.renderBackpack = render;
    window.syncTooLarge = function () { toast("Too much saved to sync. Remove backpack cards"); };

    // open shows the panel; back says it is coming back after a reload,
    // which neither slides in nor counts as the reader opening it.
    function open(back) {
        build();
        if (!back && window.BAN && window.BAN.track) window.BAN.track("ui.backpack.panel", "open");
        priceRefusal = "";
        // Each opening asks again whether a send empties the backpack
        emptySwitch.checked = false;
        panel.style.transition = back ? "none" : "";
        overlay.classList.add("open");
        panel.classList.add("open");
        renderPanel();
        var nav = document.getElementById("nav-backpack");
        if (nav) nav.setAttribute("aria-expanded", "true");
        var c = document.getElementById("backpack-close");
        if (c && c.focus) c.focus();
    }

    function close() {
        if (!panel || !panel.classList.contains("open")) return;
        panel.style.transition = "";
        overlay.classList.remove("open");
        panel.classList.remove("open");
        var nav = document.getElementById("nav-backpack");
        if (!nav) return;
        nav.setAttribute("aria-expanded", "false");
        // On a narrow bar the button sits in the shut hamburger menu, which
        // takes no focus: hand it to the hamburger instead.
        var back = nav.closest("#mobile-util") ? document.querySelector(".ban-nav-hamburger") : nav;
        if (back && back.focus) back.focus();
    }

    // trapTab keeps Tab and Shift+Tab cycling inside the open panel.
    function trapTab(ev) {
        var items = Array.prototype.filter.call(panel.querySelectorAll("a[href], button, input, select, [tabindex]"), function (n) {
            if (n.disabled || n.closest("#ban-confirm-dialog")) return false;
            for (var a = n; a && a !== panel.parentNode; a = a.parentNode) if (a.hidden) return false;
            return true;
        });
        if (!items.length) return;
        var first = items[0], last = items[items.length - 1];
        var at = items.indexOf(document.activeElement);
        if (ev.shiftKey && at <= 0) { ev.preventDefault(); last.focus(); }
        else if (!ev.shiftKey && (at < 0 || at === items.length - 1)) { ev.preventDefault(); first.focus(); }
    }

    function onKey(ev) {
        if (!panel || !panel.classList.contains("open")) return;
        // The confirm dialog handles its own keys while it is up.
        var dialog = document.getElementById("ban-confirm-dialog");
        if (dialog && !dialog.hidden) return;
        if (ev.key === "Escape") close();
        else if (ev.key === "Tab") trapTab(ev);
    }

    function toggle() {
        if (panel && panel.classList.contains("open")) close(); else open();
    }

    window.Backpack = { sentPack: function () { return sentPack; }, read: read, add: add, setQty: setQty, remove: remove, setPaid: setPaid, setCond: setCond, addCond: addCond, split: split, moveTo: moveTo, take: take, clear: clear, undo: undo, sendForm: sendForm, pin: pin, exclude: exclude, pinned: pinned, count: count, tabs: tabs, addTab: addTab, renameTab: renameTab, deleteTab: deleteTab, open: open, close: close };

    function init() {
        var nav = document.getElementById("nav-backpack");
        if (nav) nav.addEventListener("click", toggle);
        document.addEventListener("keydown", onKey);
        document.addEventListener("mouseover", function (ev) {
            var wrap = ev.target && ev.target.closest && ev.target.closest(".pack-wrap");
            if (wrap) gradeList(wrap);
        });
        // After the row's own handler has marked it, as upload-optimizer.js counts it
        document.addEventListener("change", function (ev) {
            if (ev.target && ev.target.closest && ev.target.closest(".opt-store")) markSections();
        });
        // After a result row's remove button or a result tab has had its say
        document.addEventListener("click", function (ev) {
            if (ev.target && ev.target.closest && ev.target.closest(".ures-remove-btn, .ures-subtab")) markSections();
        });
        window.addEventListener("storage", function (ev) { if (!ev || !ev.key || ev.key === KEY || ev.key === ACTIVE_KEY || ev.key === TABS_KEY) render(); });
        window.addEventListener("pageshow", function (ev) {
            if (!ev || !ev.persisted) return;
            leaving = false;
            render();
        });
        window.addEventListener("pagehide", keepSent);
        window.addEventListener("pagehide", keepPanel);
        clearIfPriced();
        render();
        restorePanel();
    }

    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
    else init();
})();
