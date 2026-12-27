/* Palette Providers - prefix-driven dropdown candidate suppliers.
 * window.__palette_providers exposes a registry with:
 *   - register(provider)
 *   - detectPrefix(input) -> { prefix, query } | null
 *   - getProvider(prefix) -> provider
 *   - filterEntries(entries, query) -> entries filtered by substring match
 * Providers are registered by individual files (C2-C5) or inline in this file.
 */
(function () {
    'use strict';

    var providers = {};

    var onDataReadyCbs = [];
    function setOnDataReady(cb) { if (typeof cb === 'function') onDataReadyCbs.push(cb); }
    function fireOnDataReady() {
        for (var i = 0; i < onDataReadyCbs.length; i++) {
            try { onDataReadyCbs[i](); } catch (e) { console.error('onDataReady cb error', e); }
        }
    }

    function register(p) {
        if (!p || !p.prefix) return;
        providers[p.prefix.toLowerCase()] = p;
    }

    // Given an input string, return { prefix, query } if it starts with a known
    // filter prefix, else null. Longer prefixes take precedence so "buy_price>"
    // matches before "price>". A negated filter keeps its "-" in the prefix, so
    // "-is:" completes to "-is:foil".
    function detectPrefix(input) {
        if (!input) return null;
        var lower = input.toLowerCase();
        var negate = lower.charAt(0) === '-' ? '-' : '';
        lower = lower.substring(negate.length);
        var keys = Object.keys(providers).sort(function (a, b) {
            return b.length - a.length;
        });
        for (var i = 0; i < keys.length; i++) {
            if (lower.indexOf(keys[i]) === 0) {
                var prefix = negate + keys[i];
                return { prefix: prefix, query: input.substring(prefix.length) };
            }
        }
        return null;
    }

    function getProvider(prefix) {
        if (!prefix) return null;
        return providers[prefix.toLowerCase().replace(/^-/, '')] || null;
    }

    // Shared filter: matches when the query is a prefix of the value (e.g. a set
    // code) or a prefix of any word in the label. Plain substring was too loose
    // (typing "m" matched "Commander"); prefix matching reflects how filters like
    // s: are actually typed.
    function startsWithPrefix(s, q) {
        return !!s && String(s).toLowerCase().lastIndexOf(q, 0) === 0;
    }
    function wordStartsWithPrefix(s, q) {
        if (!s) return false;
        var words = String(s).toLowerCase().split(/[\s\-_,/:]+/);
        for (var i = 0; i < words.length; i++) {
            if (words[i].lastIndexOf(q, 0) === 0) return true;
        }
        return false;
    }
    function filterEntries(entries, query) {
        if (!query) return entries;
        var q = query.toLowerCase();
        var out = [];
        for (var i = 0; i < entries.length; i++) {
            var e = entries[i];
            if (startsWithPrefix(e.value, q) || wordStartsWithPrefix(e.label, q)) out.push(e);
        }
        return out;
    }

    // ── Static providers ──────────────────────────────────────────

    // Rarity
    //
    // The loaded game's own rarities, rarest first, fetched the way the
    // finishes are and offline read from the catalog. A letter shows beside
    // the rarity it names alone. A card chip narrows them to the card's.
    var rarityOptions = [];
    var raritiesMerged = false;
    var raritiesFetching = null;
    function ensureRarities() {
        if (raritiesMerged || raritiesFetching) return raritiesFetching;
        raritiesFetching = fetch('/api/palette/rarities.json')
            .then(function (r) { return r.ok ? r.json() : Promise.reject(); })
            .catch(function () { return offlineMeta('catalogRarities'); })
            .then(mergeRarities, function () { mergeRarities([]); });
        return raritiesFetching;
    }
    function mergeRarities(rarities) {
        raritiesMerged = true;
        raritiesFetching = null;
        for (var i = 0; i < (rarities || []).length; i++) {
            var rarity = rarities[i];
            if (!rarity || !rarity.value) continue;
            rarityOptions.push({ value: rarity.value, label: rarity.label || rarity.value, sublabel: rarity.letter || '' });
        }
        fireOnDataReady();
    }

    register({
        prefix: 'r:',
        name: 'Rarities',
        icon: 'diamond',
        getCandidates: function (query, ctx) {
            ensureRarities();
            var base = rarityOptions;
            if (ctx && ctx.cardMeta && ctx.cardMeta.rarities && ctx.cardMeta.rarities.length > 0) {
                var allowed = {};
                for (var i = 0; i < ctx.cardMeta.rarities.length; i++) {
                    allowed[ctx.cardMeta.rarities[i]] = true;
                }
                base = base.filter(function (e) { return allowed[e.value]; });
            }
            return filterEntries(base, query);
        }
    });

    // Finish
    //
    // Foil, non-foil and etched are read off a printing's flags, so they stand
    // for every game. The loaded game's own finishes are fetched and appended
    // the way the promo types join is:, and offline they come from the catalog
    // the offline search reads.
    var finishOptions = [
        { value: 'foil', label: 'Foil', iconColor: '#d4af37' },
        { value: 'nonfoil', label: 'Non-foil', iconColor: '#888' },
        { value: 'etched', label: 'Etched', iconColor: '#06b6d4' }
    ];
    var finishesMerged = false;
    var finishesFetching = null;
    function ensureFinishes() {
        if (finishesMerged || finishesFetching) return finishesFetching;
        finishesFetching = fetch('/api/palette/finishes.json')
            .then(function (r) { return r.ok ? r.json() : Promise.reject(); })
            .catch(function () { return offlineMeta('catalogFinishes'); })
            .then(mergeFinishes, function () { mergeFinishes([]); });
        return finishesFetching;
    }
    // offlineMeta is what the offline catalog stored under key. Only a
    // browser that turned offline mode on has a catalog to read.
    function offlineMeta(key) {
        if (!window.OfflineDB || !window.OfflineMode || !window.OfflineMode.enabled()) return undefined;
        return window.OfflineDB.getMeta(key);
    }
    function mergeFinishes(finishes) {
        finishesMerged = true;
        finishesFetching = null;
        var seen = {};
        for (var i = 0; i < finishOptions.length; i++) seen[finishOptions[i].value] = true;
        for (var j = 0; j < (finishes || []).length; j++) {
            var finish = finishes[j];
            if (!finish || !finish.value || seen[finish.value]) continue;
            seen[finish.value] = true;
            finishOptions.push({ value: finish.value, label: finish.label || finish.value, sublabel: (finish.aliases || []).join(' ') });
        }
        fireOnDataReady();
    }

    register({
        prefix: 'f:',
        name: 'Finish',
        icon: 'sparkles',
        getCandidates: function (query) {
            ensureFinishes();
            return filterEntries(finishOptions, query);
        }
    });

    // Condition
    register({
        prefix: 'cond:',
        name: 'Condition',
        icon: 'shield-check',
        getCandidates: function (query) {
            var base = [
                { value: 'NM', label: 'Near Mint' },
                { value: 'SP', label: 'Slightly Played' },
                { value: 'MP', label: 'Moderately Played' },
                { value: 'HP', label: 'Heavily Played' },
                { value: 'PO', label: 'Poor' }
            ];
            return filterEntries(base, query);
        }
    });

    // Slabs: the graders mtgban.Graders names, and their scale, best first
    register({
        prefix: 'grader:',
        name: 'Grading Company',
        icon: 'award',
        getCandidates: function (query) {
            return filterEntries([
                { value: 'PSA', label: 'PSA - Professional Sports Authenticator' },
                { value: 'BGS', label: 'BGS - Beckett Grading Services' },
                { value: 'CGC', label: 'CGC - Certified Guaranty Company' },
                { value: 'TAG', label: 'TAG - Technical Authentication & Grading' },
                { value: 'SGC', label: 'SGC - Sportscard Guaranty' },
                { value: 'GRAAD', label: 'GRAAD' },
                { value: 'AiGrading', label: 'AiGrading' }
            ], query);
        }
    });
    var scoreOptions = [];
    for (var score = 10; score >= 1; score -= 0.5) {
        scoreOptions.push({ value: String(score), label: 'Graded ' + score });
    }
    register({
        prefix: 'score:',
        name: 'Graded Score',
        icon: 'medal',
        getCandidates: function (query) {
            return filterEntries(scoreOptions, query);
        }
    });

    // Search mode
    register({
        prefix: 'sm:',
        name: 'Search Mode',
        icon: 'scan-search',
        getCandidates: function (query) {
            var base = [
                { value: 'exact', label: 'Exact match (default)' },
                { value: 'prefix', label: 'Names starting with...' },
                { value: 'any', label: 'Names containing...' },
                { value: 'regexp', label: 'Regular expression' },
                { value: 'scryfall', label: 'Forward to Scryfall' }
            ];
            return filterEntries(base, query);
        }
    });

    // Sort
    register({
        prefix: 'sort:',
        name: 'Sort Order',
        icon: 'arrow-up-down',
        getCandidates: function (query) {
            var base = [
                { value: 'chrono', label: 'Chronological (default)' },
                { value: 'hybrid', label: 'Alphabetical, grouped by set' },
                { value: 'alpha', label: 'Alphabetical' },
                { value: 'number', label: 'Collector number' },
                { value: 'retail', label: 'Retail price' },
                { value: 'buylist', label: 'Buylist price' },
                { value: 'velocity', label: 'Sales velocity' }
            ];
            return filterEntries(base, query);
        }
    });

    // Special lists
    register({
        prefix: 'on:',
        name: 'Lists',
        icon: 'list-checks',
        getCandidates: function (query) {
            var base = [
                { value: 'hotlist', label: 'Hotlist (3mo buylist peak)' },
                { value: 'newhigh', label: 'New 3mo Card Kingdom buylist high' },
                { value: 'cksell', label: "Card Kingdom offer worth taking now" },
                { value: 'ckwait', label: 'Card Kingdom likely to pay more soon' },
                { value: 'tcgsyp', label: 'TCGplayer SYP List' },
                { value: 'newspaper', label: 'Newspaper spike scores' }
            ];
            return filterEntries(base, query);
        }
    });

    // Format legality
    var formatOptions = [
        { value: 'standard', label: 'Standard' },
        { value: 'pioneer', label: 'Pioneer' },
        { value: 'modern', label: 'Modern' },
        { value: 'legacy', label: 'Legacy' },
        { value: 'vintage', label: 'Vintage' },
        { value: 'pauper', label: 'Pauper' },
        { value: 'commander', label: 'Commander', sublabel: 'edh' },
        { value: 'oathbreaker', label: 'Oathbreaker' },
        { value: 'brawl', label: 'Brawl' },
        { value: 'standardbrawl', label: 'Standard Brawl' },
        { value: 'historic', label: 'Historic' },
        { value: 'timeless', label: 'Timeless' },
        { value: 'alchemy', label: 'Alchemy' },
        { value: 'explorer', label: 'Explorer' },
        { value: 'gladiator', label: 'Gladiator' },
        { value: 'penny', label: 'Penny Dreadful' },
        { value: 'duel', label: 'Duel Commander' },
        { value: 'premodern', label: 'Premodern' },
        { value: 'oldschool', label: 'Old School' },
        { value: 'predh', label: 'PreDH' },
        { value: 'paupercommander', label: 'Pauper Commander', sublabel: 'pdh' },
        { value: 'future', label: 'Future Standard' }
    ];
    register({
        prefix: 'format:',
        name: 'Format Legality',
        icon: 'gavel',
        getCandidates: function (query) { return filterEntries(formatOptions, query); }
    });

    // Property tags (is: and not: share the same list).
    //
    // These are the predicates the search implements itself - a reserved-list
    // check, a frame, a land cycle - so they are written out here. The promo
    // types are not: every game declares its own, and there are 129 of them
    // in Magic alone, so they are fetched from the datastore that is loaded
    // and appended below. Most are Magic's alone; anyGame marks the ones read
    // off every game's printings.
    var searchTags = [
        { value: 'reserved', label: 'Reserved List', group: 'Legal' },
        { value: 'token', label: 'Token', group: 'Generic' },
        { value: 'oversize', label: 'Oversize', sublabel: 'oversized', group: 'Generic', anyGame: true },
        { value: 'funny', label: 'Funny (un-sets)', group: 'Generic' },
        { value: 'commander', label: 'Commander', group: 'Generic' },
        { value: 'gamechanger', label: 'Game Changer', sublabel: 'gc', group: 'Generic' },
        { value: 'gold', label: 'Gold-bordered', group: 'Generic' },
        { value: 'wcd', label: 'World Championship Deck', group: 'Generic' },
        { value: 'productless', label: 'Productless', group: 'Generic' },
        { value: 'ampersand', label: 'Ampersand (&)', group: 'Generic' },
        { value: 'foil', label: 'Foil', group: 'Generic', anyGame: true },
        { value: 'nonfoil', label: 'Non-foil', group: 'Generic', anyGame: true },
        { value: 'graded', label: 'Graded slabs', group: 'Generic', anyGame: true },
        { value: 'fullart', label: 'Full Art', sublabel: 'fa', group: 'Frame' },
        { value: 'extendedart', label: 'Extended Art', sublabel: 'ea', group: 'Frame' },
        { value: 'showcase', label: 'Showcase', sublabel: 'sc', group: 'Frame' },
        { value: 'borderless', label: 'Borderless', sublabel: 'bd', group: 'Frame' },
        { value: 'reskin', label: 'Reskin', group: 'Frame' },
        { value: 'future', label: 'Future frame', group: 'Frame' },
        { value: 'japanese', label: 'Japanese', sublabel: 'jp', group: 'Language', anyGame: true },
        { value: 'phyrexian', label: 'Phyrexian', sublabel: 'ph', group: 'Language' },
        { value: 'dual', label: 'Dual land', group: 'Land cycle' },
        { value: 'fetchland', label: 'Fetchland', group: 'Land cycle' },
        { value: 'shockland', label: 'Shockland', group: 'Land cycle' },
        { value: 'painland', label: 'Painland', group: 'Land cycle' },
        { value: 'checkland', label: 'Checkland', group: 'Land cycle' },
        { value: 'fastland', label: 'Fastland', group: 'Land cycle' },
        { value: 'filterland', label: 'Filter land', group: 'Land cycle' },
        { value: 'surveilland', label: 'Surveil land', group: 'Land cycle' },
        { value: 'vergeland', label: 'Verge land', group: 'Land cycle' },
        { value: 'power9', label: 'Power 9', sublabel: 'p9', group: 'Known sets' },
        { value: 'abu4h', label: 'ABU + 4 Horsemen', group: 'Known sets' },
        { value: 'promo', label: 'Any promo', group: 'Promo', anyGame: true },
        { value: 'altfoil', label: 'Any special foil', group: 'Foil' }
    ];
    var isTagOptions = null;
    function tagOptions() {
        if (!isTagOptions) {
            isTagOptions = servesMagic() ? searchTags : searchTags.filter(function (tag) { return tag.anyGame; });
        }
        return isTagOptions;
    }
    // Promo types come from the loaded game rather than from a list written
    // for one of them. Until the answer arrives the predicates above stand on
    // their own, and if it never arrives they still do.
    var promoTagsMerged = false;
    var promosFetching = null;
    function ensurePromoTags() {
        if (promoTagsMerged || promosFetching) return promosFetching;
        promosFetching = fetch('/api/palette/promos.json')
            .then(function (r) { return r.ok ? r.json() : []; })
            .then(function (data) { mergePromoTags(data); })
            .catch(function () { mergePromoTags([]); });
        return promosFetching;
    }
    function mergePromoTags(promos) {
        promoTagsMerged = true;
        promosFetching = null;
        var seen = {};
        var options = tagOptions();
        for (var i = 0; i < options.length; i++) seen[options[i].value] = true;
        for (var j = 0; j < (promos || []).length; j++) {
            var promo = promos[j];
            if (!promo || !promo.value || seen[promo.value]) continue;
            seen[promo.value] = true;
            options.push({
                value: promo.value,
                label: promo.label || promo.value,
                sublabel: (promo.aliases || []).join(' '),
                group: 'Promo'
            });
        }
        fireOnDataReady();
    }

    register({
        prefix: 'is:',
        name: 'Has Tag',
        icon: 'tag',
        getCandidates: function (query) {
            ensurePromoTags();
            return filterEntries(tagOptions(), query);
        }
    });
    register({
        prefix: 'not:',
        name: "Doesn't Have Tag",
        icon: 'tag',
        getCandidates: function (query) {
            ensurePromoTags();
            return filterEntries(tagOptions(), query);
        }
    });

    // Skip
    register({
        prefix: 'skip:',
        name: 'Skip',
        icon: 'filter-x',
        getCandidates: function (query) {
            var base = [
                { value: 'retail', label: 'Retail prices' },
                { value: 'buylist', label: 'Buylist prices' },
                { value: 'empty', label: 'Entries with no prices' },
                { value: 'emptyretail', label: 'Entries with no retail prices' },
                { value: 'emptybuylist', label: 'Entries with no buylist prices' },
                { value: 'index', label: 'Index/aggregate prices' },
                { value: 'indexretail', label: 'Index retail only' },
                { value: 'indexbuylist', label: 'Index buylist only' }
            ];
            return filterEntries(base, query);
        }
    });

    // Region
    register({
        prefix: 'region:',
        name: 'Region',
        icon: 'globe',
        getCandidates: function (query) {
            return filterEntries([
                { value: 'us', label: 'United States' },
                { value: 'eu', label: 'Europe' },
                { value: 'jp', label: 'Japan' }
            ], query);
        }
    });

    // ── Color provider (c: / ci:) ────────────────────────────────

    var colorOptions = [
        { value: 'W', label: 'White', group: 'Primary' },
        { value: 'U', label: 'Blue', group: 'Primary' },
        { value: 'B', label: 'Black', group: 'Primary' },
        { value: 'R', label: 'Red', group: 'Primary' },
        { value: 'G', label: 'Green', group: 'Primary' },
        { value: 'C', label: 'Colorless', group: 'Primary' },
        { value: 'M', label: 'Multicolor', group: 'Primary' },

        { value: 'azorius', label: 'Azorius', sublabel: 'WU', group: 'Guild', colors: 'WU' },
        { value: 'dimir', label: 'Dimir', sublabel: 'UB', group: 'Guild', colors: 'UB' },
        { value: 'rakdos', label: 'Rakdos', sublabel: 'BR', group: 'Guild', colors: 'BR' },
        { value: 'gruul', label: 'Gruul', sublabel: 'RG', group: 'Guild', colors: 'RG' },
        { value: 'selesnya', label: 'Selesnya', sublabel: 'GW', group: 'Guild', colors: 'GW' },
        { value: 'orzhov', label: 'Orzhov', sublabel: 'WB', group: 'Guild', colors: 'WB' },
        { value: 'izzet', label: 'Izzet', sublabel: 'UR', group: 'Guild', colors: 'UR' },
        { value: 'golgari', label: 'Golgari', sublabel: 'BG', group: 'Guild', colors: 'BG' },
        { value: 'boros', label: 'Boros', sublabel: 'RW', group: 'Guild', colors: 'RW' },
        { value: 'simic', label: 'Simic', sublabel: 'GU', group: 'Guild', colors: 'GU' },

        { value: 'bant', label: 'Bant', sublabel: 'GWU', group: 'Shard', colors: 'GWU' },
        { value: 'esper', label: 'Esper', sublabel: 'WUB', group: 'Shard', colors: 'WUB' },
        { value: 'grixis', label: 'Grixis', sublabel: 'UBR', group: 'Shard', colors: 'UBR' },
        { value: 'jund', label: 'Jund', sublabel: 'BRG', group: 'Shard', colors: 'BRG' },
        { value: 'naya', label: 'Naya', sublabel: 'RGW', group: 'Shard', colors: 'RGW' },

        { value: 'abzan', label: 'Abzan', sublabel: 'WBG', group: 'Wedge', colors: 'WBG' },
        { value: 'jeskai', label: 'Jeskai', sublabel: 'URW', group: 'Wedge', colors: 'URW' },
        { value: 'sultai', label: 'Sultai', sublabel: 'BGU', group: 'Wedge', colors: 'BGU' },
        { value: 'mardu', label: 'Mardu', sublabel: 'RWB', group: 'Wedge', colors: 'RWB' },
        { value: 'temur', label: 'Temur', sublabel: 'GUR', group: 'Wedge', colors: 'GUR' },

        { value: 'silverquill', label: 'Silverquill', sublabel: 'WB', group: 'College', colors: 'WB' },
        { value: 'prismari', label: 'Prismari', sublabel: 'UR', group: 'College', colors: 'UR' },
        { value: 'witherbloom', label: 'Witherbloom', sublabel: 'BG', group: 'College', colors: 'BG' },
        { value: 'lorehold', label: 'Lorehold', sublabel: 'RW', group: 'College', colors: 'RW' },
        { value: 'quandrix', label: 'Quandrix', sublabel: 'GU', group: 'College', colors: 'GU' },

        { value: 'chaos', label: 'Chaos', sublabel: 'UBRG', group: 'Four-Color', colors: 'UBRG' },
        { value: 'aggression', label: 'Aggression', sublabel: 'BRGW', group: 'Four-Color', colors: 'BRGW' },
        { value: 'altruism', label: 'Altruism', sublabel: 'RGWU', group: 'Four-Color', colors: 'RGWU' },
        { value: 'growth', label: 'Growth', sublabel: 'GWUB', group: 'Four-Color', colors: 'GWUB' },
        { value: 'artifice', label: 'Artifice', sublabel: 'WUBR', group: 'Four-Color', colors: 'WUBR' }
    ];

    // A Magic card names its colours ("white"); the options above are the
    // letters a query writes them as.
    var colorLetters = { white: 'W', blue: 'U', black: 'B', red: 'R', green: 'G' };

    function narrowByCardColors(opts, cardColors) {
        if (!cardColors || cardColors.length === 0) return opts;
        var allowed = {};
        for (var i = 0; i < cardColors.length; i++) {
            var letter = colorLetters[cardColors[i]];
            if (letter) allowed[letter] = true;
        }
        return opts.filter(function (o) {
            if (o.group === 'Primary') {
                // Always show C (colorless) and M (multicolor) regardless of card colors;
                // primaries require that color to be part of the card
                if (o.value === 'C' || o.value === 'M') return true;
                return !!allowed[o.value];
            }
            // Multi-color combos: every letter in o.colors must be in card's colors
            if (!o.colors) return false;
            for (var j = 0; j < o.colors.length; j++) {
                if (!allowed[o.colors.charAt(j)]) return false;
            }
            return true;
        });
    }

    // Magic's colours are the letters its cards carry and the groups the
    // search expands into them, written out above. Every other game names
    // its own, fetched from the loaded game the way the finishes are.
    function servesMagic() {
        var body = window.document && window.document.body;
        var game = body && body.getAttribute('data-game');
        return !game || game === 'magic';
    }
    var gameColors = [];
    var colorsMerged = false;
    var colorsFetching = null;
    function ensureColors() {
        if (colorsMerged || colorsFetching) return colorsFetching;
        colorsFetching = fetch('/api/palette/colors.json')
            .then(function (r) { return r.ok ? r.json() : Promise.reject(); })
            .then(mergeColors, function () { mergeColors([]); });
        return colorsFetching;
    }
    function mergeColors(colors) {
        colorsMerged = true;
        colorsFetching = null;
        for (var i = 0; i < (colors || []).length; i++) {
            var color = colors[i];
            if (!color || !color.value) continue;
            gameColors.push({ value: color.value, label: color.label || color.value });
        }
        fireOnDataReady();
    }
    // A card chip keeps the colours the card carries, and colorless and
    // multicolor whatever it carries, as Magic's menu does.
    function narrowByCardNames(opts, cardColors) {
        if (!cardColors || cardColors.length === 0) return opts;
        return opts.filter(function (o) {
            return o.value === 'colorless' || o.value === 'multicolor' || cardColors.indexOf(o.value) !== -1;
        });
    }

    var colorProvider = {
        name: 'Colors',
        icon: 'palette',
        getCandidates: function (query, ctx) {
            if (!servesMagic()) {
                ensureColors();
                var named = gameColors;
                if (ctx && ctx.cardMeta && ctx.cardMeta.colors) {
                    named = narrowByCardNames(named, ctx.cardMeta.colors);
                }
                return filterEntries(named, query);
            }
            var opts = colorOptions;
            if (ctx && ctx.cardMeta && ctx.cardMeta.colors) {
                opts = narrowByCardColors(opts, ctx.cardMeta.colors);
            }
            return filterEntries(opts, query);
        }
    };

    // Register both c: and ci: with the same candidates
    register({
        prefix: 'c:',
        name: colorProvider.name,
        icon: colorProvider.icon,
        getCandidates: colorProvider.getCandidates
    });
    register({
        prefix: 'ci:',
        name: 'Color Identity',
        icon: colorProvider.icon,
        getCandidates: colorProvider.getCandidates
    });

    // ── Sets provider (s: / e:) ──────────────────────────────────

    var setsCache = null;
    var setsCacheFetching = null;
    function ensureSets() {
        if (setsCache) return Promise.resolve(setsCache);
        if (setsCacheFetching) return setsCacheFetching;
        setsCacheFetching = fetch('/api/palette/sets.json')
            .then(function (r) { return r.ok ? r.json() : Promise.reject(); })
            .catch(offlineSets)
            .then(function (data) {
                setsCache = data || [];
                setsCacheFetching = null;
                fireOnDataReady();
                return setsCache;
            })
            .catch(function () {
                setsCache = [];
                setsCacheFetching = null;
                fireOnDataReady();
                return setsCache;
            });
        return setsCacheFetching;
    }

    // offlineSets is the offline catalog's set list, which it files by code,
    // in the server's order: newest first, then by code.
    function offlineSets() {
        return Promise.resolve(offlineMeta('catalogSets')).then(function (catalog) {
            var sets = Object.keys(catalog || {}).map(function (code) {
                var set = catalog[code];
                return { code: code, name: set.n, keyrune: set.k, released: set.d, mark: set.m };
            });
            sets.sort(function (a, b) {
                var da = a.released || '';
                var db = b.released || '';
                if (da !== db) return da < db ? 1 : -1;
                return a.code < b.code ? -1 : 1;
            });
            return sets;
        });
    }

    var setsProvider = {
        name: 'Sets',
        icon: 'library',
        getCandidates: function (query, ctx) {
            if (!setsCache) {
                ensureSets();
                return [{ value: '', label: 'Loading…', disabled: true }];
            }
            var opts = [];
            for (var i = 0; i < setsCache.length; i++) {
                var s = setsCache[i];
                opts.push({
                    value: s.code,
                    label: s.name,
                    sublabel: s.code + (s.released ? ' \xb7 ' + s.released.substring(0, 4) : ''),
                    keyrune: s.keyrune || '',
                    mark: s.mark || ''
                });
            }
            if (ctx && ctx.cardMeta && ctx.cardMeta.printings) {
                var allowed = {};
                for (var j = 0; j < ctx.cardMeta.printings.length; j++) {
                    allowed[ctx.cardMeta.printings[j]] = true;
                }
                opts = opts.filter(function (o) { return allowed[o.value]; });
            }
            return filterEntries(opts, query);
        }
    };

    register({
        prefix: 's:',
        name: setsProvider.name,
        icon: setsProvider.icon,
        getCandidates: setsProvider.getCandidates
    });
    register({
        prefix: 'e:',
        name: setsProvider.name,
        icon: setsProvider.icon,
        getCandidates: setsProvider.getCandidates
    });
    // in: scopes a search to a set, a product or a subquery; only the set
    // code is a menu's to offer.
    register({
        prefix: 'in:',
        name: setsProvider.name,
        icon: setsProvider.icon,
        getCandidates: function (query, ctx) {
            if (/^[("]/.test(query)) return [];
            return setsProvider.getCandidates(query, ctx);
        }
    });

    // ── Stores provider (store: / seller: / vendor:) ─────────────

    var storesCache = null;
    var storesCacheFetching = null;
    function ensureStores() {
        if (storesCache) return Promise.resolve(storesCache);
        if (storesCacheFetching) return storesCacheFetching;
        storesCacheFetching = fetch('/api/palette/stores.json')
            .then(function (r) { return r.ok ? r.json() : { sellers: [], vendors: [] }; })
            .then(function (data) {
                storesCache = data || { sellers: [], vendors: [] };
                storesCacheFetching = null;
                fireOnDataReady();
                return storesCache;
            })
            .catch(function () {
                storesCache = { sellers: [], vendors: [] };
                storesCacheFetching = null;
                fireOnDataReady();
                return storesCache;
            });
        return storesCacheFetching;
    }

    function storesAsEntries(list) {
        var out = [];
        for (var i = 0; i < list.length; i++) {
            var s = list[i];
            out.push({
                value: s.shorthand,
                label: s.name,
                sublabel: s.shorthand + (s.country ? ' ' + s.country : '')
            });
        }
        return out;
    }

    function makeStoresProvider(side) {
        return {
            name: side === 'sellers' ? 'Sellers' : side === 'vendors' ? 'Vendors' : 'Stores',
            icon: 'store',
            getCandidates: function (query) {
                if (!storesCache) {
                    ensureStores();
                    return [{ value: '', label: 'Loading…', disabled: true }];
                }
                var entries;
                if (side === 'sellers') {
                    entries = storesAsEntries(storesCache.sellers || []);
                } else if (side === 'vendors') {
                    entries = storesAsEntries(storesCache.vendors || []);
                } else {
                    // Combined: dedupe by shorthand
                    var seen = {};
                    var combined = (storesCache.sellers || []).concat(storesCache.vendors || []);
                    entries = [];
                    for (var i = 0; i < combined.length; i++) {
                        var c = combined[i];
                        if (seen[c.shorthand]) continue;
                        seen[c.shorthand] = true;
                        entries.push({
                            value: c.shorthand,
                            label: c.name,
                            sublabel: c.shorthand + (c.country ? ' ' + c.country : '')
                        });
                    }
                }
                return filterEntries(entries, query);
            }
        };
    }

    var combinedStoresProvider = makeStoresProvider('combined');
    register({
        prefix: 'store:',
        name: combinedStoresProvider.name,
        icon: combinedStoresProvider.icon,
        getCandidates: combinedStoresProvider.getCandidates
    });

    var sellersProvider = makeStoresProvider('sellers');
    register({
        prefix: 'seller:',
        name: sellersProvider.name,
        icon: sellersProvider.icon,
        getCandidates: sellersProvider.getCandidates
    });

    var vendorsProvider = makeStoresProvider('vendors');
    register({
        prefix: 'vendor:',
        name: vendorsProvider.name,
        icon: vendorsProvider.icon,
        getCandidates: vendorsProvider.getCandidates
    });

    window.__palette_providers = {
        register: register,
        detectPrefix: detectPrefix,
        getProvider: getProvider,
        filterEntries: filterEntries,
        setOnDataReady: setOnDataReady,
        _all: providers
    };
})();
