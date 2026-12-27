// Offline search query mini-parser and executor.
(function (root) {
    'use strict';

    var FINISH = {
        foil: 'foil', f: 'foil',
        nonfoil: 'nonfoil', nf: 'nonfoil',
        etched: 'etched', e: 'etched'
    };
    // The finish a query's last character asks for, as online
    var SUFFIX_FINISH = {'&': 'nonfoil', '*': 'foil', '~': 'etched', '`': 'foil'};
    // The keys online reads as filters: in: and FilterOperations
    // (searchfilter.go). A word with any other before its colon is a name's.
    var FILTER_KEY = /^(in|format|legal|sm|skip|sort|edition|set|e|s|se|ee|number|cn|cns|cne|date|year|name|namee|r|t|f|c|color|unpack|contents|container|decklist|variable|ci|identity|cond|condr|condb|grader|score|id|is|not|on|price|buy_price|arb_price|rev_price|ratio|store|seller|vendor|region|quantity|qty|v|velocity)$/;
    // INTEGER is what online's strconv.Atoi takes
    var INTEGER = /^[+-]?\d+$/;

    // rarityName spells a rarity as matcher.RarityName does, which is how
    // online compares one: lower case, without spaces ("superrare").
    function rarityName(rarity) {
        return String(rarity || '').trim().toLowerCase().replace(/ /g, '');
    }

    // readRarities reads an r: list as online's fixupRarityNG does: each word
    // as rarityName spells it, and a single letter as every rarity of the
    // catalog's game it begins; one that begins none stays as written.
    function readRarities(val, ladder) {
        var out = [];
        val.split(',').forEach(function (word) {
            var name = rarityName(word);
            var begun = out.length;
            if (name.length === 1) {
                ladder.forEach(function (value) {
                    if (value.charAt(0) === name) out.push(value);
                });
            }
            if (out.length === begun) out.push(name);
        });
        return out;
    }

    // foldSetName spells a set's name to compare it, letters and digits alone.
    function foldSetName(name) {
        return String(name || '').normalize('NFD').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');
    }

    // readSets reads an s: list as online's fixupEditionNG does: each value is
    // a set's code or, quoted when it has spaces or commas, its name. One that
    // is neither stays as written.
    function readSets(val, sets) {
        // The commas with every quote after them closed
        return val.split(/,(?=(?:[^"]*"[^"]*")*[^"]*$)/).map(function (field) {
            var code = field.replace(/^"|"$/g, '').trim().toUpperCase();
            var name = foldSetName(code);
            if (sets[code] || name === '') return code;
            return Object.keys(sets).find(function (key) { return foldSetName(sets[key].n) === name; }) || code;
        });
    }

    // namesNoSet says a filter is a set list with no set of the catalog in it,
    // which online reads as words (setFilterNamesNothing): Yu-Gi-Oh names a
    // card S:P Little Knight.
    function namesNoSet(key, val, sets) {
        return /^(s|e|set|edition)$/.test(key) && Object.keys(sets).length > 0 &&
            !readSets(val, sets).some(function (code) { return sets[code]; });
    }

    // tokenize splits on whitespace honoring double-quoted phrases, the quoted
    // values of a key, key:"A B","C D", and a key:(...) value to its matching
    // paren. Online reads only in:(...) that last way; here any key does, so a
    // pool's filters stay one token.
    function tokenize(str) {
        var tokens = [];
        var re = /"([^"]*)"|(-?[a-zA-Z_]+:\()|(-?[a-zA-Z_]+(?:[<>]=?|[:=])"[^"]+"(?:,"[^"]+")*(?:\*\S+)?|\S+)/g;
        var m;
        while ((m = re.exec(str)) !== null) {
            if (m[1] !== undefined) {
                tokens.push({text: m[1], quoted: true});
            } else if (m[2] !== undefined) {
                var depth = 1, quoted = false, k = re.lastIndex;
                for (; k < str.length && depth > 0; k++) {
                    var ch = str.charAt(k);
                    if (ch === '"') {
                        // After a key a quote opens a value; a bare one only
                        // when its closing quote comes before the next paren
                        var closing = str.indexOf('"', k + 1), paren = str.indexOf(')', k + 1);
                        if (quoted) {
                            quoted = false;
                        } else if (/[:<>=]/.test(str.charAt(k - 1)) || (closing !== -1 && (paren === -1 || closing < paren))) {
                            quoted = true;
                        }
                    } else if (!quoted && ch === '(') {
                        depth++;
                    } else if (!quoted && ch === ')') {
                        depth--;
                    }
                }
                tokens.push({text: str.slice(m.index, k), quoted: false});
                re.lastIndex = k;
            } else {
                tokens.push({text: m[3], quoted: false});
            }
        }
        return tokens;
    }

    var MONTHS = ['january', 'february', 'march', 'april', 'may', 'june', 'july',
        'august', 'september', 'october', 'november', 'december'];

    // extractNumber reads one word as matcher.ExtractNumberAny does: the
    // number it spells, without its # or padding, or '' when it spells none.
    // limit is the bound the number after a dash is held to, as ExtractNumber.
    function extractNumber(word, limit) {
        if (MONTHS.indexOf(word.toLowerCase()) !== -1) return '';
        var field = word.replace(/[()#]/g, '');
        if (field.split('/').length === 2) field = field.split('/')[0].trim();
        if (/(th|st|nd|rd)$/i.test(field)) return '';
        var num = field.replace(/^0+/, '');
        function under(text) {
            return INTEGER.test(text) && (limit === undefined || parseInt(text, 10) < limit);
        }
        if (under(num)) return num;
        if (num.length < 2) return '';
        if (!/\d$/.test(num) && under(num.replace(/\D.*$/, ''))) return num.toLowerCase();
        if (!/^\d/.test(num) && num.charAt(0) !== 'M' && under(num.slice(1).replace(/^0+/, ''))) return num.toLowerCase();
        var parts = field.split('-');
        if (parts.length === 2 && extractNumber(parts[1], 1993) !== '') {
            return parts[0] + '-' + parts[1].replace(/^0+/, '');
        }
        return '';
    }

    // A code ending in "a" does not count, as online's namesASetCode: 30A is
    // both a set and the shape of a collector number with a letter suffix.
    function namesASetCode(word, sets) {
        return !/a$/i.test(word) && !!sets[word.toUpperCase()];
    }

    // typesSetTotal: a number written with its set total, "222/236", with a
    // digit somewhere so that a name with a slash in it stays a name.
    function typesSetTotal(word) {
        var parts = word.split('/');
        return parts.length === 2 && parts[0] !== '' && parts[1] !== '' && /\d/.test(word);
    }

    // writtenAsNumber: digits, after a # if any, then at most a few marks or
    // letters, "123", "#17a", "107★". An id that starts with a digit is not one.
    function writtenAsNumber(word) {
        var bare = word.replace(/^#/, '');
        var rest = bare.replace(/^\d+/, '');
        return rest.length < bare.length && !/\d/.test(rest) && Array.from(rest).length <= 3;
    }

    // wordNumber is the number filter a word asks for, as online's
    // numberValue: a plain number loosely, one saying more than that exactly
    // as typed, or null for a word that is no number. The catalog carries no
    // set total, so one is read as the number it comes with.
    function wordNumber(word, sets) {
        if (typesSetTotal(word) && !namesASetCode(word, sets)) {
            return readNumber(extractNumber(word) || word.split('/')[0].replace(/^#/, '').toLowerCase(), false);
        }
        var number = extractNumber(word);
        if (number === '' || namesASetCode(word, sets)) return null;
        return /\D/.test(number) ? readNumber(word, true) : readNumber(number, false);
    }

    // setsNamed is the sets a query with no results could have meant, as
    // online's setCodeMatches: an exact code or name alone, else every set
    // whose name carries the query.
    function setsNamed(query, sets) {
        var needle = query.replace(/[ \-_']/g, '').toLowerCase();
        if (needle.length < 3) return [];
        var contains = [];
        var codes = Object.keys(sets).sort();
        for (var i = 0; i < codes.length; i++) {
            var name = String(sets[codes[i]].n || '').replace(/[ \-_']/g, '').toLowerCase();
            if (codes[i].toLowerCase() === needle || name === needle) return [codes[i]];
            if (name.indexOf(needle) !== -1) contains.push(codes[i]);
        }
        return contains;
    }

    // readShortcut reads the free words of a query the way online's
    // parseSearchOptionsDepth does: "neo 234", "234 neo" and "plst c16-177"
    // are a set and a number, "info-en067" a number as Yu-Gi-Oh prints it,
    // "222/236" a number with its set total, and "123" or "17a" a number alone.
    // A number after a name is left in the name, for execute to take if the
    // whole name finds nothing.
    function readShortcut(out, words, sets) {
        var last = words[words.length - 1];
        var filter;
        if (words.length === 1 && !out.set.length) {
            var printed = /^([^-]+)-([A-Za-z]{0,2})(\d+)$/.exec(last);
            if (printed && sets[printed[1].toUpperCase()]) {
                filter = readNumber(printed[3].replace(/^0+/, ''), false);
                filter.values.push(last.toLowerCase());
                out.set = [printed[1].toUpperCase()];
                out.printed = last.toLowerCase();
                out.number.push(filter);
                out.names = [];
                return;
            }
        }
        // "66 spm" is "spm 66" the other way round, unless 66 is a set too.
        var code = words[0], number = last;
        if (words.length === 2 && !sets[code.toUpperCase()]) {
            code = last;
            number = words[0];
        }
        if (words.length === 2 && !out.set.length && sets[code.toUpperCase()]) {
            filter = wordNumber(number, sets);
            if (filter) {
                out.set = [code.toUpperCase()];
                out.number.push(filter);
                out.names = [];
                return;
            }
        }
        if (words.length === 1 && writtenAsNumber(last)) {
            filter = wordNumber(last, sets);
            if (filter) {
                out.bareNumber = last;
                out.number.push(filter);
                out.names = [];
                return;
            }
        }
        if (typesSetTotal(last) && !namesASetCode(last, sets)) {
            out.number.push(wordNumber(last, sets));
            out.names.pop();
            return;
        }
        if (words.length > 1 && writtenAsNumber(last)) {
            out.trailingNumber = wordNumber(last, sets);
        }
    }

    // stillTyping says a query's last filter can't be read yet: s:ne is on its
    // way to s:neo, and f:fo to f:foil, and neither means what it says.
    function stillTyping(key, val, known, ladder, sets) {
        var list = val.split(',');
        switch (key) {
        case 's':
        case 'e':
        case 'set':
        case 'edition':
            return !readSets(val, sets).every(function (code) { return sets[code]; });
        case 'cn':
        case 'cns':
        case 'number':
            return /(^|[:,])$/.test(val);
        case 'f':
            return readFinishes(val, known) === null;
        case 'r':
            return !list.every(function (word) {
                var name = rarityName(word);
                if (name === '') return false;
                if (!ladder.length || name.length === 1) return true;
                return ladder.indexOf(name) !== -1;
            });
        }
        return false;
    }

    // parse reads a query. finishes is the catalog's finish list: a game's own
    // finish, or a short form of one, is taken where the catalog names it,
    // spelled the way it is stored. A card lists the short forms that reach
    // it, so one is matched as itself. rarities is the catalog's rarity list,
    // which a single r: letter is read against. sets is the catalog's set
    // dictionary, which tells a set code from the first word of a name.
    // options.draft reads a query still being typed: a last filter not finished
    // is left out, nothing is said about what offline can't answer, and a last
    // word that narrows to nothing can be dropped by the search (heldWord,
    // heldNumber), since the next letter may be what it needs.
    function parse(str, finishes, rarities, sets, options) {
        sets = sets || {};
        var draft = !!(options && options.draft);
        var ladder = (rarities || []).map(function (rarity) { return rarity && rarity.value; }).filter(Boolean);
        var known = {};
        (finishes || []).forEach(function (finish) {
            if (!finish || !finish.value) return;
            known[finish.value] = true;
            (finish.aliases || []).forEach(function (alias) { known[alias] = true; });
        });
        var out = {names: [], set: [], number: [], finish: [], rarity: [], not: {set: [], finish: [], rarity: []}, unsupported: []};
        var query = String(str || '').trim();
        // A last character asks for a finish, as it does online
        var suffix = query.charAt(query.length - 1);
        if (SUFFIX_FINISH[suffix]) {
            query = query.replace(/[&*~`]+$/, '');
            out.finish.push([SUFFIX_FINISH[suffix]]);
            // The alternate foils are promo types the catalog does not list
            if (suffix === '`') out.unsupported.push(suffix);
        }
        if (query.indexOf('|') !== -1) query = expandBotSyntax(query);
        var tokens = tokenize(query);
        var words = [];
        var quoted = false;
        var lastTokenNumbers = 0;
        var endsInWord = false;
        for (var i = 0; i < tokens.length; i++) {
            var tok = tokens[i];
            if (i === tokens.length - 1) lastTokenNumbers = out.number.length;
            if (tok.quoted) {
                if (tok.text.trim() !== '') {
                    quoted = true;
                    out.names.push(tok.text);
                }
                continue;
            }
            // Split where online does: at the first operator, with the = after
            // a < or > part of it
            var split = /^(-?)([^:<>=]*)([<>]=?|[:=]|$)/.exec(tok.text);
            // A leading - negates the filter, as it does online
            var negate = split[1] !== '';
            var key = split[2].toLowerCase();
            var op = split[3];
            var val = tok.text.slice(split[0].length);
            // readSets splits a set list by its quotes
            if (!/^(s|e|set|edition)$/.test(key)) val = val.replace(/^"|"$/g, '');
            var isFilter = op !== '' && FILTER_KEY.test(key);
            if (isFilter && draft && i === tokens.length - 1 && (val === '' || stillTyping(key, val, known, ladder, sets))) continue;
            if (!isFilter || val === '' || (!negate && namesNoSet(key, val, sets))) {
                words.push(tok.text);
                out.names.push(tok.text);
                endsInWord = i === tokens.length - 1;
                continue;
            }
            // Online reads = as : on the keys it compares (FilterOperations)
            if (op === '=' && /^(cn|number|r)$/.test(key)) op = ':';
            if (op !== ':') {
                if (key === 'cn' || key === 'number') {
                    out.number.push(readNumber(val, false, op, negate));
                } else {
                    out.unsupported.push(tok.text);
                }
                continue;
            }
            switch (key) {
            case 's':
            case 'e':
            case 'set':
            case 'edition':
                // A comma list names any of its sets, as it does online
                var codes = readSets(val, sets).filter(Boolean);
                if (negate) {
                    out.not.set = out.not.set.concat(codes);
                } else {
                    out.set = codes;
                }
                break;
            case 'cn':
            case 'cns':
            case 'number':
                out.number.push(readNumber(val, key === 'cns', ':', negate));
                break;
            case 'f':
                var slugs = readFinishes(val, known);
                if (!slugs) {
                    out.unsupported.push(tok.text);
                } else if (negate) {
                    out.not.finish = out.not.finish.concat(slugs);
                } else {
                    // Each f: must hold, as online files one filter per token
                    out.finish.push(slugs);
                }
                break;
            case 'r':
                var named = readRarities(val, ladder);
                if (negate) {
                    out.not.rarity = out.not.rarity.concat(named);
                } else {
                    out.rarity = named;
                }
                break;
            default:
                out.unsupported.push(tok.text);
            }
        }
        // Only the last thing typed can be a number still being typed
        var held = out.number.length > lastTokenNumbers ? out.number[out.number.length - 1] : null;
        var taken = out.number.length;
        if (!quoted && words.length) readShortcut(out, words, sets);
        if (endsInWord && out.number.length > taken) held = out.number[taken];
        if (out.names.length) out.setsNamed = setsNamed(out.names.join(' '), sets);
        if (draft) {
            out.unsupported = [];
            var lastTok = tokens[tokens.length - 1];
            if (out.names.length > 1 && lastTok && !lastTok.quoted && lastTok.text === out.names[out.names.length - 1]) {
                out.heldWord = true;
                if (!out.setsNamed.length) out.setsNamed = setsNamed(out.names.slice(0, -1).join(' '), sets);
            }
            if (held) out.heldNumber = held;
            // A set's code and a dash, on the way to a number as Yu-Gi-Oh prints it
            var printing = /^([^-]+)-[A-Za-z]{0,2}$/.exec(words.length === 1 ? words[0] : '');
            if (printing && !out.set.length && sets[printing[1].toUpperCase()]) {
                out.set = [printing[1].toUpperCase()];
                out.names = [];
            }
        }
        return out;
    }

    // expandBotSyntax spells name|set|number|finish|condition with the filters
    // it stands for, as online reads the Pricefall bot's notation.
    function expandBotSyntax(query) {
        var fields = query.split('|');
        var expanded = fields[0].trim();
        ['s:', 'cn:', 'f:', 'cond:'].forEach(function (key, i) {
            var field = (fields[i + 1] || '').trim();
            if (field !== '') expanded += ' ' + key + field;
        });
        return expanded;
    }

    // readFinishes reads f:'s comma list, each value spelled the way the
    // catalog stores it, or null when offline cannot answer one of them.
    function readFinishes(val, known) {
        var values = val.split(',').filter(Boolean);
        if (values.length === 0) return null;
        var out = [];
        for (var i = 0; i < values.length; i++) {
            var lower = values[i].toLowerCase();
            var slug = lower.replace(/[^a-z0-9]/g, '');
            if (FINISH[lower]) {
                out.push(FINISH[lower]);
            } else if (known[slug]) {
                out.push(slug);
            } else {
                return null;
            }
        }
        return out;
    }

    // readNumber reads cn:, cns: and number: as online does: a set list
    // before a colon scopes the number to those sets, two plain numbers
    // around a dash in ascending order are a range, a >, >=, < or <= compares
    // against the first number given, and anything else is a comma list of numbers.
    function readNumber(val, strict, op, negate) {
        var filter = {sets: [], strict: strict, values: [], range: null, compare: null, bound: 0, negate: !!negate};
        var code = val;
        if (code.indexOf(':') !== -1) {
            var parts = code.split(':');
            filter.sets = parts[0].split(',').map(function (set) { return set.replace(/^"|"$/g, '').toUpperCase(); });
            code = parts[1];
        }
        var ends = code.split('-');
        if (ends.length > 1 && INTEGER.test(ends[0]) && INTEGER.test(ends[1]) && parseInt(ends[0], 10) < parseInt(ends[1], 10)) {
            filter.range = [parseInt(ends[0], 10), parseInt(ends[1], 10)];
        } else if (op && op !== ':') {
            filter.compare = op;
            filter.bound = numberValue(code.toLowerCase().split(',')[0]);
        } else {
            filter.values = code.toLowerCase().split(',');
        }
        return filter;
    }

    // numberValue reads a number as online's cardFilterNumberCompare does:
    // whole, else its first run of digits, and one with no digits sorts past
    // every range.
    function numberValue(num) {
        if (INTEGER.test(num)) return parseInt(num, 10);
        var digits = (/\d+/.exec(num) || [''])[0].replace(/^0+/, '');
        return digits === '' ? Infinity : parseInt(digits, 10);
    }

    // numberMatches answers one number filter as online does. A card outside
    // its sets passes untouched, and a range reads the plain number the
    // catalog carries. A strict number compares the printed one; a loose one
    // takes either, since offline cannot reduce a typed number the way the
    // game would.
    function numberMatches(card, filter) {
        if (filter.sets.length && filter.sets.indexOf(card.set) === -1) return true;
        var printed = (card.num || '').toLowerCase();
        var plain = typeof card.pn === 'string' ? card.pn.toLowerCase() : printed;
        if (filter.range) {
            var value = numberValue(plain);
            var within = filter.range[0] <= value && value <= filter.range[1];
            return filter.negate ? !within : within;
        }
        var matched;
        switch (filter.compare) {
        case '>': matched = numberValue(plain) > filter.bound; break;
        case '>=': matched = numberValue(plain) >= filter.bound; break;
        case '<': matched = numberValue(plain) < filter.bound; break;
        case '<=': matched = numberValue(plain) <= filter.bound; break;
        default:
            matched = filter.values.indexOf(printed) !== -1 || (!filter.strict && filter.values.indexOf(plain) !== -1);
        }
        return filter.negate ? !matched : matched;
    }

    // hasFinish answers the three names every game shares off the card's
    // flags, and any other off the names the catalog lists on it.
    function hasFinish(card, finish) {
        switch (finish) {
        case 'foil': return !!card.f && !card.e;
        case 'etched': return !!card.e;
        case 'nonfoil': return !card.f && !card.e;
        }
        return (card.fin || []).indexOf(finish) !== -1;
    }

    // Mirrors MaxSearchTotalResults.
    var MAX_TOTAL = 10000;
    // Store prices kept decoded, most recently used last. A page of 100 rows can
    // need over 500,000, and this many cost roughly 100 MB. Counted rather than
    // sets, as one set can hold a hundred times what another does.
    var CACHE_ENTRIES = 1000000;

    var payloadCache = new Map();
    var payloadCacheEntries = 0;
    // Sets that could not be opened, so a search stops offering their cards.
    var unreadableSets = new Set();

    // The sync the cached payloads were read under.
    var payloadCacheSync;

    function resetCaches() {
        payloadCache = new Map();
        payloadCacheEntries = 0;
        unreadableSets = new Set();
    }

    // payloadEntries counts the store prices a set holds.
    function payloadEntries(payload) {
        var entries = 0;
        [payload.retail, payload.buylist].forEach(function (section) {
            for (var id in section) entries += Object.keys(section[id]).length;
        });
        return entries;
    }

    // dropStalePayloads forgets the cached sets once a sync has finished, here
    // or in another tab: the sync rewrites them in the database, out of this
    // cache's sight.
    function dropStalePayloads(sync) {
        if (sync !== payloadCacheSync) {
            payloadCacheSync = sync;
            resetCaches();
        }
    }

    function usePayload(code) {
        var hit = payloadCache.get(code);
        payloadCache.delete(code);
        payloadCache.set(code, hit);
        return hit.payload;
    }

    // cachedPayload is an LRU over decoded set payloads. It rejects for a set
    // that has gone from the database as well as one that won't decode.
    async function cachedPayload(code, env) {
        if (payloadCache.has(code)) return usePayload(code);
        // A load the cache was reset under may hold what the sync replaced, so
        // it answers its own search and is not kept.
        var cache = payloadCache;
        var payload = await env.loadSetPayload(code);
        if (!payload) throw new Error('no stored set ' + code);
        if (cache !== payloadCache) return payload;
        // Another search loaded this set in the meantime
        if (payloadCache.has(code)) return usePayload(code);
        var entries = payloadEntries(payload);
        payloadCache.set(code, {payload: payload, entries: entries});
        payloadCacheEntries += entries;
        while (payloadCacheEntries > CACHE_ENTRIES && payloadCache.size > 1) {
            var oldest = payloadCache.keys().next().value;
            payloadCacheEntries -= payloadCache.get(oldest).entries;
            payloadCache.delete(oldest);
        }
        return payload;
    }

    // candidateUUIDs unions the exact-key hit with a scan of the names that
    // carry the query: as words of their own with whole, anywhere without.
    async function candidateUUIDs(parsed, env, out, whole) {
        var needle = env.normName(parsed.names.join(' '));
        if (needle === '') {
            return [];
        }
        var uuids = [];
        var seen = {};
        function push(id) {
            if (seen[id]) return;
            if (uuids.length >= MAX_TOTAL) {
                out.truncated = true;
                return;
            }
            seen[id] = true;
            uuids.push(id);
        }
        var exact = await env.lookupName(needle);
        if (whole && !exact.length) return [];
        exact.forEach(push);
        // Skip substring scan for short needles to avoid a full-index walk.
        if (needle.length >= 3) {
            var list = await env.allNames();
            for (var i = 0; i < list.length && uuids.length < MAX_TOTAL; i++) {
                var carries = whole ? (' ' + list[i].key + ' ').indexOf(' ' + needle + ' ') : list[i].key.indexOf(needle);
                if (list[i].key !== needle && carries !== -1) {
                    list[i].uuids.forEach(push);
                }
            }
        }
        return uuids;
    }

    function matchesFilters(card, parsed) {
        if (parsed.sealed != null && !!card.s !== parsed.sealed) return false;
        if (parsed.set.length && parsed.set.indexOf(card.set) === -1) return false;
        if (!parsed.number.every(function (filter) { return numberMatches(card, filter); })) return false;
        if (parsed.not.set.indexOf(card.set) !== -1) return false;
        var rarity = rarityName(card.r);
        if (parsed.not.rarity.indexOf(rarity) !== -1) return false;
        if (parsed.not.finish.some(function (finish) { return hasFinish(card, finish); })) return false;
        if (parsed.rarity.length && parsed.rarity.indexOf(rarity) === -1) return false;
        if (!parsed.finish.every(function (slugs) {
            return slugs.some(function (finish) { return hasFinish(card, finish); });
        })) return false;
        return true;
    }

    // cardsByName reads a query that is a card's whole name as online does:
    // "mew" is not Mewtwo, unless the filters leave nothing else.
    async function cardsByName(parsed, env, out) {
        var probe = {};
        var cards = await cardsNamed(parsed, env, probe, true);
        if (!cards.length) return cardsNamed(parsed, env, out, false);
        if (probe.truncated) out.truncated = true;
        return cards;
    }

    async function cardsNamed(parsed, env, out, whole) {
        var cards = [];
        var uuids = await candidateUUIDs(parsed, env, out, whole);
        for (var i = 0; i < uuids.length; i++) {
            var card = await env.getCard(uuids[i]);
            if (card && matchesFilters(card, parsed)) {
                cards.push(card);
            }
        }
        return cards;
    }

    async function cardsBySet(parsed, env, stored) {
        var cards = [];
        var seen = {};
        for (var n = 0; n < parsed.set.length; n++) {
            var setCode = parsed.set[n];
            if (!stored.has(setCode)) continue;
            var payload;
            try {
                payload = await cachedPayload(setCode, env);
            } catch (err) {
                unreadableSets.add(setCode);
                stored.delete(setCode);
                continue;
            }
            var sections = [payload.retail, payload.buylist];
            for (var s = 0; s < sections.length; s++) {
                for (var id in sections[s]) {
                    if (seen[id]) continue;
                    seen[id] = true;
                    var c = await env.getCard(id);
                    if (c && matchesFilters(c, parsed)) {
                        cards.push(c);
                    }
                }
            }
        }
        return cards;
    }

    // The cards by the number they print and the plain one they reduce to, each
    // list in catalog order, for one list of cards.
    var numberIndexes = new WeakMap();

    function numberIndex(list) {
        var index = numberIndexes.get(list);
        if (index) return index;
        index = new Map();
        function file(key, card) {
            var bucket = index.get(key);
            if (bucket) bucket.push(card);
            else index.set(key, [card]);
        }
        list.forEach(function (card) {
            var printed = (card.num || '').toLowerCase();
            file(printed, card);
            if (typeof card.pn === 'string' && card.pn.toLowerCase() !== printed) file(card.pn.toLowerCase(), card);
        });
        numberIndexes.set(list, index);
        return index;
    }

    // numberCandidates narrows the catalog to one number when a filter asks for
    // exactly that, so a search needn't walk every card. Filters still decide.
    function numberCandidates(list, parsed) {
        for (var i = 0; i < parsed.number.length; i++) {
            var filter = parsed.number[i];
            if (filter.values.length === 1 && !filter.negate && !filter.sets.length) {
                return numberIndex(list).get(filter.values[0]) || [];
            }
        }
        return list;
    }

    // cardsByNumber walks the catalog for a number no name or set narrows,
    // keeping the sets on this device, so the others don't use up the limit.
    async function cardsByNumber(parsed, env, stored, out) {
        var list = await env.allCards();
        var kept = numberCandidates(list, parsed).filter(function (card) {
            return stored.has(card.set) && matchesFilters(card, parsed);
        });
        if (kept.length > MAX_TOTAL) {
            kept = kept.slice(0, MAX_TOTAL);
            out.truncated = true;
        }
        return kept;
    }

    function withoutNumber(parsed, name) {
        return Object.assign({}, parsed, {names: [name], number: [], bareNumber: ''});
    }

    async function findCards(parsed, env, stored, out) {
        if (parsed.bareNumber && !parsed.set.length) {
            // A card's own name, Yu-Gi-Oh's "7", stays a name, and so does a
            // number no card carries
            var asName = withoutNumber(parsed, parsed.bareNumber);
            if ((await env.lookupName(env.normName(parsed.bareNumber))).length) {
                return cardsByName(asName, env, out);
            }
            var numbered = await cardsByNumber(parsed, env, stored, out);
            return numbered.length ? numbered : cardsByName(asName, env, out);
        }
        if (parsed.names.length > 0) {
            var cards = await cardsByName(parsed, env, out);
            if (!cards.length && parsed.trailingNumber) {
                cards = await cardsByName(Object.assign({}, parsed, {
                    names: parsed.names.slice(0, -1),
                    number: parsed.number.concat([parsed.trailingNumber])
                }), env, out);
            }
            return cards;
        }
        if (parsed.set.length > 0) {
            var inSet = await cardsBySet(parsed, env, stored);
            if (parsed.printed && inSet.some(function (card) { return (card.num || '').toLowerCase() === parsed.printed; })) {
                // A word a card of its set carries is that number exactly
                return inSet.filter(function (card) { return (card.num || '').toLowerCase() === parsed.printed; });
            }
            return inSet;
        }
        return parsed.number.length > 0 && env.allCards ? cardsByNumber(parsed, env, stored, out) : [];
    }

    // toRows keeps the cards of stored sets, grouped by set: the sorts break
    // their ties on this order. A row has no prices until priceRows gives it some.
    function toRows(cards, stored) {
        var bySet = {};
        cards.forEach(function (card) {
            (bySet[card.set] = bySet[card.set] || []).push(card);
        });
        var rows = [];
        Object.keys(bySet).sort().forEach(function (code) {
            if (!stored.has(code)) return;
            bySet[code].forEach(function (card) {
                rows.push({uuid: card.uuid, i: card.i, card: card, retail: null, buylist: null});
            });
        });
        return rows;
    }

    // priceRows opens the sets the rows need, and reports whether it could: a set
    // that won't open changes what the search should have found.
    async function priceRows(rows, env, stale) {
        var bySet = {};
        rows.forEach(function (row) {
            if (!row.retail) (bySet[row.card.set] = bySet[row.card.set] || []).push(row);
        });
        var complete = true;
        var codes = Object.keys(bySet);
        for (var k = 0; k < codes.length; k++) {
            if (stale && stale()) break;
            var pl;
            try {
                pl = await cachedPayload(codes[k], env);
            } catch (err) {
                unreadableSets.add(codes[k]);
                complete = false;
                continue;
            }
            bySet[codes[k]].forEach(function (row) {
                row.retail = (pl.retail && pl.retail[row.uuid]) || {};
                row.buylist = (pl.buylist && pl.buylist[row.uuid]) || {};
            });
        }
        return complete;
    }

    // find answers a query from the catalog and the list of stored sets, opening
    // only what a set search has to. Its rows aren't priced yet.
    async function find(parsed, env) {
        var state = await env.searchState();
        dropStalePayloads(state.syncStamp);
        var stored = new Set(state.stored);
        unreadableSets.forEach(function (code) { stored.delete(code); });
        var out = {results: [], page: [], truncated: false, unsupported: parsed.unsupported,
            needle: env.normName(parsed.names.join(' '))};

        out.results = toRows(await findCards(parsed, env, stored, out), stored);

        // A last word that finds nothing may just be unfinished.
        if (!out.results.length && parsed.heldWord) {
            var shorter = Object.assign({}, parsed, {names: parsed.names.slice(0, -1), trailingNumber: null});
            out.results = toRows(await findCards(shorter, env, stored, out), stored);
        }
        if (!out.results.length && parsed.heldNumber && (parsed.names.length || parsed.set.length)) {
            var unnumbered = Object.assign({}, parsed, {
                number: parsed.number.filter(function (filter) { return filter !== parsed.heldNumber; })
            });
            out.results = toRows(await findCards(unnumbered, env, stored, out), stored);
        }

        // A query no name answers may name a set. One the query already
        // narrowed to is not up for reinterpretation.
        if (!out.results.length && !parsed.set.length && (parsed.setsNamed || []).length) {
            out.results = toRows(await cardsBySet(Object.assign({}, parsed, {set: parsed.setsNamed}), env, stored), stored);
        }
        return out;
    }

    // bestMatchFirst moves the names closest to what was typed to the top: the
    // whole name, its start, the start of a word, then the rest. Each group keeps
    // the order it had.
    function bestMatchFirst(results, needle, env) {
        if (!needle) return;
        var tiers = new Map();
        function tier(name) {
            if (tiers.has(name)) return tiers.get(name);
            var key = env.normName(name);
            var rank = 3;
            if (key === needle) rank = 0;
            else if (key.indexOf(needle) === 0) rank = 1;
            else if (key.indexOf(' ' + needle) !== -1) rank = 2;
            tiers.set(name, rank);
            return rank;
        }
        results.sort(function (a, b) { return tier(a.card.n) - tier(b.card.n); });
    }

    // showPage orders an answer and prices what view asks: size rows, or every
    // row if allPrices says a sort needs them. False means a set wouldn't open,
    // and the query has to be asked again. view.stale ends the pricing early for
    // an answer nobody is waiting for any more, leaving rows unpriced.
    async function showPage(out, env, view) {
        if (view.allPrices && view.allPrices() && !(await priceRows(out.results, env, view.stale))) return false;
        if (view.order) view.order(out.results);
        if (view.bestMatch) bestMatchFirst(out.results, out.needle, env);
        out.page = view.size === undefined ? out.results : out.results.slice(0, view.size);
        return priceRows(out.page, env, view.stale);
    }

    // answerable says a query is worth asking while it is typed: a name needs the
    // three letters the name scan reads, and without a name a set or a number will do.
    function answerable(parsed, env) {
        var needle = env.normName(parsed.names.join(' '));
        if (needle !== '') return needle.length >= 3;
        return parsed.set.length > 0 || parsed.number.length > 0;
    }

    // execute answers a query. Without a view every row is priced.
    async function execute(parsed, env, view) {
        for (;;) {
            var out = await find(parsed, env);
            var known = unreadableSets.size;
            if (await showPage(out, env, view || {})) return out;
            // Each round must rule out another set, or asking again won't help
            if (unreadableSets.size === known) throw new Error('offline sets keep failing to open');
        }
    }

    // The stores the price sorts read, online's defaultSellerPriorityOpt and
    // defaultVendorPriorityOpt (search.go).
    var RETAIL_STORES = ['TCGMarket', 'TCGLow', 'TCGSealed'];
    var BUYLIST_STORES = ['CK', 'SCG', 'SS'];

    // bestPrice is the highest price of a row at the given stores, or 0.
    function bestPrice(section, stores) {
        var best = 0;
        for (var s = 0; s < stores.length; s++) {
            var e = section[stores[s]];
            if (!e) continue;
            var vals = [e.regular, e.foil, e.etched, e.sealed];
            for (var i = 0; i < vals.length; i++) {
                if (vals[i] > 0 && (best === 0 || vals[i] > best)) {
                    best = vals[i];
                }
            }
        }
        return best;
    }

    function numCompare(a, b) {
        var na = parseInt(a, 10);
        var nb = parseInt(b, 10);
        if (!isNaN(na) && !isNaN(nb) && na !== nb) return na - nb;
        return a < b ? -1 : a > b ? 1 : 0;
    }

    // sortResults orders rows by mode. preferred is the reader's own stores,
    // {seller, vendor}, which the price sorts read beside the usual ones.
    function sortResults(results, mode, reverse, sets, preferred) {
        function date(r) {
            var s = sets[r.card.set];
            return (s && s.d) || '';
        }
        // Newest set first, then collector number
        function chrono(a, b) {
            var da = date(a);
            var db = date(b);
            if (da !== db) return da < db ? 1 : -1;
            return numCompare(a.card.num || '', b.card.num || '');
        }
        var sellers = RETAIL_STORES.concat((preferred && preferred.seller) || []);
        var vendors = BUYLIST_STORES.concat((preferred && preferred.vendor) || []);
        var cmp;
        switch (mode) {
        case 'alpha':
            cmp = function (a, b) {
                var an = a.card.n.toLowerCase();
                var bn = b.card.n.toLowerCase();
                if (an !== bn) return an < bn ? -1 : 1;
                return date(b) < date(a) ? -1 : 1;
            };
            break;
        case 'number':
            cmp = function (a, b) { return numCompare(a.card.num || '', b.card.num || ''); };
            break;
        case 'retail':
            cmp = function (a, b) {
                return bestPrice(b.retail, sellers) - bestPrice(a.retail, sellers) || chrono(a, b);
            };
            break;
        case 'buylist':
            cmp = function (a, b) {
                return bestPrice(b.buylist, vendors) - bestPrice(a.buylist, vendors) ||
                    bestPrice(b.retail, RETAIL_STORES) - bestPrice(a.retail, RETAIL_STORES) || chrono(a, b);
            };
            break;
        default:
            cmp = chrono;
        }
        results.sort(function (a, b) {
            var v = cmp(a, b);
            return reverse ? -v : v;
        });
    }

    root.OfflineQuery = {
        parse: parse,
        execute: execute,
        showPage: showPage,
        answerable: answerable,
        sortResults: sortResults,
        resetCaches: resetCaches,
    };
})(typeof self !== 'undefined' ? self : globalThis);
