/* Guide Data - Shared Content Registry for the command palette and /guide page. */
window.__BAN_GUIDE = {
    sections: [

        // Overview
        {
            id: 'welcome',
            category: 'Overview',
            title: 'Welcome',
            icon: 'sparkles',
            summary: 'What BAN is and where to find things',
            snippets: [],
            keywords: ['welcome', 'intro', 'overview', 'start', 'getting started', 'about', 'mtgban', 'ban'],
            content: {
                table: [],
                examples: []
            }
        },

        {
            id: 'palette-modes',
            category: 'Overview',
            title: 'The Command Palette at a Glance',
            icon: 'layout-grid',
            summary: 'Six modes for navigating, searching, and acting without leaving the keyboard',
            snippets: ['Ctrl+K', '>', '?', '*', '<', '$', '+'],
            keywords: ['palette', 'modes', 'shortcuts', 'overview', 'pages', 'help', 'saved', 'recent', 'sealed', 'upload', 'tiles'],
            content: {
                table: [
                    { value: '>',  short: 'Pages - navigate to a page or a specific sub-view (Newspaper Archive, Sleepers Hotlist, Global sorted by spread, etc.)' },
                    { value: '?',  short: 'Help & syntax - look up a syntax prefix; Enter copies the snippet, Shift+Enter opens the guide section' },
                    { value: '*',  short: 'Saved - browse and run your saved searches; Shift+Enter restores chips for editing' },
                    { value: '<',  short: 'Recent - recall your recent searches' },
                    { value: '$',  short: 'Sealed - search sealed products; Enter for prices, Shift+Enter for contents, Ctrl+Enter to simulate a pack pull' },
                    { value: '+',  short: 'Upload - submit a Sheets or tracker URL, pick a CSV/XLS file, or push current page results to the Uploader' }
                ],
                examples: [
                    { query: 'Lightning Bolt', desc: 'Just type a card name - Enter to search' },
                    { query: 'Birds of Paradise + Tab + s: + Tab', desc: 'Lock the card as a chip; the set dropdown narrows to its printings', palette: true },
                    { query: '>global + Tab + "Spread" + Enter', desc: 'Open Global sorted by spread, with your filters', palette: true },
                    { query: '? rarity', desc: 'Inline syntax help - Enter copies the snippet', palette: true },
                    { query: '$Modern Horizons 3 Bundle + Shift+Enter', desc: 'Jump straight to the contents of a sealed product', palette: true },
                    { query: '+https://docs.google.com/spreadsheets/d/...', desc: 'Submit a Google Sheets collection to the Uploader', palette: true }
                ]
            }
        },
        // Tutorials
        {
            id: 'tutorial-sell',
            category: 'Tutorials',
            title: 'Sell a Collection',
            icon: 'package-check',
            summary: 'From a list of cards to one order per store, each card at its best offer',
            snippets: [],
            keywords: ['tutorial', 'how to', 'beginner', 'sell', 'collection', 'buylist', 'upload', 'optimizer', 'best offer', 'cash'],
            content: {
                table: [],
                examples: []
            }
        },

        {
            id: 'tutorial-flip',
            category: 'Tutorials',
            title: 'Find Cards to Flip',
            icon: 'repeat',
            summary: 'Cards to buy at one store and sell for more at another',
            snippets: [],
            keywords: ['tutorial', 'how to', 'beginner', 'flip', 'global', 'sleepers', 'mismatch', 'profit', 'spread', 'resell'],
            content: {
                table: [],
                examples: [
                    { query: 'rev_price>=TCGMarket vendor:CK', desc: 'Cards Card Kingdom buys for TCG Market or more' }
                ]
            }
        },

        {
            id: 'tutorial-spikes',
            category: 'Tutorials',
            title: 'Spot Price Spikes',
            icon: 'activity',
            summary: 'Notice a card moving early, and tell a real move from noise',
            snippets: [],
            keywords: ['tutorial', 'how to', 'beginner', 'spike', 'trend', 'movers', 'newspaper', 'screener', 'velocity', 'chart'],
            content: {
                table: [],
                examples: [
                    { query: 'on:newspaper price>5', desc: 'Cards over $5 in the spike reports' }
                ]
            }
        },

        {
            id: 'tutorial-pay',
            category: 'Tutorials',
            title: 'Decide What to Pay',
            icon: 'hand-coins',
            summary: 'The lowest and highest price that make sense for a card',
            snippets: [],
            keywords: ['tutorial', 'how to', 'beginner', 'pay', 'buy price', 'offer', 'appraise', 'value', 'worth', 'trade'],
            content: {
                table: [],
                examples: []
            }
        },

        // Command Palette
        {
            id: 'palette',
            category: 'Command Palette',
            title: 'Getting Started',
            icon: 'terminal',
            summary: 'Open the command palette with Ctrl+K / Cmd+K or / when no input is focused',
            snippets: ['Ctrl+K', 'Cmd+K', '?', '>'],
            keywords: ['palette', 'keyboard', 'shortcut', 'command', 'help', 'search', 'open', 'ctrl k', 'cmd k', 'slash', 'modes', 'chips', 'filter builder'],
            content: {
                table: [],
                examples: [
                    { query: '? rarity', desc: 'Look up rarity syntax' },
                    { query: '>newspaper', desc: 'Jump to Newspaper (Tab for sub-views)' }
                ]
            }
        },

        {
            id: 'filter-builder',
            category: 'Command Palette',
            title: 'Filter Builder',
            icon: 'sliders-horizontal',
            summary: 'Compose search queries with guided, context-aware dropdowns',
            snippets: ['Tab to lock', 's:', 'r:', 'c:', 'f:'],
            keywords: ['filter', 'chip', 'builder', 'tab', 'autocomplete', 'narrow', 'guided', 'compose'],
            content: {
                table: [
                    { value: 's: / e:', short: 'Set / edition codes' },
                    { value: 'r:', short: "Rarity (the game's own, as one word or the letter it begins)" },
                    { value: 'c: / ci:', short: "Color / color identity (the game's colors; in Magic also WUBRG and named groups)" },
                    { value: 'f:', short: 'Finish (foil, nonfoil, etched)' },
                    { value: 't:', short: 'Card type' },
                    { value: 'cond: / condr: / condb:', short: 'Condition filter (NM, SP, MP, HP, PO)' },
                    { value: 'grader: / score:', short: 'Grading company and grade of a slab' },
                    { value: 'is: / not:', short: 'Card properties and tags' },
                    { value: 'store: / seller: / vendor:', short: 'Store shorthand' },
                    { value: 'region:', short: 'us / eu / jp' },
                    { value: 'skip:', short: 'Skip categories (retail, buylist, empty, index)' },
                    { value: 'sort:', short: 'Sort order' },
                    { value: 'sm:', short: 'Search mode' },
                    { value: 'on:', short: 'Special lists (hotlist, newhigh, cksell, ckwait, tcgsyp, newspaper)' }
                ],
                examples: [
                    { query: 'Birds of Paradise + Tab + s:', desc: 'Sets dropdown narrows to BoP printings' },
                    { query: 'r:mythic + Tab + r: (pick rare)', desc: 'Merges to r:mythic,rare' },
                    { query: 's:MKM + Tab + f:foil + Enter', desc: 'All foils in MKM' }
                ]
            }
        },

        {
            id: 'nav-sub-views',
            category: 'Command Palette',
            title: 'Multi-Stage Navigation',
            icon: 'list-tree',
            summary: 'Navigate directly to specific page views without touching the mouse',
            snippets: ['>newspaper', '>global', '>sleepers'],
            keywords: ['navigate', 'sub-view', 'multi-stage', 'newspaper view', 'sleepers mode', 'global sort'],
            content: {
                table: [
                    { value: '>newspaper + Tab', short: 'Shows all Newspaper views' },
                    { value: '>sleepers + Tab', short: 'Shows the 6 analysis modes' },
                    { value: '>global + Tab', short: 'Shows sort options' },
                    { value: 'Enter on parent chip only', short: 'Navigates to base URL' }
                ],
                examples: [
                    { query: '>newspaper + Tab + "Archive"', desc: 'Goes to /newspaper?page=old' },
                    { query: '>global + Tab + "Spread" + Enter', desc: '/global?sort=spread' }
                ]
            }
        },

        {
            id: 'saved-commands',
            category: 'Command Palette',
            title: 'Saved Commands',
            icon: 'bookmark',
            summary: 'Save and reuse your frequent searches, with chip round-trip editing',
            snippets: ['saved:'],
            keywords: ['saved', 'bookmark', 'favorite', 'command', 'recall', 'reuse', 'store', 'manage', 'delete', 'edit'],
            content: {
                table: [
                    { value: 'Save Current Search', short: 'Palette command (appears on search results pages)' },
                    { value: 'Ctrl+S / Cmd+S', short: 'Save the current page search as a command (while palette is open)' },
                    { value: 'saved:', short: 'Browse saved commands in palette' },
                    { value: 'Enter on saved', short: 'Execute immediately' },
                    { value: 'Shift+Enter on saved', short: 'Restore chips for editing' },
                    { value: 'Shift+Delete on saved', short: 'Delete without confirmation' }
                ],
                examples: [
                    { query: 'saved:fetchlands', desc: 'Run the "fetchlands" saved search' },
                    { query: 'saved:', desc: 'Browse all saved commands' }
                ]
            }
        },

        {
            id: 'sealed-mode',
            category: 'Command Palette',
            title: 'Sealed Mode',
            icon: 'package',
            summary: 'Search sealed products and open their contents, prices, or simulated pack pulls.',
            snippets: ['$', '$Booster Box', 'Shift+Enter contents', 'Ctrl+Enter unpack'],
            keywords: ['sealed', 'product', 'booster', 'pack', 'contents', 'unpack', 'pack pull', 'sealed mode', 'box', 'bundle'],
            content: {
                table: [
                    { value: '$',                  short: 'Enter sealed mode (autocomplete switches to sealed products)' },
                    { value: 'Enter',              short: 'Search prices for the highlighted product' },
                    { value: 'Shift+Enter',        short: 'View contents (cards inside)' },
                    { value: 'Ctrl+Enter',         short: 'Pack Pull (simulated open) - hidden when unsupported' },
                    { value: 'Tab',                short: 'Lock product as chip and show the action menu' },
                    { value: 'Enter on no match',  short: 'Falls back to generic sealed search of typed text' }
                ],
                examples: [
                    { query: '$Phyrexia All Will Be One Prerelease Pack',  desc: 'Find a specific product by full-name prefix', palette: true },
                    { query: '$Modern Horizons 3 + arrow + Tab',           desc: 'Browse MH3 products, Tab to lock, then pick an action', palette: true },
                    { query: '$Murders at Karlov Manor Bundle + Shift+Enter', desc: 'Jump straight to the cards inside the bundle', palette: true },
                    { query: '$Phyrexia All Will Be One Prerelease Pack + Ctrl+Enter', desc: 'Simulate opening a prerelease pack', palette: true }
                ]
            }
        },

        {
            id: 'upload-mode',
            category: 'Command Palette',
            title: 'Upload Mode',
            icon: 'upload',
            summary: 'Send URLs, files, or current results to the Uploader without leaving the palette.',
            snippets: ['+', '+https://docs.google.com/...', '+ Browse for file...', '+ Send results'],
            keywords: ['upload', 'uploader', 'url', 'file', 'csv', 'xls', 'xlsx', 'sheets', 'tcgplayer', 'send', 'hashes', 'collection'],
            requiresNav: 'Upload',
            content: {
                table: [
                    { value: '+',                                    short: 'Enter upload mode (when tier permits)' },
                    { value: '+<URL>',                               short: 'Submit a Sheets or tracker URL' },
                    { value: 'Browse for file...',                   short: 'Open native file picker (CSV/XLS/XLSX)' },
                    { value: 'Send N results to Uploader',           short: 'Shown on results pages; posts row hashes to /upload' },
                    { value: 'Cookies (mode, stores, optimizer)',    short: 'Honored from your last /upload session' }
                ],
                examples: [
                    { query: '+https://docs.google.com/spreadsheets/d/...',         desc: 'Submit a Google Sheets collection', palette: true },
                    { query: 'On /search?q=lightning bolt -> + -> Send results',     desc: 'Push current results to Uploader', palette: true },
                    { query: '+ -> Browse for file... -> pick collection.csv',       desc: 'Local file path', palette: true }
                ]
            }
        },

        {
            id: 'palette-walkthroughs',
            category: 'Command Palette',
            title: 'Walkthroughs',
            icon: 'footprints',
            summary: 'Common workflows with exact keystrokes - follow along to get comfortable',
            snippets: [],
            keywords: ['walkthrough', 'tutorial', 'example', 'workflow', 'how to', 'scenario', 'step by step'],
            content: {
                table: [],
                examples: []
            }
        },

        {
            id: 'palette-cheatsheet',
            category: 'Command Palette',
            title: 'Cheatsheet',
            icon: 'keyboard',
            summary: 'All palette keyboard shortcuts, mode prefixes, and filter prefixes at a glance',
            snippets: ['Ctrl+K', '?', '>', 'saved:', 'Tab'],
            keywords: ['cheatsheet', 'reference', 'shortcuts', 'keys', 'prefixes', 'all', 'list'],
            content: {
                table: [
                    { value: 'Ctrl+K / Cmd+K', short: 'Toggle palette from anywhere' },
                    { value: '/', short: 'Open when no input is focused' },
                    { value: 'Escape', short: 'Close palette' },
                    { value: 'Tab (on dropdown result)', short: 'Lock as chip' },
                    { value: 'Tab (on active chip)', short: 'Edit - re-opens dropdown' },
                    { value: '←  /  →', short: 'Navigate between chips' },
                    { value: 'Backspace / Delete', short: 'Remove active chip' },
                    { value: '↑  /  ↓', short: 'Navigate dropdown' },
                    { value: 'Enter', short: 'Execute composed query / navigate / copy snippet' },
                    { value: 'Shift+Enter', short: 'Alt action (see context)' },
                    { value: 'Shift+Delete', short: 'Remove active recent search or saved command' },
                    { value: 'Ctrl+S / Cmd+S', short: 'Save current query as a named command' },
                    { value: '?  (or help: / syntax:)', short: 'Help mode - inline syntax lookup' },
                    { value: '>', short: 'Navigation mode - pages and sub-views' },
                    { value: 'saved:', short: 'Saved mode - browse saved commands' },
                    { value: '$',                        short: 'Sealed mode - product search + actions' },
                    { value: '+',                        short: 'Upload mode - URL / file / page results (when permitted)' },
                    { value: 'Enter on sealed result',   short: 'Search prices' },
                    { value: 'Shift+Enter on sealed',    short: 'View contents (cards inside)' },
                    { value: 'Ctrl+Enter on sealed',     short: 'Pack Pull (when available)' },
                    { value: 'Tab on sealed result',     short: 'Lock as chip; show action menu' },
                    { value: 's:  e:', short: 'Set / edition (accepts list, narrows to card printings)' },
                    { value: 'r:', short: 'Rarity (accepts list, narrows to card rarities)' },
                    { value: 'c:  ci:', short: "Color / color identity (the game's colors; in Magic also WUBRG + named groups)" },
                    { value: 'f:', short: 'Finish (foil / nonfoil / etched)' },
                    { value: 't:', short: 'Card type' },
                    { value: 'cond:  condr:  condb:', short: 'Condition (singleton)' },
                    { value: 'grader:  score:', short: 'Grading company and grade of a slab (accept lists)' },
                    { value: 'is:  not:', short: 'Property tags' },
                    { value: 'store:  seller:  vendor:', short: 'Store shorthand' },
                    { value: 'region:', short: 'us / eu / jp (singleton)' },
                    { value: 'skip:', short: 'Skip categories' },
                    { value: 'sort:', short: 'Sort order (singleton)' },
                    { value: 'sm:', short: 'Search mode (singleton)' },
                    { value: 'on:', short: 'Special lists (hotlist, newhigh, cksell, ckwait, tcgsyp, newspaper)' }
                ],
                examples: []
            }
        },

        // Search Syntax
        {
            id: 'basic-syntax',
            category: 'Search Syntax',
            title: 'Basic Syntax',
            icon: 'text-cursor-input',
            summary: 'Card names, Pricefall bot notation, suffix shortcuts (* foil, & nonfoil, ~ etched).',
            snippets: ['name|set|number|finish', 'Sol Ring*', 'Sheoldred (Showcase)', 'r:rare,mythic'],
            keywords: ['basic', 'name', 'pricefall', 'notation', 'suffix', 'foil', 'nonfoil', 'etched', 'altfoil', 'finish', 'comma', 'multiple', 'syntax', 'search'],
            content: {
                table: [
                    { value: '&', short: 'Non-foil only' },
                    { value: '*', short: 'Foil only' },
                    { value: '~', short: 'Etched only' },
                    { value: '`', short: 'Alt-foil (surge, ripple, galaxy, etc.)' }
                ],
                examples: [
                    { query: 'Lightning Bolt|LEA', desc: 'Lightning Bolt from Alpha' },
                    { query: 'Sol Ring*', desc: 'Foil Sol Rings only' },
                    { query: 'Sheoldred (Showcase)', desc: 'Showcase versions of Sheoldred' },
                    { query: 'r:rare,mythic', desc: 'Rare OR mythic cards' }
                ]
            }
        },

        {
            id: 'editions',
            category: 'Search Syntax',
            title: 'Editions & Sets',
            icon: 'library',
            summary: 'Filter by set code (s:MKM), full name (s:"Aether Revolt"), or regexp (se:^MH).',
            snippets: ['s:CODE', 's:"Set Name"', 'se:REGEXP', 'e:CODE'],
            keywords: ['edition', 'set', 'expansion', 'code', 'name', 'scryfall', 'e:', 's:', 'se:', 'regex', 'regexp', 'filter'],
            content: {
                table: [
                    { value: 's:CODE', short: 'Set by code (e.g. s:MKM)' },
                    { value: 's:"Name"', short: 'Set by full name' },
                    { value: 'se:REGEXP', short: 'Set code by regular expression' },
                    { value: 'e:CODE', short: 'Compatibility alias for s:CODE' }
                ],
                examples: [
                    { query: 's:MKM', desc: 'Cards from Murders at Karlov Manor' },
                    { query: 's:"Aether Revolt"', desc: 'Using full set name' },
                    { query: 'se:^MH', desc: 'Sets starting with "MH" (regex)' },
                    { query: 'e:LEA', desc: 'Compatibility syntax for Alpha' }
                ]
            }
        },

        {
            id: 'collector-numbers',
            category: 'Search Syntax',
            title: 'Collector Numbers',
            icon: 'hash',
            summary: 'Filter by number (cn:123), range (cn:1-50), comparison (cn>300, cn<=50), or per-set (cn:MKM:42).',
            snippets: ['cn:123', 'cn:1-50', 'cn>300', 'cn:CODE:42', 'cns:107★', 'cne:REGEXP'],
            keywords: ['collector', 'number', 'cn', 'cns', 'cne', 'range', 'comparison', 'regex', 'regexp', '#', 'card number', 'strict', 'star', 'total', 'set size'],
            content: {
                table: [
                    { value: 'cn:NUMBER', short: 'Exact collector number' },
                    { value: 'cn:N-N', short: 'Range of collector numbers' },
                    { value: 'cn>N / cn>=N', short: 'Above N, or from N up' },
                    { value: 'cn<N / cn<=N', short: 'Below N, or up to N' },
                    { value: 'cn:CODE:N', short: 'Number within a specific set' },
                    { value: 'cn:N/TOTAL', short: 'Number with its printed set size' },
                    { value: 'cns:NUMBER', short: 'Strict match, keeps ★/†/φ' },
                    { value: 'cne:REGEXP', short: 'Collector number by regexp' }
                ],
                examples: [
                    { query: 'cn:123', desc: 'Cards numbered 123' },
                    { query: 'cn:1-50', desc: 'Cards numbered 1–50' },
                    { query: 'cn>300', desc: 'Cards above #300' },
                    { query: 'cn:MKM:42', desc: '#42 from MKM only' },
                    { query: '123 sld', desc: '#123 from SLD, the same as sld 123' },
                    { query: 'cns:107★', desc: 'Only the starred #107' }
                ]
            }
        },

        {
            id: 'finish',
            category: 'Search Syntax',
            title: 'Finish & Foils',
            icon: 'sparkles',
            summary: 'Filter foil treatments: f:foil, f:etched, f:nonfoil, is:altfoil.',
            snippets: ['f:foil', 'f:etched', 'f:nonfoil', 'is:altfoil', 'Lightning Bolt*'],
            keywords: ['finish', 'foil', 'etched', 'nonfoil', 'altfoil', 'surge', 'ripple', 'galaxy', 'treatment', 'f:', 'is:altfoil'],
            content: {
                table: [
                    { value: 'foil / f', short: 'Foil' },
                    { value: 'nonfoil / nf', short: 'Non-foil' },
                    { value: 'etched / e', short: 'Etched foil' },
                    { value: 'is:altfoil', short: 'Any special foil variant (Galaxy, Surge, Ripple, etc.)' },
                    { value: '*', short: 'Foil only (query suffix)' },
                    { value: '&', short: 'Non-foil only (query suffix)' },
                    { value: '~', short: 'Etched only (query suffix)' },
                    { value: '`', short: 'Alt-foil only, e.g. surge/ripple/galaxy (query suffix)' }
                ],
                examples: [
                    { query: 'f:foil', desc: 'Foil versions only' },
                    { query: 'Forest is:altfoil', desc: 'Special-foil Forests (a separate filter, not f:altfoil)' },
                    { query: 'Lightning Bolt*', desc: 'Foil Lightning Bolts' },
                    { query: 'Sol Ring&', desc: 'Non-foil Sol Rings' }
                ]
            }
        },

        {
            id: 'colors',
            category: 'Search Syntax',
            title: 'Colors & Identity',
            icon: 'palette',
            summary: 'Filter by color (c:RG) or identity (ci:esper); supports guild, shard, and college names.',
            snippets: ['c:WUBRG', 'ci:esper', 'c:azorius', 'c:colorless', 'c:multicolor'],
            keywords: ['color', 'colour', 'identity', 'ci', 'c:', 'WUBRG', 'white', 'blue', 'black', 'red', 'green', 'colorless', 'multicolor', 'guild', 'shard', 'wedge', 'college', 'azorius', 'dimir', 'rakdos', 'gruul', 'selesnya', 'orzhov', 'izzet', 'golgari', 'boros', 'simic', 'bant', 'esper', 'grixis', 'jund', 'naya', 'abzan', 'jeskai', 'sultai', 'mardu', 'temur', 'silverquill', 'prismari', 'witherbloom', 'lorehold', 'quandrix', 'chaos', 'aggression', 'altruism', 'growth', 'artifice'],
            content: {
                table: [
                    { value: 'white / w', short: 'White (W)' },
                    { value: 'blue / u', short: 'Blue (U)' },
                    { value: 'black / b', short: 'Black (B)' },
                    { value: 'red / r', short: 'Red (R)' },
                    { value: 'green / g', short: 'Green (G)' },
                    { value: 'colorless / c', short: 'No colors' },
                    { value: 'multicolor / multi / m', short: 'Two or more colors (WUBRG)' },
                    { value: 'azorius', short: 'White-Blue (WU)' },
                    { value: 'dimir', short: 'Blue-Black (UB)' },
                    { value: 'rakdos', short: 'Black-Red (BR)' },
                    { value: 'gruul', short: 'Red-Green (RG)' },
                    { value: 'selesnya', short: 'Green-White (GW)' },
                    { value: 'orzhov', short: 'White-Black (WB)' },
                    { value: 'izzet', short: 'Blue-Red (UR)' },
                    { value: 'golgari', short: 'Black-Green (BG)' },
                    { value: 'boros', short: 'Red-White (RW)' },
                    { value: 'simic', short: 'Green-Blue (GU)' },
                    { value: 'lorehold', short: 'Red-White (RW), Strixhaven' },
                    { value: 'prismari', short: 'Blue-Red (UR), Strixhaven' },
                    { value: 'quandrix', short: 'Green-Blue (GU), Strixhaven' },
                    { value: 'silverquill', short: 'White-Black (WB), Strixhaven' },
                    { value: 'witherbloom', short: 'Black-Green (BG), Strixhaven' },
                    { value: 'bant', short: 'Green-White-Blue (GWU)' },
                    { value: 'esper', short: 'White-Blue-Black (WUB)' },
                    { value: 'grixis', short: 'Blue-Black-Red (UBR)' },
                    { value: 'jund', short: 'Black-Red-Green (BRG)' },
                    { value: 'naya', short: 'Red-Green-White (RGW)' },
                    { value: 'abzan', short: 'White-Black-Green (WBG)' },
                    { value: 'jeskai', short: 'Blue-Red-White (URW)' },
                    { value: 'sultai', short: 'Black-Green-Blue (BGU)' },
                    { value: 'mardu', short: 'Red-White-Black (RWB)' },
                    { value: 'temur', short: 'Green-Blue-Red (GUR)' },
                    { value: 'chaos', short: 'Four-color, no white (UBRG)' },
                    { value: 'aggression', short: 'Four-color, no blue (WBRG)' },
                    { value: 'altruism', short: 'Four-color, no black (WURG)' },
                    { value: 'growth', short: 'Four-color, no red (WUBG)' },
                    { value: 'artifice', short: 'Four-color, no green (WUBR)' }
                ],
                examples: [
                    { query: 'c:rg', desc: 'Red and green cards' },
                    { query: 'ci:esper', desc: 'Esper color identity (WUB)' },
                    { query: 'c:quandrix', desc: 'Green/Blue (Strixhaven college)' },
                    { query: 'c:colorless', desc: 'Colorless cards' }
                ]
            }
        },

        {
            id: 'format',
            category: 'Search Syntax',
            title: 'Format',
            icon: 'gavel',
            summary: 'Filter by format legality (format:standard, format:modern).',
            snippets: ['format:standard', 'format:modern', 'format:commander'],
            keywords: ['format', 'legal', 'legality', 'banned', 'restricted', 'standard', 'pioneer', 'modern', 'legacy', 'vintage', 'pauper', 'commander', 'edh', 'brawl', 'oathbreaker', 'pdh'],
            content: {
                table: [
                    { value: 'standard', short: 'Standard' },
                    { value: 'pioneer', short: 'Pioneer' },
                    { value: 'modern', short: 'Modern' },
                    { value: 'legacy', short: 'Legacy' },
                    { value: 'vintage', short: 'Vintage' },
                    { value: 'pauper', short: 'Pauper' },
                    { value: 'commander', short: 'Commander (alias: edh)' },
                    { value: 'oathbreaker', short: 'Oathbreaker' },
                    { value: 'brawl', short: 'Brawl' },
                    { value: 'standardbrawl', short: 'Standard Brawl' },
                    { value: 'historic', short: 'Historic' },
                    { value: 'timeless', short: 'Timeless' },
                    { value: 'alchemy', short: 'Alchemy' },
                    { value: 'explorer', short: 'Explorer' },
                    { value: 'gladiator', short: 'Gladiator' },
                    { value: 'penny', short: 'Penny Dreadful' },
                    { value: 'duel', short: 'Duel Commander' },
                    { value: 'premodern', short: 'Premodern' },
                    { value: 'oldschool', short: 'Old School' },
                    { value: 'predh', short: 'PreDH' },
                    { value: 'paupercommander', short: 'Pauper Commander (alias: pdh)' },
                    { value: 'future', short: 'Future Standard' }
                ],
                examples: [
                    { query: 'format:standard', desc: 'Cards legal in Standard' },
                    { query: 'format:modern r:mythic', desc: 'Modern-legal mythics' },
                    { query: 'format:commander', desc: 'Commander-legal cards (alias: format:edh)' },
                    { query: 'format:legacy,vintage', desc: 'Legal in Legacy or Vintage' }
                ]
            }
        },
        {
            id: 'rarity',
            category: 'Search Syntax',
            title: 'Rarity',
            icon: 'diamond',
            summary: "Filter by the game's rarities (r:rare, r:r) or compare them by its order (r>rare, r>=rare).",
            snippets: ['r:mythic', 'r:m', 'r:rare', 'r>uncommon', 'r<uncommon'],
            keywords: ['rarity', 'r:', 'mythic', 'rare', 'uncommon', 'common', 'special', 'token', 'oversize', 'shorthand', 'comparison'],
            content: {
                table: [
                    { value: 'mythic / m', short: 'Mythic rarity' },
                    { value: 'rare / r', short: 'Rare rarity' },
                    { value: 'uncommon / u', short: 'Uncommon rarity' },
                    { value: 'common / c', short: 'Common rarity' },
                    { value: 'special / s', short: 'Special rarity' },
                    { value: 'token / t', short: 'Token rarity' },
                    { value: 'oversize / o', short: 'Oversized rarity' }
                ],
                examples: [
                    { query: 'r:mythic', desc: 'Mythic rares only' },
                    { query: 'r:m', desc: 'Same using shorthand' },
                    { query: 'r>uncommon', desc: 'Rarer than uncommon' },
                    { query: 'r>=uncommon', desc: 'Uncommon and rarer' },
                    { query: 'r:rare,mythic s:MKM', desc: 'Rares and mythics from MKM' }
                ]
            }
        },

        {
            id: 'conditions',
            category: 'Search Syntax',
            title: 'Conditions',
            icon: 'shield-check',
            summary: 'Filter by card condition: cond:NM, condr: for retail, condb: for buylist.',
            snippets: ['cond:NM', 'cond:SP', 'condr:MP', 'condb:NM', 'cond>=SP'],
            keywords: ['condition', 'cond', 'NM', 'SP', 'MP', 'HP', 'PO', 'near mint', 'slightly played', 'moderately played', 'heavily played', 'poor', 'retail', 'buylist', 'condr', 'condb'],
            content: {
                table: [
                    { value: 'NM', short: 'Near Mint' },
                    { value: 'SP', short: 'Slightly Played' },
                    { value: 'MP', short: 'Moderately Played' },
                    { value: 'HP', short: 'Heavily Played' },
                    { value: 'PO', short: 'Poor' }
                ],
                examples: [
                    { query: 'cond:NM', desc: 'Near Mint only' },
                    { query: 'condr:SP', desc: 'SP retail prices only' },
                    { query: 'condb:MP', desc: 'MP buylist prices only' },
                    { query: 'cond<SP', desc: 'Worse than SP (MP, HP, PO)' },
                    { query: 'cond>=SP', desc: 'SP or better' }
                ]
            }
        },

        {
            id: 'graded',
            category: 'Search Syntax',
            title: 'Graded Cards',
            icon: 'award',
            summary: 'Filter slabs by grading company (grader:PSA) and grade (score:10, score>=9).',
            snippets: ['grader:PSA', 'grader:PSA,BGS', 'score:10', 'score>=9'],
            keywords: ['graded', 'grader', 'score', 'grade', 'slab', 'PSA', 'BGS', 'Beckett', 'CGC', 'TAG', 'SGC', 'GRAAD', 'AiGrading'],
            content: {
                table: [
                    { value: 'grader:X', short: 'Slabs from grading company X: PSA, BGS, CGC, TAG, SGC, GRAAD or AiGrading' },
                    { value: 'score:N', short: 'Slabs graded N, from 1 to 10 in half steps' },
                    { value: 'score>N / score<N', short: 'Slabs graded above or below N' },
                    { value: 'score>=N / score<=N', short: 'Slabs graded N or above, or N or below' }
                ],
                examples: [
                    { query: 'grader:PSA score:10', desc: 'PSA 10s' },
                    { query: 'grader:BGS,CGC score>=9.5', desc: 'BGS and CGC slabs graded 9.5 or 10' },
                    { query: '-grader:CGC is:graded', desc: 'Slabs from any company but CGC' }
                ]
            }
        },

        {
            id: 'types',
            category: 'Search Syntax',
            title: 'Card & Product Types',
            icon: 'swords',
            summary: 'Filter by type, subtype, or supertype (t:creature, t:goblin, t:booster).',
            snippets: ['t:creature', 't:legendary', 't:goblin', 't:booster', 't:planeswalker'],
            keywords: ['type', 'supertype', 'subtype', 'creature', 'instant', 'sorcery', 'enchantment', 'artifact', 'planeswalker', 'land', 'legendary', 'goblin', 'elf', 'wizard', 'booster', 'box', 'deck', 'sealed', 'product', 'redemption'],
            content: {
                table: [],
                examples: [
                    { query: 't:creature', desc: 'All creatures' },
                    { query: 't:legendary', desc: 'Legendary permanents' },
                    { query: 't:goblin', desc: 'Goblin creatures' },
                    { query: 't:booster s:blb', desc: 'All booster products in BLB' },
                    { query: 't:redemption', desc: 'All MTGO redemption products' }
                ]
            }
        },

        {
            id: 'dates',
            category: 'Search Syntax',
            title: 'Release Dates',
            icon: 'calendar',
            summary: 'Filter by release date (date:2024, date>2023-01-01, year<2004, date:now).',
            snippets: ['date:2024', 'date>2023-01-01', 'year<2004', 'date:now', 'date:MKM'],
            keywords: ['date', 'year', 'release', 'when', 'old', 'new', 'vintage', 'modern', 'today', 'now', 'iso', 'format'],
            content: {
                table: [
                    { value: 'YYYY-MM-DD', short: 'ISO date format' },
                    { value: 'YYYY-MM', short: 'Year and month' },
                    { value: 'YYYY', short: 'Year only' },
                    { value: 'Set code', short: 'Same date as that set' },
                    { value: 'now / today', short: 'Current date' }
                ],
                examples: [
                    { query: 'date:2024', desc: 'Cards released in 2024' },
                    { query: 'date>2023-01-01', desc: 'Released after Jan 1, 2023' },
                    { query: 'date:MKM', desc: 'Same release date as MKM' },
                    { query: 'year<2004', desc: 'Released before 2004' },
                    { query: 'year<=2004', desc: 'Released in 2004 or before' }
                ]
            }
        },

        {
            id: 'properties',
            category: 'Search Syntax',
            title: 'Card Properties',
            icon: 'tag',
            summary: 'Filter by frame, language, or game properties (is:reserved, is:ea, not:foil).',
            snippets: ['is:reserved', 'is:extendedart', 'is:showcase', 'is:borderless', 'not:foil', 'is:ea', 'is:sc'],
            keywords: ['properties', 'is:', 'not:', 'reserved', 'token', 'oversize', 'fullart', 'extendedart', 'extended art', 'showcase', 'reskin', 'borderless', 'gold', 'future', 'altfoil', 'japanese', 'phyrexian', 'wcd', 'commander', 'funny', 'gamechanger', 'graded', 'ea', 'sc', 'bd', 'gc', 'jp', 'jpn', 'ph'],
            content: {
                table: [
                    { value: 'reserved', short: 'On the Reserved List' },
                    { value: 'token', short: 'Token card' },
                    { value: 'oversize / oversized', short: 'Oversized card' },
                    { value: 'funny', short: 'Un-set / funny card' },
                    { value: 'gold', short: 'Gold-bordered card' },
                    { value: 'wcd', short: 'World Championship Deck card' },
                    { value: 'commander', short: 'Commander deck card (from a sealed product)' },
                    { value: 'productless', short: 'Not found in any tracked product' },
                    { value: 'lastsold', short: 'Graded page: a slab of it sold, for tiers with Last Sold' },
                    { value: 'gamechanger / gc', short: 'Game Changer (Commander bracket)' },
                    { value: 'ampersand', short: 'Forgotten Realms ampersand (&) treatment' },
                    { value: 'fullart / fa', short: 'Full-art card' },
                    { value: 'extendedart / ea', short: 'Extended-art frame' },
                    { value: 'showcase / sc / sh', short: 'Showcase frame' },
                    { value: 'borderless / bd / bl', short: 'Borderless frame' },
                    { value: 'reskin', short: 'Reskinned card (has a flavor name)' },
                    { value: 'future', short: 'Future frame' },
                    { value: 'foil', short: 'Foil (includes etched)' },
                    { value: 'nonfoil', short: 'Non-foil' },
                    { value: 'graded', short: 'Search on the Graded page: graded stores only; not:graded leaves them out' },
                    { value: 'altfoil', short: 'Any special foil treatment (see Promos & Variants)' },
                    { value: 'japanese / jpn / jp / ja', short: 'Japanese printing' },
                    { value: 'phyrexian / ph', short: 'Phyrexian printing' }
                ],
                examples: [
                    { query: 'is:reserved', desc: 'Reserved List cards' },
                    { query: 'is:extendedart', desc: 'Extended art versions' },
                    { query: 'is:showcase is:foil', desc: 'Foil showcase cards' },
                    { query: 'not:foil', desc: 'Non-foil only' },
                    { query: 'is:ea r:mythic', desc: 'Extended art mythics' }
                ]
            }
        },

        {
            id: 'promos',
            category: 'Search Syntax',
            title: 'Promos & Variants',
            icon: 'gift',
            summary: 'Filter promos and special foil treatments: is:promo, is:prerelease, is:buyabox, is:surge, is:serialized.',
            snippets: ['is:promo', 'is:prerelease', 'is:buyabox', 'is:serialized', 'is:altfoil', 'is:surge'],
            keywords: ['promo', 'prerelease', 'buyabox', 'buy a box', 'serialized', 'variant', 'retro', 'retroframe', 'stamped', 'convention', 'fnm', 'wpn', 'gameday', 'judge', 'arena', 'release', 'bundle', 'altfoil', 'foil', 'surge', 'galaxy', 'ripple', 'rainbow', 'halo', 'mana', 'neon', 'gilded', 'textured', 'oilslick', 'confetti', 'fracture', 'embossed', 'godzilla', 'dracula', 'concept', 'poster', 'glossy', 'storechampionship', 'draftweekend', 'intropack', 'starterdeck', 'premiereshop', 'mps'],
            content: {
                table: [
                    { value: 'promo', short: 'Any promo (matches every type below)' },
                    { value: 'altfoil', short: 'Any special foil treatment (union of the foil tags)' },
                    { value: 'prerelease / pre' },
                    { value: 'promopack / pp' },
                    { value: 'buyabox / bab / buy-a-box' },
                    { value: 'bundle' },
                    { value: 'release' },
                    { value: 'draftweekend' },
                    { value: 'gameday' },
                    { value: 'fnm' },
                    { value: 'judgegift / judge' },
                    { value: 'arenaleague / arena' },
                    { value: 'playerrewards / rewards / mpr' },
                    { value: 'wizardsplaynetwork / wpn' },
                    { value: 'storechampionship' },
                    { value: 'premiereshop / mps' },
                    { value: 'convention' },
                    { value: 'tourney' },
                    { value: 'intropack' },
                    { value: 'starterdeck' },
                    { value: 'glossy' },
                    { value: 'serialized', note: 'numbered' },
                    { value: 'concept' },
                    { value: 'poster' },
                    { value: 'scroll' },
                    { value: 'schinesealtart', note: 'Simplified Chinese' },
                    { value: 'draculaseries', note: 'Crimson Vow' },
                    { value: 'godzillaseries', note: 'Ikoria' },
                    { value: 'ruderiders' },
                    { value: 'boosterfun / bf / v' },
                    { value: 'retroframe / retro' },
                    { value: 'surgefoil / surge' },
                    { value: 'galaxyfoil / galaxy' },
                    { value: 'ripplefoil / ripple' },
                    { value: 'rainbowfoil / rainbow' },
                    { value: 'raisedfoil / raised' },
                    { value: 'halofoil / halo' },
                    { value: 'manafoil / mana' },
                    { value: 'silverfoil / silver' },
                    { value: 'fracturefoil / fracture' },
                    { value: 'confettifoil / confetti' },
                    { value: 'neonink / neon' },
                    { value: 'gilded' },
                    { value: 'textured' },
                    { value: 'oilslick' },
                    { value: 'invisibleink' },
                    { value: 'doubleexposure' },
                    { value: 'doublerainbow' },
                    { value: 'stepandcompleat' },
                    { value: 'embossed', note: 'Forgotten Realms ampersand' },
                    { value: 'thick / thicc / display' }
                ],
                examples: [
                    { query: 'is:prerelease', desc: 'Prerelease promos' },
                    { query: 'is:buyabox', desc: 'Buy-a-Box promos' },
                    { query: 'is:serialized', desc: 'Serialized numbered cards' },
                    { query: 'is:surge r:mythic', desc: 'Surge Foil mythics' }
                ]
            }
        },

        {
            id: 'lands',
            category: 'Search Syntax',
            title: 'Land & Set Cycles',
            icon: 'mountain',
            summary: 'Filter land cycles (is:fetchland, is:dual) and special sets (is:power9, is:abu4h).',
            snippets: ['is:fetchland', 'is:dual', 'is:shockland', 'is:power9', 'is:abu4h'],
            keywords: ['land', 'cycle', 'fetchland', 'fetch', 'dual', 'shockland', 'shock', 'painland', 'pain', 'checkland', 'check', 'fastland', 'fast', 'filterland', 'surveilland', 'vergeland', 'triome', 'power9', 'p9', 'abu4h', 'alpha', 'beta', 'unlimited'],
            content: {
                table: [
                    { value: 'is:dual', short: 'Original dual lands' },
                    { value: 'is:fetchland', short: 'Fetch lands' },
                    { value: 'is:shockland', short: 'Shock lands' },
                    { value: 'is:painland', short: 'Pain lands' },
                    { value: 'is:checkland', short: 'Check lands' },
                    { value: 'is:fastland', short: 'Fast lands' },
                    { value: 'is:filterland', short: 'Filter lands' },
                    { value: 'is:surveilland', short: 'Surveil lands' },
                    { value: 'is:vergeland', short: 'Verge lands' },
                    { value: 'is:triome', short: 'Triome lands' },
                    { value: 'is:power9 / is:p9', short: 'The Power Nine' },
                    { value: 'is:abu4h', short: 'Alpha/Beta/Unlimited + first 4 expansions' }
                ],
                examples: [
                    { query: 'is:fetchland', desc: 'All fetchlands' },
                    { query: 'is:dual', desc: 'Original dual lands' },
                    { query: 'is:power9', desc: 'The Power Nine cards' },
                    { query: 'is:shockland f:foil', desc: 'Foil shocklands' }
                ]
            }
        },

        {
            id: 'prices',
            category: 'Search Syntax',
            title: 'Price Filters',
            icon: 'dollar-sign',
            summary: 'Filter by price (price>10), buylist (buy_price>5), ratio (ratio>50), or cross-store (price>=TCGLow).',
            snippets: ['price>10', 'price<5', 'buy_price>5', 'ratio>50', 'price>=TCGLow', 'price<TCGLow*0.9', 'arb_price', 'rev_price', 'v>1'],
            keywords: ['price', 'buy_price', 'arb_price', 'rev_price', 'ratio', 'velocity', 'cost', 'value', 'retail', 'buylist', 'TCGLow', 'filter', 'comparison', 'desirability'],
            content: {
                table: [
                    { value: 'price', short: 'Retail price filter' },
                    { value: 'buy_price', short: 'Buylist price filter' },
                    { value: 'arb_price', short: 'Retail results filtered by buylist price' },
                    { value: 'rev_price', short: 'Buylist results filtered by retail price' },
                    { value: 'ratio', short: 'Buylist desirability ratio (0–64)' },
                    { value: 'v, velocity', short: 'Copies sold per day, Newspaper tiers only' }
                ],
                examples: [
                    { query: 'price<10', desc: 'Cards selling under $10 retail' },
                    { query: 'price<=10', desc: 'Cards selling at $10 or less' },
                    { query: 'price>=TCGLow', desc: 'Stores at TCG Low or above, TCG Low included' },
                    { query: 'price<TCGLow*0.9', desc: 'Stores under 90% of TCG Low' },
                    { query: 'buy_price>5', desc: 'Buylists paying over $5' },
                    { query: 'ratio>50', desc: 'High buylist demand cards' },
                    { query: 'v>1', desc: 'Cards selling more than once a day' }
                ]
            }
        },

        {
            id: 'quantities',
            category: 'Search Syntax',
            title: 'Quantity Filters',
            icon: 'layers',
            summary: 'Filter by available quantity (qty>4, qty<2).',
            snippets: ['qty>4', 'qty<2'],
            keywords: ['quantity', 'qty', 'stock', 'copies', 'available', 'playset', 'inventory'],
            content: {
                table: [
                    { value: 'qty>N', short: 'More than N copies in stock' },
                    { value: 'qty<N', short: 'Fewer than N copies in stock' },
                    { value: 'qty>=N / qty<=N', short: 'At least or at most N copies' }
                ],
                examples: [
                    { query: 'qty>3', desc: 'Stores with a playset available' },
                    { query: 'qty<4', desc: 'Low-stock offers only' }
                ]
            }
        },

        {
            id: 'stores',
            category: 'Search Syntax',
            title: 'Stores & Regions',
            icon: 'store',
            summary: 'Filter by store (store:TCG), region (region:eu), or skip categories (skip:index).',
            snippets: ['store:TCG', 'store:only:CK', 'vendor:CK', 'seller:SCG', 'region:eu', 'skip:index', 'skip:retail'],
            keywords: ['store', 'vendor', 'seller', 'region', 'skip', 'only', 'CK', 'TCG', 'SCG', 'MKM', 'us', 'eu', 'jp', 'index', 'retail', 'buylist', 'empty', 'filter'],
            content: {
                table: [
                    { value: 'store:X', short: 'Include results from store X' },
                    { value: 'store:only:X', short: 'Show only results from store X' },
                    { value: 'seller:X', short: 'Retail-only store filter' },
                    { value: 'vendor:X', short: 'Buylist-only store filter' },
                    { value: 'region:us', short: 'US-based stores only' },
                    { value: 'region:eu', short: 'European stores only' },
                    { value: 'region:jp', short: 'Japanese stores only' },
                    { value: 'skip:retail', short: 'Hide all retail prices' },
                    { value: 'skip:buylist', short: 'Hide all buylist prices' },
                    { value: 'skip:index', short: 'Hide index/aggregate prices' },
                    { value: 'skip:empty', short: 'Hide cards with no prices' }
                ],
                examples: [
                    { query: 'store:TCG', desc: 'TCGplayer listings' },
                    { query: 'store:only:CK', desc: 'Card Kingdom results only' },
                    { query: 'vendor:CK', desc: 'Card Kingdom buylist' },
                    { query: 'region:eu', desc: 'European stores only' },
                    { query: 'skip:index', desc: 'Hide index/aggregate prices' }
                ]
            }
        },

        {
            id: 'modes',
            category: 'Search Syntax',
            title: 'Search Modes',
            icon: 'scan-search',
            summary: 'Change matching behavior: sm:exact (default), sm:prefix, sm:any, sm:regexp, sm:scryfall.',
            snippets: ['sm:exact', 'sm:prefix', 'sm:any', 'sm:regexp', 'sm:scryfall'],
            keywords: ['mode', 'sm:', 'exact', 'prefix', 'any', 'regexp', 'regex', 'scryfall', 'match', 'contains', 'starts', 'pattern', 'forward'],
            content: {
                table: [
                    { value: 'exact', short: 'Exact name match (default)' },
                    { value: 'prefix', short: 'Names starting with search term' },
                    { value: 'any', short: 'Names containing search term' },
                    { value: 'regexp', short: 'Regular expression (case sensitive)' },
                    { value: 'scryfall', short: 'Forward query to Scryfall' }
                ],
                examples: [
                    { query: 'Vesuva', desc: 'exact: only "Vesuva", not Vesuvan cards' },
                    { query: 'sm:prefix Dragonlord', desc: 'prefix: cards starting with "Dragonlord"' },
                    { query: 'sm:any Draco', desc: 'any: Draco and all cards containing "draco"' },
                    { query: 'sm:regexp Cluestone$', desc: 'regexp: cards ending in "Cluestone"' },
                    { query: 'sm:scryfall art:loot f:f', desc: 'scryfall: foil cards tagged "loot"' }
                ]
            }
        },

        {
            id: 'sealed-contents',
            category: 'Search Syntax',
            title: 'A Product\'s Contents',
            icon: 'package-open',
            summary: 'Read a sealed product three ways: everything it can hold, only what it guarantees, or only what it draws at random.',
            snippets: ['contents:"Bundle"', 'decklist:"Bundle"', 'variable:"Bundle"'],
            keywords: ['contents', 'decklist', 'variable', 'sealed', 'guaranteed', 'random', 'drop rate', 'avg copies', 'expected', 'pull rate', 'odds', 'probability'],
            content: {
                examples: [
                    { query: 'contents:"Welcome Deck 2024 Black Deck"', desc: 'Everything the deck can hold' },
                    { query: 'decklist:"Welcome Deck 2024 Black Deck"', desc: 'Only its 30 guaranteed spells' },
                    { query: 'variable:"Welcome Deck 2024 Black Deck"', desc: 'Only its random inserts, with Avg Copies shown' }
                ]
            }
        },

        {
            id: 'search-pools',
            category: 'Search Syntax',
            title: 'Search Inside a Pool',
            icon: 'layers',
            summary: 'Run a query only inside another query\'s results, a set\'s printings or a product\'s contents.',
            snippets: ['in:(SUBQUERY)', 'in:CODE', 'in:"Product"', '-in:(SUBQUERY)'],
            keywords: ['in', 'pool', 'subquery', 'scope', 'inside', 'within', 'nested', 'quote', 'quoted', 'quotes'],
            content: {
                table: [
                    { value: 'in:(SUBQUERY)', short: 'The results of SUBQUERY, a query of its own' },
                    { value: 'in:CODE', short: 'The printings of set CODE' },
                    { value: 'in:"Name"', short: 'The contents of a sealed product' },
                    { value: '-in:(SUBQUERY)', short: 'Everything outside the pool' }
                ],
                examples: [
                    { query: 'r:mythic in:"Commander Legends Collector Booster"', desc: 'Mythics the booster can hold' },
                    { query: 's:CMR in:(sm:any dragon)', desc: 'CMR printings of cards with dragon in the name' },
                    { query: 's:NEO -in:(store:CK)', desc: 'NEO cards Card Kingdom neither sells nor buys' },
                    { query: 'contents:"Bundle" -in:(decklist:"Bundle")', desc: 'What a bundle draws at random, the same as variable:' },
                    { query: '"S:P Little Knight"', desc: 'Quotes keep a name whole when it looks like a filter' }
                ]
            }
        },

        {
            id: 'sorting',
            category: 'Search Syntax',
            title: 'Sorting',
            icon: 'arrow-up-down',
            summary: 'Sort results by date (default), price, name, or collector number; -sort: runs the order backwards.',
            snippets: ['sort:chrono', 'sort:retail', 'sort:buylist', 'sort:alpha', 'sort:number', 'sort:hybrid', 'sort:velocity', '-sort:retail'],
            keywords: ['sort', 'order', 'reverse', 'chrono', 'hybrid', 'alpha', 'alphabetical', 'number', 'retail', 'buylist', 'price', 'date', 'print', 'collector'],
            content: {
                table: [
                    { value: 'chrono', short: 'By print date (default)' },
                    { value: 'hybrid', short: 'Alphabetical with sets grouped' },
                    { value: 'alpha', short: 'Alphabetical order' },
                    { value: 'number', short: 'By collector number' },
                    { value: 'retail', short: 'By TCGplayer price' },
                    { value: 'buylist', short: 'By Card Kingdom buylist price' },
                    { value: 'velocity', short: 'By copies sold per day, Newspaper tiers only' }
                ],
                examples: [
                    { query: 'sort:retail', desc: 'Highest TCG price first' },
                    { query: '-sort:retail', desc: 'Cheapest first' },
                    { query: 's:mh3 sort:velocity', desc: 'Fastest-selling cards of a set first' },
                    { query: 'r:mythic sort:retail', desc: 'Most expensive mythics first' },
                    { query: 'is:fetchland sort:buylist', desc: 'Fetchlands by buylist value' }
                ]
            }
        },

        {
            id: 'lists',
            category: 'Search Syntax',
            title: 'Special Lists',
            icon: 'list-checks',
            summary: 'Filter cards on curated lists: on:hotlist, on:newhigh, on:cksell, on:ckwait, on:tcgsyp, on:newspaper, or your own backpacks.',
            snippets: ['on:hotlist', 'on:newhigh', 'on:cksell', 'on:ckwait', 'on:tcgsyp', 'on:newspaper', 'on:mtgstocks', 'on:backpack'],
            keywords: ['list', 'on:', 'backpack', 'hotlist', 'newhigh', 'new high', 'cksell', 'ckwait', 'wait', 'sell now', 'card kingdom', 'tcgsyp', 'syp', 'newspaper', 'mtgstocks', 'stocks', 'spike', 'hot', 'curated', 'special', 'TCGplayer'],
            content: {
                table: [
                    { value: 'hotlist', short: 'Highest buylist prices over 3 months (the 90d high and New high pills)' },
                    { value: 'newhigh', short: 'Card Kingdom just beat every buylist price of the last 3 months (the New high pill)' },
                    { value: 'cksell', short: "Card Kingdom's offer is worth taking: CK is more likely to cut it than raise it" },
                    { value: 'ckwait', short: 'Card Kingdom is likely to pay more soon: its stock just sold, or TCG Market jumped' },
                    { value: 'tcgsyp / syp', short: 'Present on the TCGplayer SYP list' },
                    { value: 'newspaper', short: 'Found in a Newspaper Spike score' },
                    { value: 'mtgstocks', short: 'Tracked by MTGStocks' },
                    { value: 'backpack', short: 'In your backpacks, as last synced; name one to search just it (signed in)' }
                ],
                examples: [
                    { query: 'on:hotlist', desc: 'Cards on the buylist hot list' },
                    { query: 'on:newhigh', desc: 'Cards Card Kingdom just set a new 3-month high on' },
                    { query: 'on:cksell', desc: "Cards where CK's offer is worth taking now (green)" },
                    { query: 'on:ckwait', desc: 'Cards to hold: CK is likely to pay more soon (↑)' },
                    { query: 'on:tcgsyp', desc: 'Cards available on TCGplayer SYP' },
                    { query: 'on:newspaper r:mythic', desc: 'Newspaper spike mythics' },
                    { query: 'on:"Trade binder" f:foil', desc: 'The foils in your backpack named Trade binder' }
                ]
            }
        },

        {
            id: 'names',
            category: 'Search Syntax',
            title: 'Name Filters',
            icon: 'type',
            summary: 'Include or exclude cards by name (name:"X", -name:"Y") or filter by ID.',
            snippets: ['name:"Lightning Bolt"', '-name:"Sol Ring"', 'namee:^The', 'id:12345'],
            keywords: ['name', 'namee', 'id', 'include', 'exclude', 'filter', 'specific', 'regex', 'regexp', 'MTGBAN', 'MTGJSON', 'scryfall', 'TCGplayer', 'product ID'],
            content: {
                table: [
                    { value: 'name:"X"', short: 'Include only cards named X' },
                    { value: '-name:"X"', short: 'Exclude cards named X' },
                    { value: 'namee:REGEXP', short: 'Name filter using regular expression' },
                    { value: 'id:VALUE', short: 'Filter by BAN/MTGJSON/Scryfall/TCG ID' }
                ],
                examples: [
                    { query: 'name:"Lightning Bolt"', desc: 'Exact name match' },
                    { query: '-name:"Sol Ring"', desc: 'Exclude Sol Ring from results' },
                    { query: 'namee:^The', desc: 'Names starting with "The"' },
                    { query: 'id:12345', desc: 'By TCGplayer product ID' }
                ]
            }
        },

        // Tools
        {
            id: 'feature-search',
            category: 'Tools',
            title: 'Search',
            icon: 'search',
            summary: 'Search prices across all stores for singles and sealed; historical charts, condition breakdowns, reprint finder.',
            snippets: [],
            keywords: ['search', 'price', 'retail', 'buylist', 'chart', 'history', 'affiliate', 'store', 'sealed', 'product', 'condition', 'index', 'reprint', 'finder', 'sales', 'recent sales', 'orders', 'phone', 'mobile', 'cards', 'swipe'],
            content: {
                table: [],
                examples: [
                    { query: 'Lightning Bolt s:lea', desc: 'Alpha Lightning Bolt prices' },
                    { query: 'r:mythic sort:retail skip:index', desc: 'Mythics by price, no index' },
                    { query: 't:booster s:blb', desc: 'Bloomburrow booster products' }
                ]
            }
        },

        {
            id: 'feature-sealed',
            category: 'Tools',
            requiresNav: 'Sealed',
            title: 'Sealed Products',
            icon: 'package',
            summary: 'Browse sealed products by category, search by name, or open contents and simulated pack pulls.',
            snippets: [],
            keywords: ['sealed', 'product', 'booster', 'bundle', 'box', 'deck', 'commander deck', 'expansion', 'reprint', 'draft', 'core set', 'boxed set', 'commander supplement', 'from the vault', 'starter', 'browse', 'category', 'surprise me'],
            content: {
                table: [
                    { value: 'Commander Decks',       short: 'Preconstructed Commander products by set' },
                    { value: 'Expansions',            short: 'Standard-legal set boosters, bundles, and cases' },
                    { value: 'Reprint Sets',          short: 'Masters, Remastered, and other reprint releases' },
                    { value: 'Eternal',               short: 'Eternal-format-targeted products' },
                    { value: 'Draft Experiments',     short: 'Draft-focused experimental products' },
                    { value: 'Core Sets',             short: 'Core set boosters and ancillary products' },
                    { value: 'Boxed Sets',            short: 'Premium boxed releases' },
                    { value: 'Funny Sets',            short: 'Un-sets and Unfinity-style products' },
                    { value: 'Commander Supplements', short: 'Commander-format anthologies and supplements' },
                    { value: 'Deck Series',           short: 'Themed deck series releases' },
                    { value: 'From the Vault Sets',   short: 'From the Vault premium releases' },
                    { value: 'Standalone Game',       short: 'Self-contained game products' },
                    { value: 'Starter Sets',          short: 'New-player starter products' }
                ],
                examples: [
                    { query: '$Modern Horizons 3 Bundle', desc: 'Find a sealed product from the palette', palette: true },
                    { query: '$Phyrexia All Will Be One Prerelease Pack + Ctrl+Enter', desc: 'Simulate opening a prerelease pack', palette: true },
                    { query: 't:booster s:blb', desc: 'All booster products from Bloomburrow' }
                ]
            }
        },

        {
            id: 'feature-newspaper',
            category: 'Tools',
            requiresNav: 'Newspaper',
            title: 'Newspaper',
            icon: 'newspaper',
            summary: 'Daily snapshot of market movement - spike scores, vendor listings, and buylist offers.',
            snippets: [],
            keywords: ['newspaper', 'spike', 'score', 'buylist', 'change', 'trend', 'seller', 'count', 'SYP', 'archive', 'daily', 'movement', 'price change', 'vendor', 'listings', 'supply', 'demand', 'edition'],
            content: {
                table: [
                    { value: 'Early Edition',                           short: 'In-progress view of today\'s data' },
                    { value: 'Standard Edition',                        short: 'Previous full day' },
                    { value: 'Top Singles by Combined Spike Score',     short: 'TCG sales + CK buylist movement (strongest signal)' },
                    { value: 'Top Singles by Spike Score',              short: 'TCG sales velocity only (catches early moves)' },
                    { value: 'Greatest Increase in Vendor Listings',    short: 'Supply piling up - avoid as buys' },
                    { value: 'Greatest Decrease in Vendor Listings',    short: 'Supply drying up - seek out as buys' },
                    { value: 'Greatest Increase in Buylist Offer',      short: 'Demand rising - may be fleeting' },
                    { value: 'Greatest Decrease in Buylist Offer',      short: 'Demand falling - may be fleeting' },
                    { value: 'Archive',                                 short: 'Browse historical issues' }
                ],
                examples: [
                    { query: 'on:newspaper', desc: 'Cards currently in a Newspaper spike' },
                    { query: 'on:newspaper r:mythic', desc: 'Spiking mythics' },
                    { query: '>newspaper + Tab + "Archive"', desc: 'Jump to the Archive view', palette: true }
                ]
            }
        },

        {
            id: 'feature-screener',
            category: 'Tools',
            requiresNav: 'Screener',
            title: 'Screener',
            icon: 'sliders-horizontal',
            summary: 'Find cards whose price moved by a threshold you set - every filter is editable.',
            snippets: [],
            keywords: ['screener', 'movers', 'price change', 'percent', 'threshold', 'gainers', 'losers', 'trending', 'filter', 'tcglow', 'tcg low', 'window', 'floor', 'was', 'now', 'up', 'down', 'sealed', 'edition', 'per page'],
            content: {
                table: [
                    { value: 'Metric',                short: 'Which price to track (TCG Low/Market, CK/SCG/ABU/CSI buylist, Cardmarket, Sealed EV)' },
                    { value: 'Window',                short: 'Lookback period: 1, 7, 14, 30, or 90 days' },
                    { value: 'Type',                  short: 'Singles, Sealed, or Both' },
                    { value: 'Move',                  short: 'Up, Down, or Either direction' },
                    { value: 'Now $ / Was $',         short: 'Floor on the current price and/or the price at the start of the window' },
                    { value: 'Change (Min / Max %)',  short: 'Minimum move to qualify; optional cap to hide outliers' },
                    { value: 'Editions',              short: 'Restrict to specific sets (checkboxes from the current results)' },
                    { value: 'Per page',              short: '25, 50, or 100 rows per page' }
                ],
                examples: [
                    { query: 'TCG Low, +20%, 30d, Now $50', desc: 'Cards $50+ that rose 20% or more in the last month', palette: true },
                    { query: 'Was $100, up, 7d', desc: 'Cards that were $100+ and have climbed over the last week', palette: true },
                    { query: 'CK Buylist, down, 14d', desc: 'Buylist offers that fell over the last two weeks', palette: true }
                ]
            }
        },

        {
            id: 'feature-sleepers',
            category: 'Tools',
            requiresNav: 'Sleepers',
            title: 'Sleepers',
            icon: 'moon',
            summary: 'Find cards the market hasn\'t caught up on - no-reprint plays, mismatches, and seller gaps.',
            snippets: [],
            keywords: ['sleepers', 'reprint', 'mismatch', 'gap', 'hotlist', 'velocity', 'rising', 'trend', 'analysis', 'tier', 'rank', 'S', 'F', 'undervalued', 'opportunity', 'ocean gap', 'custom comparison', 'saved comparison', 'seller', 'reference', 'target', 'TCGLow', 'MKMLow', 'MKMTrend', 'Manapool'],
            content: {
                table: [
                    { value: 'Long Time No Reprint',    short: 'No reprint in 2+ years (excludes bulk / RL / non-tournament)' },
                    { value: 'Market Mismatch',         short: 'Buylist > market, or priced below TCG Low' },
                    { value: 'Hotlist',                 short: 'Most buylist growth over past 3 months' },
                    { value: 'Sales Velocity',          short: 'Copies sold per day over the last 30 days' },
                    { value: 'Rising Sales',            short: 'Selling at least 2.5 times as fast in the last 7 days as in the 60 before' },
                    { value: 'Ocean Gap',               short: 'Head-to-head seller comparison' },
                    { value: 'Ocean Gap presets',       short: 'TCG Low vs MKM Low / MKM Trend; MKM Trend vs Card Kingdom / Star City Games / Mana Pool' },
                    { value: 'Custom comparison',       short: 'Pick any reference seller and target seller (tier-gated)' },
                    { value: 'Saved comparisons',       short: 'Save a custom pair to keep it one click away under the presets' }
                ],
                examples: [
                    { query: '>sleepers + Tab + "Long Time No Reprint"', desc: 'Jump straight to the no-reprint list', palette: true },
                    { query: 'on:hotlist sort:buylist', desc: 'Cards on the buylist hot list, sorted by value' }
                ]
            }
        },

        {
            id: 'feature-upload',
            category: 'Tools',
            requiresNav: 'Upload',
            title: 'Upload & Optimize',
            icon: 'upload',
            summary: 'Upload a collection in any common format, compare prices across vendors, edit the results and split a buylist with the Optimizer.',
            snippets: [],
            keywords: ['upload', 'collection', 'CSV', 'excel', 'xls', 'xlsx', 'google sheets', 'tcgplayer', 'tcg collection', 'deckbox', 'binderpos', 'cardsphere', 'buylist', 'optimize', 'export', 'CK', 'SCG', 'TCG', 'MKM', 'card kingdom', 'cardmarket', 'cardconduit', 'retail', 'mtgban', 'sheet', 'edit', 'condition', 'copies', 'quantity', 'your price', 'also as', 'reload', 'column', 'drag', 'reorder', 'optimizer', 'move to', 'add store', 'filtered out', 'not bought', 'price alert', 'custom buylist', 'rules', 'buy rate'],
            content: {
                table: [
                    { value: 'CSV / TSV',                              short: 'Comma or tab separated with sensible headers' },
                    { value: 'Excel (.xls, .xlsx)',                    short: 'Sheet name must contain "mtgban"' },
                    { value: 'Google Sheets',                          short: 'Public URL; saved as a preference' },
                    { value: 'TCG Collection URL',                     short: 'TCGplayer store collection link' },
                    { value: 'Plain decklist',                         short: 'One card name per line (most recent printing)' },
                    { value: 'TCG / Deckbox / BinderPOS / Cardsphere', short: 'Auto-detected exports' }
                ],
                examples: [
                    { query: '+https://docs.google.com/spreadsheets/d/...', desc: 'Submit a Google Sheets collection from the palette', palette: true },
                    { query: 'On a search results page: + then Send results', desc: 'Push current results to the Uploader', palette: true }
                ]
            }
        },

        {
            id: 'feature-global',
            category: 'Tools',
            requiresNav: 'Global',
            title: 'Global',
            icon: 'globe',
            summary: 'One store against the market - pick the store to buy from and see what it sells below the market.',
            snippets: [],
            keywords: ['global', 'flip', 'index', 'reference', 'card kingdom', 'star city games', 'tcg market', 'CT zero', 'TCG direct', 'TCG low', 'EV', 'sealed', 'spread', 'profit', 'difference', 'yield', 'bucks', 'SYP', 'stocks', 'legit', 'cross-store', 'stable', 'decklist', 'median', 'median sales', 'sales'],
            content: {
                table: [
                    { value: 'Condition, Finish, Rarity', short: 'Untick what to hide' },
                    { value: 'Price limits',       short: 'Minimum and maximum on either price column' },
                    { value: 'Spread, Difference', short: 'Minimum spread % and $ difference, maximum spread' },
                    { value: 'only Decklists',     short: 'Sealed: only products with a fixed decklist' },
                    { value: 'only SYP',           short: 'On the TCGplayer Save Your Points list' },
                    { value: 'only Stocks',        short: 'Has stock at the target' },
                    { value: 'only Legit',         short: 'Filter out questionable results' },
                    { value: 'only Stable',        short: 'Sealed EV sections: hide products with a high simulation IQR' }
                ],
                examples: [
                    { query: '>global + Tab + "Card Kingdom"', desc: 'Open Global buying from Card Kingdom', palette: true },
                    { query: '>global + Tab + "Spread" + Enter', desc: 'Open Global sorted by spread, with your filters', palette: true }
                ]
            }
        },

        // Tips & Tricks
        {
            id: 'tips-reading-prices',
            category: 'Tips & Tricks',
            title: 'Reading Prices',
            icon: 'eye',
            summary: 'How to interpret refresh timing, conditions, buylist ratios, trade credit values, and the sales velocity colors.',
            snippets: [],
            keywords: ['tips', 'tricks', 'reading', 'prices', 'refresh', 'timing', 'condition', 'buylist', 'ratio', 'trade credit', 'tooltip', 'index', 'NM', 'sealed', 'interpret', 'velocity', 'sales', 'recent sales', 'copies sold', 'green', 'orange', 'red', 'arrow', '↑'],
            content: {
                table: [],
                examples: [
                    { query: 'ratio>50 r:rare', desc: 'High-demand rares on buylists' },
                    { query: 'on:hotlist sort:buylist', desc: 'Hot list sorted by buylist value' }
                ]
            }
        },

        {
            id: 'tips-ck-signals',
            category: 'Tips & Tricks',
            title: 'Card Kingdom Signals',
            icon: 'gauge',
            summary: 'What the green and amber Card Kingdom prices, the ↑ marker and the 90d high / New high / Paused pills mean.',
            snippets: ['on:cksell', 'on:ckwait', 'on:hotlist', 'on:newhigh'],
            keywords: ['card kingdom', 'ck', 'signal', 'sell now', 'wait', 'green', 'amber', 'arrow', 'good', 'stock', 'sold out', 'tcg market', 'reprint', 'new set', 'new high', '90d high', 'pill', 'hotlist', 'newhigh', 'cksell', 'ckwait', 'paused', 'last known'],
            content: {
                table: [
                    { value: 'on:cksell', short: "CK's offer is worth taking now (green)" },
                    { value: 'on:ckwait', short: 'CK is likely to pay more soon (amber ↑)' },
                    { value: 'on:hotlist', short: 'CK is at its 90-day high (either pill)' },
                    { value: 'on:newhigh', short: 'CK just beat its 90-day high (New high)' }
                ],
                examples: [
                    { query: 'on:ckwait sort:buylist', desc: 'Cards to hold before selling to Card Kingdom' },
                    { query: 'on:cksell r:mythic', desc: 'Mythics whose Card Kingdom offer is worth taking now' }
                ]
            }
        },

        {
            id: 'tips-power-features',
            category: 'Tips & Tricks',
            title: 'Power Features',
            icon: 'zap',
            summary: 'Historical charts, reprint finder, the backpack and its prices paid, typing or pasting to search, choosing stores, flavor name search, and where to report issues.',
            snippets: [],
            keywords: ['tips', 'tricks', 'power user', 'history', 'chart', 'historical', 'reprint', 'finder', 'flavor name', 'feedback', 'discord', '📊', '📖', 'icon', 'backpack', 'ctrl b', 'cmd b', 'shortcut', 'stores', 'settings', 'tick', 'hide store', 'price paid', 'paid', 'paste', 'type to search'],
            content: {
                table: [],
                examples: [
                    { query: 'is:reserved price>50', desc: 'Expensive reserved list cards' }
                ]
            }
        },

        // API
        {
            id: 'api-getting-started',
            category: 'API',
            title: 'Getting a Key',
            icon: 'key-round',
            summary: 'Where keys come from, the gateway URL, and how to authenticate',
            snippets: ['Authorization: Bearer ban_live_...', 'https://api.mtgban.com/v1/{game}/', 'https://api.mtgban.com/v2/{game}/'],
            keywords: ['api', 'key', 'token', 'bearer', 'gateway', 'authentication', 'auth', 'plans', 'account', 'price api', 'json', 'curl'],
            content: {
                table: [],
                examples: []
            }
        },

        {
            id: 'api-endpoints',
            category: 'API',
            title: 'Endpoints',
            icon: 'route',
            summary: 'Sets, stores, edition snapshots, sealed, single cards, and search',
            snippets: ['retail/ZEN.json', 'buylist/10E.csv', 'sealed/ROE.json', 'sets.json', 'stores.json'],
            keywords: ['api', 'endpoint', 'retail', 'buylist', 'sealed', 'sets', 'stores', 'edition', 'snapshot', 'single card', 'csv', 'search'],
            content: {
                table: [
                    { value: 'sets.json', short: 'Set codes with data. filter=sealed or filter=singles narrows the list.' },
                    { value: 'stores.json', short: 'Store tags used as keys in price objects, in a stable order. filter=sealed or filter=singles narrows it; tag=names returns full store names instead.' },
                    { value: 'retail/{SET}.json', short: 'Retail prices for one edition. buylist/{SET}.json for buylist, singles/{SET}.json for both (version 2; all/{SET}.json in either).' },
                    { value: 'sealed/{SET}.json', short: 'Sealed product prices, retail and buylist in one call.' },
                    { value: 'graded/{SET}.json', short: 'Graded card (slab) prices by grade, version 2 only. Also graded/{id} and search/retail/graded.' },
                    { value: 'retail/{id}.json', short: 'One card, regular and foil prices. The id can be a BAN id, MTGJSON UUID, Scryfall id, or TCGplayer product id. buylist/{id}.json for buylist.' },
                    { value: 'search/retail/{query}.json', short: 'Prices for every card matching a search, using the same syntax as the site (see the Syntax tab). Also search/buylist, and search/retail/sealed or search/buylist/sealed for sealed products. Search keys stores by full name (tag=tags for tags) and cards by Scryfall id (MTGJSON for sealed), and always includes quantities and conditions.' },
                    { value: 'retail.json', short: 'Full snapshot, JSON only, deprecated. Query editions instead.' }
                ],
                examples: [
                    { query: 'retail/ZEN.json', desc: 'Zendikar retail prices', palette: true },
                    { query: 'buylist/10E.csv', desc: 'Tenth Edition buylist as CSV', palette: true },
                    { query: 'sets.json?filter=sealed', desc: 'Sets that have sealed data', palette: true },
                    { query: 'stores.json?tag=names', desc: 'Full store names in tag order', palette: true },
                    { query: 'retail/7da23b15-dfb8-4267-9b33-d7a4c035c434.json', desc: 'One card by BAN id', palette: true },
                    { query: 'search/retail/Sol Ring s:CMR.json', desc: 'Every Commander Legends Sol Ring', palette: true }
                ]
            }
        },

        {
            id: 'api-options',
            category: 'API',
            title: 'Query Options',
            icon: 'sliders-horizontal',
            summary: 'Output ids, quantities, conditions, single vendors, finish, and store names',
            snippets: ['id=tcg', 'qty=true', 'conds=true', 'vendor=CK', 'finish=foil', 'tag=names'],
            keywords: ['api', 'query', 'parameter', 'option', 'id', 'tcg', 'scryfall', 'mtgjson', 'quantity', 'qty', 'conditions', 'conds', 'vendor', 'finish', 'language', 'tag', 'filter', 'scope'],
            content: {
                table: [
                    { value: 'id=tcg', short: 'Key card objects by another id system: tcg (TCGplayer product id), scryfall, mtgjson, mkm (Cardmarket), ck (Card Kingdom), or mtgban (the default). ck and mtgban list foil and regular under separate ids.' },
                    { value: 'qty=true', short: 'Add qty, qty_foil, qty_etched, and qty_sealed to price objects. Retail: stock across all conditions. Buylist: the amount the store wants.' },
                    { value: 'conds=true', short: 'Add a conditions dictionary with a price per condition (NM, SP, MP, HP, PO, with _foil and _etched variants). With qty=true a quantities dictionary is added too.' },
                    { value: 'vendor=CK,SCG', short: 'Limit the response to the listed store tags. With a single store, condition prices are always included.' },
                    { value: 'finish=foil', short: 'Keep one finish only: foil, nonfoil, or etched. Singles only.' },
                    { value: 'language=de', short: 'With id=scryfall or id=mtgjson, answer an id a card shares with its copy printed in another language (Legends and its Italian copy, for one) with the copy, named by code or by name. Without it the card itself answers; other ids list each copy under its own.' },
                    { value: 'tag=names', short: 'Use full store names as keys instead of tags. stores.json?tag=names gives the mapping.' },
                    { value: 'filter=sealed', short: 'On sets.json and stores.json, keep only entries with sealed data; filter=singles keeps singles.' },
                    { value: 'scope=', short: 'On search endpoints, the same scope filters as the search page.' }
                ],
                examples: [
                    { query: 'retail/ZEN.json?id=tcg&qty=true', desc: 'Zendikar retail keyed by TCGplayer id, with stock', palette: true },
                    { query: 'buylist/7da23b15-dfb8-4267-9b33-d7a4c035c434.json?conds=true', desc: 'One card with a buylist price per condition', palette: true },
                    { query: 'retail/MH3.json?vendor=CK&finish=foil', desc: 'Card Kingdom foils from Modern Horizons 3', palette: true }
                ]
            }
        },

        {
            id: 'api-response',
            category: 'API',
            title: 'Response Format',
            icon: 'braces',
            summary: 'The JSON shape, price objects, and the store redirect',
            snippets: ['meta.base_url', 'retail.{id}.{store}.regular', 'conditions.NM', 'retail.{id}.{finish}.{store}[0].price'],
            keywords: ['api', 'response', 'json', 'format', 'schema', 'meta', 'regular', 'foil', 'etched', 'cond', 'conditions', 'quantities', 'redirect', 'base_url', 'openapi', 'v2', 'finish', 'condition', 'available'],
            content: {
                table: [],
                examples: []
            }
        },

        {
            id: 'api-errors',
            category: 'API',
            title: 'Errors and Limits',
            icon: 'shield-alert',
            summary: 'Status codes, the JSON error field, and rate limits',
            snippets: ['401', '403', '429', 'RateLimit-Limit'],
            keywords: ['api', 'error', 'status', 'code', '401', '403', '429', '502', 'rate limit', 'throttle', 'retry', 'unauthorized', 'forbidden'],
            content: {
                table: [
                    { value: '200', short: 'Success. Still check the error field in the JSON.' },
                    { value: '401', short: 'Missing, malformed, revoked, or unknown key, or a suspended account.' },
                    { value: '403', short: 'Key is valid but the plan lacks the game or the mode (retail, buylist, sealed, graded). The body names which.' },
                    { value: '404', short: 'Unknown game or path.' },
                    { value: '405', short: 'A method other than GET.' },
                    { value: '429', short: 'Rate limit exceeded. Wait for Retry-After seconds and make fewer concurrent requests.' },
                    { value: '502', short: 'The game site is unreachable or answered with an error. Try again shortly.' },
                    { value: '503', short: 'The gateway database is unavailable. Try again shortly.' },
                    { value: '504', short: 'The game site took too long. Narrow the request or try again.' }
                ],
                examples: []
            }
        },

        {
            id: 'api-openapi',
            category: 'API',
            title: 'OpenAPI Specification',
            icon: 'file-code',
            summary: 'Both API versions as OpenAPI 3 documents, for code generators and API clients',
            snippets: ['openapi: 3.0.0'],
            keywords: ['api', 'openapi', 'swagger', 'spec', 'specification', 'schema', 'yaml', 'client', 'codegen', 'v1', 'v2'],
            content: {
                table: [],
                examples: []
            }
        }

    ]
};
