const { test, expect } = require('bun:test');
const fs = require('fs');
const path = require('path');

// Every vertical offset in the search column comes down to one line: the line a
// result header pins to. The results column starts on it, the fixed sidebar
// starts on it, and the first header's own static position sits on it. Each of
// those has been broken at least once by a change that read as locally
// reasonable, and the symptoms are quiet rather than obvious - a column that
// drifts a little before its headers catch, a footer creeping up over the
// sidebar, a variant row that looks permanently half-scrolled.
//
// These assert the arithmetic in the stylesheet rather than rendered pixels, so
// they run without a browser. They are deliberately about which tokens appear
// in which declaration: that is what drifts.
const css = fs.readFileSync(path.join(__dirname, '../../css/search.css'), 'utf8');

// A selector can be styled more than once - a base rule plus one inside the
// desktop @media block - so collect every body and look through all of them
// rather than trusting whichever comes first.
function rules(selector) {
    const esc = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`(?:^|[};{]|\\*/)\\s*${esc}\\s*\\{([^{}]*)\\}`, 'g');
    const out = [];
    let m;
    while ((m = re.exec(css)) !== null) out.push(m[1]);
    expect(out.length, `expected at least one ${selector} rule in css/search.css`).toBeGreaterThan(0);
    return out;
}

// Every value a selector gives a property, in source order. A selector styled
// twice can set the same property twice - .search-layout floors min-height at 0
// in the shared rule and again with the real calc in the desktop one - so a
// helper that stopped at the first match would assert against the wrong half.
function declarations(selector, prop) {
    const out = [];
    for (const body of rules(selector)) {
        const m = body.match(new RegExp(`(?:^|[;{\\s])${prop}\\s*:\\s*([^;]+);`));
        if (m) out.push(m[1].trim());
    }
    return out;
}

function declaration(selector, prop) {
    const all = declarations(selector, prop);
    return all.length ? all[all.length - 1] : null;
}

test('the results column starts on the line its headers pin to', () => {
    // .page-content pads by --nav-height plus --content-padding-slack; this
    // negative margin takes the slack back off so the column begins at
    // --nav-height. Drop it and every header starts a slack below its own
    // sticky top, so the column visibly drifts before the first one catches.
    const margin = declaration('.search-layout', 'margin-top');
    expect(margin, 'expected .search-layout to declare margin-top').toBeTruthy();
    expect(margin).toContain('-1');
    expect(margin).toContain('--content-padding-slack');
});

test('the page keeps the slack that margin takes back, phones included', () => {
    // main.css drops the slack from .page-content below 768px. The margin
    // above then starts the grid a slack above the navbar line, and the
    // phone sort bar, sticky on that line, covers the blurb by as much.
    const pad = declaration('.page-content:has(.search-layout)', 'padding-top');
    expect(pad, 'expected the search page to restate its padding-top').toBeTruthy();
    expect(pad).toContain('--nav-height');
    expect(pad).toContain('--content-padding-slack');
});

test('below 800px the bars bleed exactly to their column\'s padding', () => {
    // A bleed wider than the padding it cancels runs past the screen and
    // makes a phone page that much wider than its viewport.
    const block = phoneBlock();
    const value = (selector, prop) => {
        const esc = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const m = block.match(new RegExp(`(?:^|[};{]|\\*/)\\s*${esc}\\s*\\{[^}]*?(?:^|[;{\\s])${prop}\\s*:\\s*([^;]+);`));
        expect(m, `expected ${selector} to set ${prop} below 800px`).toBeTruthy();
        return m[1].trim().split(/\s+/);
    };
    const [sidebarTop, sidebarSide] = value('.search-sidebar', 'padding');
    const [barTop, barSide] = value('.sidebar-search', 'margin');
    expect(barTop).toBe(`-${sidebarTop}`);
    expect(barSide).toBe(`-${sidebarSide}`);
    const [, resultsSide] = value('.search-results', 'padding');
    expect(value('.result-header-cover', 'margin-left')[0]).toBe(`-${resultsSide}`);
    expect(value('.result-header-cover', 'margin-right')[0]).toBe(`-${resultsSide}`);
});

test('a header pins exactly one cover below the navbar', () => {
    // The cover masks the band between the navbar and a pinned header, so the
    // header has to pin exactly its height lower - they are one stack.
    const coverTop = declaration('.result-header-cover', 'top');
    const coverHeight = declaration('.result-header-cover', 'height');
    const headerTop = declaration('.result-header', 'top');

    expect(coverTop).toContain('--nav-height');
    expect(coverHeight).toContain('--result-cover-height');
    expect(headerTop).toContain('--nav-height');
    expect(headerTop).toContain('--result-cover-height');
});

test('the first header starts on the line it pins to, not above it', () => {
    // A sticky offset never moves anything else. A header whose static
    // position sits above its own sticky top is therefore painted lower than
    // the space it left behind, and covers what follows it - the variant row
    // - by exactly that difference, permanently, from the moment the page
    // loads. This column's top padding is what closes that gap, so it has to
    // read the same token the header's sticky offset does.
    // Narrow viewports override this padding with their own flat value; there
    // the sidebar has collapsed and none of this stack applies, so it is the
    // rule that governs the sticky column we care about here.
    const tops = declarations('.search-results', 'padding').map(v => v.split(/\s+/)[0]);
    expect(
        tops.some(top => top.includes('--result-cover-height')),
        `expected .search-results' top padding to be the cover height, saw: ${tops.join(' | ')}`,
    ).toBe(true);
});

test('the cover gives back exactly the height it takes', () => {
    // The cover contributes no flow height - it is pulled back over the
    // header it masks. If these two ever stop matching, the header's static
    // position moves and the fold above comes back.
    const height = declaration('.result-header-cover', 'height');
    const pullback = declaration('.result-header-cover', 'margin-bottom');
    expect(height).toContain('--result-cover-height');
    expect(pullback).toContain('--result-cover-height');
    expect(pullback).toContain('-1');
});

test('the fixed sidebar starts on that same line', () => {
    const top = declaration('.search-sidebar', '--search-sidebar-top');
    expect(top, 'expected --search-sidebar-top to be declared').toBeTruthy();
    expect(top).toContain('--nav-height');
    // Adding the slack here is the tempting fix for the two columns not
    // lining up. It lines them up by pushing the results column down into
    // that drift instead - bring the sidebar up to the line, never the other
    // way round.
    expect(top).not.toContain('--content-padding-slack');
});

test('the layout floors its height at that same line', () => {
    // The fixed sidebar contributes no height to this grid, so a short
    // result list would otherwise end the document - and the site footer
    // after it - well above the sidebar's own fixed bottom edge.
    const min = declarations('.search-layout', 'min-height').find(v => v.includes('100dvh'));
    expect(min, 'expected .search-layout to floor its height against the viewport').toBeTruthy();
    expect(min).toContain('--nav-height');
    // ...and the footer comes after this grid, so flooring it at the whole
    // viewport pushes the footer past the bottom of it by the footer's own
    // height - every time, on a page with room to spare, which is a page
    // that then scrolls for nothing. This is not the sidebar's old reserve
    // (that was this column keeping clear of a footer crossing it, and the
    // test below pins that it is gone); this one is where the document ends.
    expect(min).toContain('--search-footer-reserve');
    // Subtracting the slack as well ends the document a slack short, which
    // pulls the site footer up past where the sidebar's bottom edge sits.
    expect(min).not.toContain('--content-padding-slack');
});

test('the chart add-card frame keeps the sidebar pinned and the floor', () => {
    // The frame zeroes --nav-height, so both rules above fit it as written.
    // Unpinning the sidebar there scrolls the card image away with the
    // results; cancelling the floor ends a short list's footer mid-frame.
    const template = fs.readFileSync(path.join(__dirname, '../../templates/search.html'), 'utf8');
    const modalRules = [...(css + template).matchAll(/(?<=^|[};{]|\*\/)\s*body\.modal-embed\s+([^{}]*)\{([^{}]*)\}/g)];
    expect(modalRules.some(([, selector]) => selector.includes('.search-layout'))).toBe(true);
    for (const [, selector, body] of modalRules) {
        if (selector.includes('.search-sidebar')) expect(body).not.toMatch(/(^|[;\s])position\s*:/);
        if (selector.includes('.search-layout')) expect(body).not.toMatch(/min-height/);
    }
});

test('the footer starts where the results column does, not under the sidebar', () => {
    // The sidebar is fixed and reaches the viewport bottom, so a full-bleed
    // footer crosses it at the end of every page. That used to be paid for
    // with a reserved strip the sidebar had to stop short of - 90px given up
    // at every scroll position to protect one. Indenting the footer past the
    // sidebar column instead is what lets the sidebar own its full height,
    // so these two go together: if the footer ever goes full-bleed again,
    // the height below has to give the strip back.
    const left = declaration('body:has(.search-layout) .site-footer', 'margin-left');
    expect(left, 'expected the search page footer to clear the sidebar column').toBeTruthy();
    expect(left).toContain('--search-sidebar-left');
    expect(left).toContain('--search-sidebar-width');

    const height = declaration('.search-sidebar', 'height');
    expect(height).toContain('100dvh');
    expect(height).toContain('--search-sidebar-top');
    expect(height).not.toContain('reserve');
});

test('the sidebar column and the footer read one definition of where it sits', () => {
    // Three places used to carry the same centring arithmetic: the grid's
    // track, the fixed sidebar's left edge, and now the footer's indent.
    // They can only drift apart if one of them spells it out again.
    const bodyRule = rules('body:has(.search-layout, .search-landing)')[0];
    expect(bodyRule).toContain('--search-sidebar-left');
    expect(bodyRule).toContain('--search-sidebar-width');
    expect(declaration('.search-sidebar', 'left')).toBe('var(--search-sidebar-left)');
    expect(declaration('.search-sidebar', 'width')).toBe('var(--search-sidebar-width)');
    // Narrow viewports drop to a single column, so it is the two-column
    // track that has to read the token, not whichever rule comes last.
    const tracks = declarations('.search-layout', 'grid-template-columns');
    expect(
        tracks.some(t => t.includes('--search-sidebar-width')),
        `expected the two-column track to read the sidebar width, saw: ${tracks.join(' | ')}`,
    ).toBe(true);
});

test('the page is wide enough for its rows and no wider', () => {
    // The page's cap, less what is not results, clears the width the columns
    // need by a little: more is only empty space inside a row.
    const px = value => parseFloat(value);
    const bodyRule = rules('body:has(.search-layout, .search-landing)')[0];
    const width = bodyRule.match(/--search-page-width:\s*([^;]+);/)[1];
    expect(width).toContain('100% - 2 * var(--search-layout-padding)');
    const sidebar = px(bodyRule.match(/--search-sidebar-width:\s*([^;]+);/)[1]);
    const side = px(declarations('.search-results', 'padding')[0].split(/\s+/)[1]);

    // The landing takes the same width, so its panes line up with the results.
    const landing = fs.readFileSync(path.join(__dirname, '../../css/search-landing.css'), 'utf8');
    expect(landing).toMatch(/\.search-landing \{\s*max-width: var\(--search-page-width\);/);

    const results = cap => cap - sidebar - 2 * side;

    const rowsCSS = fs.readFileSync(path.join(__dirname, '../../css/search-rows.css'), 'utf8');
    const at = re => px(rowsCSS.match(re)[1]);
    const salesFrom = at(/@container search-results \(width >= (\d+)px\) \{\s*\.with-sales /);
    const auctionsTo = at(/@container search-results \(800px <= width <= (\d+)px\) \{\s*\.with-auctions /);
    const spare = [
        results(px(width.match(/--search-page-cap, (\d+px)/)[1])) - salesFrom,
        results(px(declaration('body:has(.with-auctions)', '--search-page-cap'))) - auctionsTo,
    ];
    for (const px of spare) {
        expect(px).toBeGreaterThan(0);
        expect(px).toBeLessThanOrEqual(100);
    }

    // Narrowing only ever takes from the rows: the sales are tucked away
    // while the rows are whole, and nothing closes them up before that.
    const bandTo = at(/@container search-rows \(560px < width <= (\d+)px\) or/);
    expect(bandTo).toBeLessThan(salesFrom);
    expect(rowsCSS).toContain(`@container search-results (560px < width < ${salesFrom}px) {\n        .with-sales`);
    expect(rowsCSS).not.toMatch(/\.with-sales \.rows-main/);

    expect(declarations('.search-layout', 'max-width')).toContain('var(--search-page-width)');
    expect(bodyRule).toMatch(/--search-sidebar-left:[^;]*--search-page-width/);
});

test('the page is centred on what it draws', () => {
    const right = declarations('.search-results', 'padding')[0].split(/\s+/)[1];
    const [, , , left] = declarations('.search-sidebar', 'padding').find(p => p.split(/\s+/).length === 4).split(/\s+/);
    expect(left).toBe(right);
});

test('Available In has a floor wherever it is showing a list', () => {
    // It is the box that gives when the column runs short, but only down to
    // a point: with min-height:0 it kept shrinking past its own content to
    // the 2px of border left over, which is the "clipped sliver" the
    // collapse exists to prevent, reached by the other road. Neither `auto`
    // nor `min-content` can express the floor - both floor a flex item at
    // its WHOLE content, every product the card knows - and `auto` is
    // collapsed to zero anyway by this box's own overflow: hidden.
    //
    // A floor of 0 is correct in exactly one place: the collapsed state,
    // where the box IS its title bar and has no list to keep room for. So
    // this asserts a real floor exists rather than that every rule carries
    // one.
    const floors = declarations('.search-sidebar .sidebar-products-card', 'min-height');
    expect(floors.length, 'expected the desktop Available In card to declare a floor').toBeGreaterThan(0);
    const real = floors.filter(v => /^[1-9]\d*px$/.test(v));
    expect(
        real.length,
        `expected a non-zero px floor among: ${floors.join(' | ')}`,
    ).toBeGreaterThan(0);
    // ...and the pressed-open state has to keep one, because that is the
    // state whose whole job is holding a list.
    const expanded = declarations('.search-sidebar .sidebar-products-card[data-expanded="true"]', 'min-height');
    expect(expanded.some(v => /^[1-9]\d*px$/.test(v)),
        `expected the expanded card to keep a floor, saw: ${expanded.join(' | ')}`).toBe(true);
});

test('running short collapses Available In to its title, it does not delete it', () => {
    // Removing the box outright left no trace that the products existed.
    // The title bar is two lines' worth of the answer by itself - that
    // there are seven, and somewhere to press for which - so what the
    // container rule takes is the list.
    const tight = css.slice(css.indexOf('@container search-sidebar-space (max-height: 260px)'));
    const block = tight.slice(0, tight.indexOf('\n    }\n'));
    expect(block).toContain('.sidebar-products-list');
    expect(
        /\.sidebar-products-card\s*\{[^{}]*display:\s*none/.test(block),
        'expected the short-column rule to hide the list, not the whole card',
    ).toBe(false);

    // Pressing it open takes the room from Export for as long as it is open.
    const hidesFooter = rules('.search-sidebar .sidebar-products-card[data-expanded="true"] ~ .sidebar-footer');
    expect(hidesFooter.join(' ')).toContain('none');
});

test('the graded link goes before anything else in a short column', () => {
    // The taller the column a box gives up at, the sooner it goes.
    const gives = selector => {
        const at = [];
        for (const block of css.split('@container search-sidebar-space (max-height: ').slice(1)) {
            const body = block.slice(0, block.indexOf('\n    }\n'));
            if (body.includes(selector + ' {')) at.push(parseInt(block, 10));
        }
        expect(at.length, `expected a container rule for ${selector}`).toBeGreaterThan(0);
        return Math.min(...at);
    };
    expect(gives('.search-sidebar .sidebar-products-card ~ .sidebar-switch'))
        .toBeGreaterThan(gives('.search-sidebar .sidebar-products-list'));
    expect(gives('.search-sidebar .sidebar-switch'))
        .toBeGreaterThan(gives('.search-sidebar .sidebar-footer'));
    const expanded = rules('.search-sidebar .sidebar-products-card[data-expanded="true"] ~ .sidebar-switch');
    expect(expanded.join(' ')).toContain('none');
});

test('the editions panel is placed against the viewport, not a box that can clip it', () => {
    // It hangs below the symbol row, over the boxes underneath. Absolutely
    // positioned, it belonged to the first scrollable ancestor: the pinned
    // block counted it as overflow, so focusing the panel's filter scrolled
    // that block to "reveal" it and carried the card off the top of the
    // column, with no scrollbar to undo it. Fixed, it has no such ancestor -
    // the script gives it its geometry.
    const pos = declaration('.sidebar-printings-dropdown', 'position');
    expect(pos, 'expected .sidebar-printings-dropdown to be positioned').toBe('fixed');
    // Its width comes from the row it hangs off, so its own padding and
    // border have to come out of that rather than be added to it.
    expect(declaration('.sidebar-printings-dropdown', 'box-sizing')).toBe('border-box');
});

test('the pinned block is not a scroll container', () => {
    // Nothing in it needs clipping - the card holds its natural size rather
    // than being squeezed - and `hidden` here silently makes it a scroll box
    // that anything positioned against it can be scrolled inside.
    const overflow = declarations('.sidebar-pinned', 'overflow');
    expect(
        overflow.every(v => v === 'visible'),
        `expected .sidebar-pinned not to clip, saw overflow: ${overflow.join(' | ')}`,
    ).toBe(true);
});

test('every icon placeholder is sized with the icon that replaces it', () => {
    // The server renders <i data-lucide="…"> and the bundle later swaps it
    // for an <svg>. An unsized placeholder is a 0x0 box, so the row lays out
    // at the wrong size until the bundle lands and then jumps: the SORT row
    // was 16px shorter and its label 8px higher, and the result star, whose
    // row is right-aligned, slid the whole strip 24px sideways.
    //
    // Each rule that sizes one of these icons has to size its placeholder in
    // the same breath - that is the only way the two cannot disagree - so
    // this asserts the pairing rather than any particular number.
    for (const base of ['.search-sort-pill', '.search-sort-settings',
                        '.result-quick-icons .fav-btn', '.result-quick-icons .qi-view-image',
                        '.qi-actions']) {
        const esc = base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        // the selector list of whichever rule sizes this icon
        const re = new RegExp(`([^{}]*${esc}\\s+svg[^{}]*)\\{([^{}]*)\\}`, 'g');
        let found = false, m;
        while ((m = re.exec(css)) !== null) {
            if (!/width/.test(m[2])) continue;   // skip rules that only paint
            found = true;
            expect(
                m[1],
                `"${base} svg" is sized without its placeholder; the row will jump when lucide paints`,
            ).toContain('i[data-lucide]');
        }
        expect(found, `expected a rule sizing "${base} svg"`).toBe(true);
    }
});

test('the image button is sized through the same token as the star', () => {
    // It is styled to share the star's look, and for a while that stopped at
    // the colours: nothing sized this icon, so it arrived at lucide's own 24
    // against a 0x0 placeholder and slid the right-aligned strip 24px. It is
    // only visible below 800px, where .qi-actions has already taken the token
    // to 20 - reading the same token is what keeps the two buttons the same
    // size there instead of 24 against 20.
    const img = css.slice(css.indexOf('.result-quick-icons .qi-view-image svg'));
    expect(img.slice(0, img.indexOf('}'))).toContain('--qi-icon-size');
});

test('the collapsed icon row sizes both through one inherited token', () => {
    // The star's own rule out-specifies anything the narrow layout could
    // reasonably write, so a competing width there simply loses to it - which
    // is how the placeholder ended up reserving 24px against a 20px icon, a
    // 4px jump in the other direction. An inherited custom property reaches
    // it regardless of specificity.
    expect(rules('.qi-actions').join(' ')).toContain('--qi-icon-size');
    const star = css.slice(css.indexOf('.result-quick-icons .fav-btn svg'));
    expect(star.slice(0, star.indexOf('}'))).toContain('--qi-icon-size');
});

// The editions panel spans three languages: a Go emitter, the sidebar script,
// and the stylesheet. The couplings between them are invisible from any one of
// the three, so they are asserted here from the sources.
const sidebarSrc = fs.readFileSync(path.join(__dirname, '../../js/search-sidebar.js'), 'utf8');
const utilsSrc = fs.readFileSync(path.join(__dirname, '../../utils.go'), 'utf8');

test('there is always an overflow panel for the truncation note to move into', () => {
    // genCardPrintings emits the note only when it has stopped early, and by
    // then it has drawn exactly MaxRuneSymbols symbols. collapsePrintings
    // builds the panel only when it finds at least PRINTINGS_THRESHOLD +
    // PRINTINGS_MIN_OVERFLOW of them. The note is therefore orphaned -
    // rendered under the symbol row with no panel to receive it - below that.
    //
    // It degrades gently: the note is styled to stand on its own line either
    // way, so what a reader sees is the pre-panel appearance rather than a
    // broken one. This guards the two numbers against being retuned into
    // that state silently, since nothing else connects them.
    const cap = utilsSrc.match(/MaxRuneSymbols\s*=\s*(\d+)/);
    const threshold = sidebarSrc.match(/PRINTINGS_THRESHOLD\s*=\s*(\d+)/);
    const minOverflow = sidebarSrc.match(/PRINTINGS_MIN_OVERFLOW\s*=\s*(\d+)/);
    expect(cap, 'expected MaxRuneSymbols in utils.go').toBeTruthy();
    expect(threshold, 'expected PRINTINGS_THRESHOLD in js/search-sidebar.js').toBeTruthy();
    expect(minOverflow, 'expected PRINTINGS_MIN_OVERFLOW in js/search-sidebar.js').toBeTruthy();
    const needed = Number(threshold[1]) + Number(minOverflow[1]);
    expect(
        Number(cap[1]),
        `MaxRuneSymbols (${cap[1]}) draws ${cap[1]} symbols before the note, `
        + `fewer than the ${needed} the panel needs, so no panel is built for it`,
    ).toBeGreaterThanOrEqual(needed);
});

test('the editions panel is placed by the script, since the stylesheet stopped placing it', () => {
    // position: fixed (asserted above) leaves the panel with no offsets of
    // its own - it is off at 0,0 until the script gives it geometry. The two
    // halves live in different files and neither reads as incomplete alone,
    // so this pins that the placement call survives beside the open.
    expect(sidebarSrc).toContain('function positionPrintings(');
    const open = sidebarSrc.indexOf("dropdown.classList.add('open')");
    expect(open, 'expected the panel to be opened by class').toBeGreaterThan(0);
    const before = sidebarSrc.slice(Math.max(0, open - 400), open);
    expect(
        before,
        'expected positionPrintings() to run before the panel is shown, or it opens at 0,0',
    ).toContain('positionPrintings(container, dropdown)');

    // And the focus that follows must not scroll: a fixed panel still sits
    // inside a scrollable column, and "revealing" it drags the card off the
    // top - the bug this rule exists to prevent.
    expect(sidebarSrc).toContain('filter.focus({ preventScroll: true })');
});

// The body of the first `@media (max-width: 800px)` block, braces matched.
function phoneBlock() {
    const start = css.indexOf('@media (max-width: 800px) {');
    expect(start, 'expected a @media (max-width: 800px) block').toBeGreaterThan(0);
    let depth = 0;
    for (let i = css.indexOf('{', start); i < css.length; i++) {
        if (css[i] === '{') depth++;
        else if (css[i] === '}' && --depth === 0) return css.slice(start, i);
    }
    throw new Error('unterminated @media (max-width: 800px) block');
}

test('result headers stack under the phone sort bar', () => {
    // Headers pin inside the sticky sort bar's band below 800px, so the bar
    // has to outrank all of them, the one holding an open menu included.
    const z = selector => Number(declaration(selector, 'z-index'));
    const sidebar = phoneBlock().match(/\.search-sidebar\s*\{[^}]*z-index:\s*(\d+)/);
    expect(sidebar, 'expected .search-sidebar to set a z-index below 800px').toBeTruthy();
    expect(z('.result-header-cover')).toBeLessThan(z('.result-header'));
    expect(z('.result-header')).toBeLessThan(z('.result-header:has(.qi-open)'));
    expect(z('.result-header:has(.qi-open)')).toBeLessThan(Number(sidebar[1]));
});

test('headers and covers take their z-index from the stylesheet alone', () => {
    // An inline per-card value (once 100 + the card's index) climbs past
    // the sort bar's on a long page, whatever the stylesheet says.
    for (const file of ['templates/search.html', 'js/offline/offline-render.js']) {
        const src = fs.readFileSync(path.join(__dirname, '../..', file), 'utf8');
        const start = src.indexOf('class="result-header-cover"');
        const end = src.indexOf('class="result-set-link"', start);
        expect(start, `expected the cover markup in ${file}`).toBeGreaterThan(0);
        expect(end, `expected the header markup in ${file}`).toBeGreaterThan(start);
        expect(src.slice(start, end), `inline z-index on a header or cover in ${file}`).not.toContain('z-index');
    }
});

// Online search has its own layout to check before it takes the same rule: its
// result navigation measures positions that off-screen results only estimate.
test('only the offline page skips off-screen results', () => {
    const offlineCss = fs.readFileSync(path.join(__dirname, '../../css/offline.css'), 'utf8');
    expect(offlineCss).toMatch(/\.offline-shell \.result-body \{\s*content-visibility: auto;\s*contain-intrinsic-size: auto 2000px;\s*overflow: clip;/);
    expect(offlineCss).toMatch(/\.m-offline \.m-card \{\s*content-visibility: auto;\s*contain-intrinsic-size: auto 530px;/);
    expect(css).not.toMatch(/content-visibility/);
    expect(offlineCss).not.toMatch(/m-layout-expanded/);
});
