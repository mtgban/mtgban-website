// Every [title] on the page shows its text the moment the pointer is over
// it, in place of the browser's own tooltip, which waits a second and cannot
// be styled. The title, and any title on the elements it sits in, move to
// data-ban-title while the tooltip is up and come back when the pointer
// leaves: code that reads a title can fall back to data-ban-title, and code
// that removes one should remove both. Loaded after the other scripts, so
// their setup finds every title where it was.
//
// An element may also carry data-tip, the same text with **marks** around
// what the tooltip sets in bold, and with tables: a line starting with | is a
// row of cells split on |, and one starting with |# a header row, which
// starts a new table. A table with a header sets its other columns as
// numbers, one without sets its first column as labels, and the text after a
// table is its footnote. Its title stays plain, the tables as sentences, for
// screen readers and for the browser's own tooltip (templates.go writes
// both).
//
// Text an ellipsis cuts short shows in full the same way, with no title to
// write: the check runs when the pointer arrives, so it holds for any width
// and for rows a script adds.
//
// A touch screen has no hover, so there a tap shows the tooltip, and the
// next tap or a scroll puts it away. A tap on a control (BAN_TOOLTIP_CONTROLS)
// is the control's and shows nothing.

// Pixels kept between the tooltip and the viewport edge, and between the
// tooltip and its element.
var BAN_TOOLTIP_MARGIN = 8;
var BAN_TOOLTIP_GAP = 6;

// What a tap acts on, so a tap there shows no tooltip.
var BAN_TOOLTIP_CONTROLS = 'a[href], button, input, select, textarea, label, summary, ' +
    '[role="button"], [onclick], [data-pane]';

// banTooltipPlace returns where a tooltip of the given size goes for an
// element at rect (viewport coordinates): centred above it, or below it when
// there is no room above, kept inside the viewport's width.
function banTooltipPlace(rect, width, height, viewportWidth) {
    var below = rect.top - BAN_TOOLTIP_GAP - height < BAN_TOOLTIP_MARGIN;
    var top = below ? rect.bottom + BAN_TOOLTIP_GAP : rect.top - BAN_TOOLTIP_GAP - height;
    var left = rect.left + rect.width / 2 - width / 2;
    left = Math.min(left, viewportWidth - BAN_TOOLTIP_MARGIN - width);
    left = Math.max(left, BAN_TOOLTIP_MARGIN);
    return { left: left, top: top, below: below };
}

// banTipBlocks splits a data-tip into its tables and the runs of lines
// around them. A blank line after a table ends it.
function banTipBlocks(text) {
    var blocks = [];
    var ended = false;
    text.split('\n').forEach(function (line) {
        var last = blocks[blocks.length - 1];
        if (line === '' && last && last.table) {
            ended = true;
        } else if (line.indexOf('|#') === 0) {
            blocks.push({ table: true, header: banTipCells(line.slice(2)), rows: [] });
            ended = false;
        } else if (line.charAt(0) === '|') {
            if (!last || !last.table || ended) {
                last = { table: true, header: null, rows: [] };
                blocks.push(last);
            }
            last.rows.push(banTipCells(line.slice(1)));
            ended = false;
        } else {
            if (!last || last.table) {
                last = { table: false, lines: [] };
                blocks.push(last);
            }
            last.lines.push(line);
        }
    });
    return blocks;
}

function banTipCells(row) {
    return row.split('|').map(function (cell) {
        return cell.trim();
    });
}

// banCutOff reports whether CSS is drawing an ellipsis over el's text.
function banCutOff(el, window) {
    var style = window.getComputedStyle(el);
    return style.textOverflow === 'ellipsis' && style.overflowX !== 'visible'
        && el.scrollWidth > el.clientWidth;
}

function installTitleTooltips(document, window) {
    var tip = null;
    var current = null;
    var observer = null;
    // current's titled ancestors, whose titles go aside with its own: the
    // browser shows the nearest title left under the pointer, a second late.
    var ancestors = [];
    // Set when the title is all that names the element (an icon), so it names
    // it as aria-label while it is aside.
    var labelled = false;
    // Set when the title describes an element named some other way, and
    // nothing else describes it, so the tooltip does while the title is aside.
    var described = false;
    // Set when the text shown is current's own, cut off by an ellipsis: there
    // is no title to set aside, and the page already holds the words.
    var cutOff = false;

    function place() {
        // Measured from the corner: where the last tooltip sat would narrow
        // this one to the room that one left.
        tip.style.left = '0px';
        tip.style.top = '0px';
        var spot = banTooltipPlace(current.getBoundingClientRect(), tip.offsetWidth,
            tip.offsetHeight, document.documentElement.clientWidth);
        tip.style.left = spot.left + 'px';
        tip.style.top = spot.top + 'px';
    }

    function setAside(el, text) {
        el.setAttribute('data-ban-title', text);
        el.removeAttribute('title');
    }

    // Puts a title back unless the page set a new one or dropped it.
    function putBack(el) {
        var text = el.getAttribute('data-ban-title');
        if (text !== null && !el.hasAttribute('title')) {
            el.setAttribute('title', text);
        }
        el.removeAttribute('data-ban-title');
    }

    // Appends text to parent, what sits between ** marks in bold. It builds
    // text nodes, so nothing in the text is ever read as markup.
    function appendBold(parent, text) {
        text.split('**').forEach(function (part, i) {
            if (!part) {
                return;
            }
            var node = document.createTextNode(part);
            if (i % 2) {
                var bold = document.createElement('strong');
                bold.appendChild(node);
                node = bold;
            }
            parent.appendChild(node);
        });
    }

    // A table row of cells: after a header's first column numbers, a label as
    // every other one of a header-less table's from its first.
    function tableRow(tag, cells, headed) {
        var tr = document.createElement('tr');
        cells.forEach(function (text, i) {
            var cell = document.createElement(tag);
            if (headed && i > 0) {
                cell.className = 'tip-num';
            } else if (!headed && i % 2 === 0) {
                cell.className = 'tip-label';
            }
            appendBold(cell, text);
            tr.appendChild(cell);
        });
        return tr;
    }

    // Writes text into the tooltip: its tables as tables, the lines after
    // one as its footnote.
    function render(text) {
        tip.textContent = '';
        var blocks = banTipBlocks(text);
        if (!blocks.some(function (block) { return block.table; })) {
            appendBold(tip, text);
            return;
        }
        var afterTable = false;
        blocks.forEach(function (block) {
            if (!block.table) {
                var lines = document.createElement('div');
                if (afterTable) {
                    lines.className = 'tip-foot';
                }
                appendBold(lines, block.lines.join('\n'));
                tip.appendChild(lines);
                return;
            }
            afterTable = true;
            var table = document.createElement('table');
            table.className = 'tip-table';
            if (block.header) {
                table.appendChild(tableRow('th', block.header, true));
            }
            block.rows.forEach(function (cells) {
                table.appendChild(tableRow('td', cells, !!block.header));
            });
            tip.appendChild(table);
        });
    }

    // Moves the title aside and shows it, or its data-tip when it has one; a
    // blank title shows nothing.
    function take(text, rich) {
        if (!cutOff) {
            setAside(current, text);
        }
        if (labelled) {
            current.setAttribute('aria-label', text);
        }
        render(rich || text);
        tip.hidden = !text.trim();
        place();
    }

    // A script setting the title while the tooltip is up (a "Copied!" after a
    // click) takes over from the one being shown, data-tip included.
    function retitle() {
        var text = current.getAttribute('title');
        if (text !== null) {
            cutOff = false;
            take(text, null);
        }
    }

    // A click or Escape puts the tooltip away but keeps the title aside until
    // the pointer leaves, so the browser's own tooltip does not pop up instead.
    function dismiss() {
        if (tip) {
            tip.hidden = true;
        }
    }

    // The element that speaks for what is under the pointer: the nearest with
    // a title or with its text cut off.
    function speaker(target) {
        for (var el = target; el; el = el.parentElement) {
            if (el.hasAttribute('title') || banCutOff(el, window)) {
                return el;
            }
        }
        return null;
    }

    function show(el) {
        cutOff = !el.hasAttribute('title');
        var text = cutOff ? el.innerText.replace(/\s+/g, ' ').trim() : el.getAttribute('title');
        if (!text || !text.trim()) {
            return;
        }
        if (!tip) {
            tip = document.createElement('div');
            tip.id = 'ban-tooltip';
            tip.setAttribute('role', 'tooltip');
            document.body.appendChild(tip);
        }
        current = el;
        labelled = !el.hasAttribute('aria-label') && !el.textContent.trim();
        described = !cutOff && !labelled && !el.hasAttribute('aria-describedby');
        if (described) {
            el.setAttribute('aria-describedby', tip.id);
        }
        take(text, el.getAttribute('data-tip'));
        for (var up = el.parentElement; up; up = up.parentElement) {
            if (up.hasAttribute('title')) {
                setAside(up, up.getAttribute('title'));
                ancestors.push(up);
            }
        }
        observer = new window.MutationObserver(retitle);
        observer.observe(el, { attributes: true, attributeFilter: ['title'] });
    }

    function hide() {
        if (!current) {
            return;
        }
        observer.disconnect();
        putBack(current);
        ancestors.forEach(putBack);
        ancestors = [];
        if (labelled) {
            current.removeAttribute('aria-label');
        }
        if (described) {
            current.removeAttribute('aria-describedby');
        }
        current = null;
        tip.hidden = true;
    }

    document.addEventListener('pointerover', function (e) {
        if (e.pointerType === 'touch' || !e.target.closest) {
            return;
        }
        var el = speaker(e.target);
        if (current && current.contains(e.target) && !(el && el !== current && current.contains(el))) {
            return;
        }
        hide();
        if (el) {
            show(el);
        }
    }, true);

    // A lifted finger leaves its element too: a tooltip a tap showed stays
    // until the next touch.
    document.addEventListener('pointerout', function (e) {
        if (e.pointerType === 'touch') {
            return;
        }
        if (current && !(e.relatedTarget && current.contains(e.relatedTarget))) {
            hide();
        }
    }, true);

    // A touch puts the tooltip away, and the tap that ends it shows the one
    // it landed on, unless that was the one up: a second tap closes it. A
    // touch the browser takes for a scroll or a swipe ends with no pointerup.
    var tapped = null;
    document.addEventListener('pointerdown', function (e) {
        if (e.pointerType !== 'touch') {
            dismiss();
            return;
        }
        tapped = current && !tip.hidden ? current : null;
        hide();
    }, true);
    document.addEventListener('pointerup', function (e) {
        var was = tapped;
        tapped = null;
        if (e.pointerType !== 'touch' || !e.target.closest || e.target.closest(BAN_TOOLTIP_CONTROLS)) {
            return;
        }
        var el = speaker(e.target);
        if (!el || el === was) {
            return;
        }
        show(el);
        if (current && window.BAN && window.BAN.track) {
            window.BAN.track('ui.tooltip.tap');
        }
    }, true);
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') {
            dismiss();
        }
    });
    window.addEventListener('scroll', hide, true);
    window.addEventListener('blur', hide);
}

installTitleTooltips(document, window);
