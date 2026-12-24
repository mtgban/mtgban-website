// The custom buylist's edition rules, singles' or sealed's: a row each, a
// rate and the editions it is for, picked in a dialog both share. They are kept as rate:SET|SET items joined
// by commas, as parseCustomEditionRates in search.go reads them.
(function () {
    'use strict';

    // validRate takes 0, which skips the editions.
    function validRate(v) {
        var n = Number(v);
        return String(v).trim() !== '' && isFinite(n) && n >= 0;
    }

    // parse drops what the server drops: an item at no valid rate, or
    // naming no edition.
    function parse(raw) {
        return String(raw || '').split(',').map(function (item) {
            var parts = item.split(':');
            return { rate: parts[0], codes: (parts[1] || '').split('|').filter(Boolean) };
        }).filter(function (g) { return validRate(g.rate) && g.codes.length > 0; });
    }

    // format writes numbers plainly, so no comma or colon gets in.
    function format(groups) {
        return groups.filter(function (g) { return validRate(g.rate) && g.codes.length > 0; }).map(function (g) {
            return Number(g.rate) + ':' + g.codes.join('|');
        }).join(',');
    }

    // assign gives codes to the group at index at, or to a new one at rate 0
    // past the last, and takes them from the others: an edition has one
    // rate. A group left with none goes.
    function assign(groups, at, codes) {
        var out = groups.map(function (g, i) {
            if (i === at) return { rate: g.rate, codes: codes };
            return { rate: g.rate, codes: g.codes.filter(function (c) { return codes.indexOf(c) < 0; }) };
        });
        if (at >= groups.length) out.push({ rate: '0', codes: codes });
        return out.filter(function (g) { return g.codes.length > 0; });
    }

    // summary counts first: a long row is cut at its end.
    function summary(names) {
        return (names.length === 1 ? '1 edition: ' : names.length + ' editions: ') + names.join(', ');
    }

    // view is what settings.js binds: load draws the rows of a value and
    // serialize reads them back. The button that adds one is before the
    // container, beside the rules' own.
    function view(container) {
        var add = container.previousElementSibling;
        var dialog = document.querySelector('.custom-editions-dialog');
        var picker = dialog.querySelector('.editions-picker');
        var search = picker.querySelector('.editions-picker-search input');
        var groups = [];
        // The group the open dialog picks for
        var at = 0;

        var names = {};
        picker.querySelectorAll('.editions-grid label').forEach(function (l) { names[l.dataset.code] = l.dataset.name; });

        function changed() {
            draw();
            container.dispatchEvent(new Event('change', { bubbles: true }));
        }

        function open(index) {
            at = index;
            window.EditionsPicker.load(picker, groups[at] ? groups[at].codes.join(',') : '');
            search.value = '';
            search.dispatchEvent(new Event('input'));
            dialog.onpick = function (codes) {
                groups = assign(groups, at, codes);
                changed();
                // The rows are new, so the button that opened the dialog is gone
                (container.querySelectorAll('.custom-editions-pick')[at] || add).focus();
            };
            dialog.showModal();
            dialog.scrollTop = 0;
        }

        function button(className, text, label) {
            var b = document.createElement('button');
            b.type = 'button';
            b.className = 'settings-btn ' + className;
            b.textContent = text;
            b.setAttribute('aria-label', label);
            return b;
        }

        function rowOf(group, index) {
            var row = document.createElement('div');
            row.className = 'custom-editions-row';

            var rate = document.createElement('input');
            rate.type = 'text';
            rate.className = 'settings-inline-num';
            rate.value = group.rate;
            rate.setAttribute('aria-label', 'Buy rate for these editions, 0 to skip them');
            rate.title = '0 skips these editions';
            rate.addEventListener('input', function () {
                // A rate left blank or invalid saves as the last valid one,
                // as a rule without a rate is dropped with its editions
                if (validRate(rate.value)) {
                    group.rate = rate.value;
                    rate.removeAttribute('aria-invalid');
                } else {
                    rate.setAttribute('aria-invalid', 'true');
                }
            });

            var list = group.codes.map(function (c) { return names[c] || c; });
            var pick = button('custom-editions-pick', summary(list), 'Change ' + summary(list));
            pick.title = list.join('\n');
            pick.addEventListener('click', function () { open(index); });

            var remove = button('custom-editions-remove', '×', 'Remove edition rule');
            remove.setAttribute('data-track', 'ui.settings.custom_rule');
            remove.setAttribute('data-track-value', 'remove_editions');
            remove.addEventListener('click', function () {
                groups.splice(index, 1);
                changed();
            });

            row.append(rate, pick, remove);
            return row;
        }

        function draw() {
            container.querySelectorAll('.custom-editions-row').forEach(function (r) { r.remove(); });
            groups.forEach(function (g, i) { container.appendChild(rowOf(g, i)); });
        }

        add.addEventListener('click', function () { open(groups.length); });
        wireDialog(dialog, picker);

        return {
            load: function (value) { groups = parse(value); draw(); },
            serialize: function () { return format(groups); },
        };
    }

    // wireDialog wires the dialog once for both lists: Done hands what is
    // picked to the one that opened it, its onpick.
    function wireDialog(dialog, picker) {
        if (dialog.dataset.wired) return;
        dialog.dataset.wired = '1';
        window.EditionsPicker.init(picker);
        dialog.querySelector('[data-role="editions-cancel"]').addEventListener('click', function () { dialog.close(); });
        dialog.querySelector('[data-role="editions-done"]').addEventListener('click', function () {
            var picked = window.EditionsPicker.serialize(picker).split(',').filter(Boolean);
            dialog.close();
            dialog.onpick(picked);
        });
        // Escape closes the dialog alone, not the settings under it
        dialog.addEventListener('keydown', function (e) { if (e.key === 'Escape') e.stopPropagation(); });
    }

    window.CustomEditions = { parse: parse, format: format, assign: assign, summary: summary, view: view };
})();
