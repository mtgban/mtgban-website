// The admin's Invites tab: the form starts its features on the chosen
// tier's own, a page the tier opens ticked and fixed, and a page's options
// only open while it is ticked. A row's Edit loads its invite into the same
// form, and Copy link copies its link.
(function () {
    var config = window.BAN_INVITES || {};

    function has(obj, key) {
        return Object.prototype.hasOwnProperty.call(obj || {}, key);
    }

    function setOption(input, value) {
        if (input.type === 'checkbox') {
            input.checked = value === 'true';
        } else {
            input.value = value;
        }
    }

    // syncPage opens a page's options while its box is ticked.
    function syncPage(row) {
        var box = row.querySelector('input[name=invitePage]');
        row.querySelectorAll('input[data-option]').forEach(function (input) {
            input.disabled = !box.checked;
        });
    }

    // applyTier fills the features from the tier, then the invite's own
    // overrides on top of it when one is being edited.
    function applyTier(form, tiers, overrides) {
        var tier = form.querySelector('[name=inviteTier]').value;
        var values = (tiers || {})[tier] || {};
        form.querySelectorAll('.admin-invite-feature').forEach(function (row) {
            var page = row.getAttribute('data-page');
            var opened = has(values, page);
            var box = row.querySelector('input[name=invitePage]');
            box.checked = opened || has(overrides, page);
            box.disabled = opened;
            var options = values[page] || {};
            var own = (overrides || {})[page] || {};
            row.querySelectorAll('input[data-option]').forEach(function (input) {
                var key = input.getAttribute('data-option');
                setOption(input, has(own, key) ? own[key] : has(options, key) ? options[key] : '');
            });
            syncPage(row);
        });
    }

    // edit loads an invite into the form, or with none puts it back to
    // minting a new one.
    function edit(form, tiers, invite) {
        var field = function (name) { return form.querySelector('[name=' + name + ']'); };
        var keep = form.querySelector('[name=inviteOpenFor] option[value="0"]');
        var submit = form.querySelector('.admin-invite-mint');
        var cancel = form.querySelector('.admin-invite-cancel');
        var heading = document.getElementById('admin-invite-heading');
        if (invite) {
            field('inviteAction').value = 'edit';
            field('inviteCode').value = invite.code;
            field('inviteTier').value = invite.tier;
            field('inviteUses').value = invite.maxUses;
            field('inviteAccess').value = invite.accessDays;
            field('inviteNote').value = invite.note;
            keep.hidden = keep.disabled = false;
            field('inviteOpenFor').value = '0';
            submit.textContent = 'Save changes';
            submit.setAttribute('data-track-value', 'save');
            cancel.hidden = false;
            if (heading) {
                heading.textContent = 'Edit invite #' + invite.logID;
            }
            applyTier(form, tiers, invite.overrides);
            return;
        }
        form.reset();
        field('inviteAction').value = 'mint';
        field('inviteCode').value = '';
        keep.hidden = keep.disabled = true;
        submit.textContent = 'Mint invite';
        submit.setAttribute('data-track-value', 'mint');
        cancel.hidden = true;
        if (heading) {
            heading.textContent = 'New invite';
        }
        applyTier(form, tiers);
    }

    var form = document.getElementById('admin-invite-form');
    if (form) {
        form.querySelector('[name=inviteTier]').addEventListener('change', function () {
            applyTier(form, config.tiers);
        });
        form.querySelectorAll('input[name=invitePage]').forEach(function (box) {
            box.addEventListener('change', function () {
                syncPage(box.closest('.admin-invite-feature'));
            });
        });
        form.querySelector('.admin-invite-cancel').addEventListener('click', function () {
            edit(form, config.tiers, null);
        });
        applyTier(form, config.tiers);
    }

    document.querySelectorAll('[data-invite-edit]').forEach(function (button) {
        button.addEventListener('click', function () {
            edit(form, config.tiers, JSON.parse(button.getAttribute('data-invite-edit')));
            form.scrollIntoView({ block: 'start' });
        });
    });

    document.querySelectorAll('[data-invite-copy]').forEach(function (button) {
        button.addEventListener('click', function () {
            var link = button.getAttribute('data-invite-copy');
            if (!navigator.clipboard) {
                window.prompt('Invite link', link);
                return;
            }
            navigator.clipboard.writeText(link).then(function () {
                button.textContent = 'Copied';
            });
        });
    });

    window.AdminInvites = { applyTier: applyTier, edit: edit };
})();
