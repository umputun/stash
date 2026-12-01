let lastOpener = null;

function getActiveModal() {
    const confirmModal = document.getElementById('confirm-modal');
    if (confirmModal && confirmModal.classList.contains('active')) {
        return confirmModal;
    }
    const mainModal = document.getElementById('main-modal');
    if (mainModal && mainModal.classList.contains('active')) {
        return mainModal;
    }
    return null;
}

function getFocusable(container) {
    return Array.from(container.querySelectorAll(
        'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'
    )).filter(function(el) {
        return el.offsetParent !== null;
    });
}

function syncBackgroundInert() {
    const shell = document.getElementById('app-shell');
    if (!shell) return;
    shell.inert = getActiveModal() !== null;
}

function focusModal(modal) {
    if (!modal) return;
    const auto = modal.querySelector('[autofocus]');
    if (auto && !auto.disabled) {
        auto.focus();
        return;
    }
    const focusable = getFocusable(modal);
    if (focusable.length > 0) {
        focusable[0].focus();
    }
}

function restoreFocus() {
    const opener = lastOpener;
    lastOpener = null;
    if (opener && opener.isConnected && typeof opener.focus === 'function') {
        opener.focus();
        return;
    }
    const search = document.querySelector('input[name="search"]');
    if (search) {
        search.focus();
    }
}

function showModal(id) {
    const modal = document.getElementById(id);
    if (!modal) return;
    const wasAnyOpen = getActiveModal() !== null;
    if (!wasAnyOpen && document.activeElement && document.activeElement !== document.body) {
        lastOpener = document.activeElement;
    }
    modal.classList.add('active');
    syncBackgroundInert();
    focusModal(modal);
}

function hideModal(id) {
    const modal = document.getElementById(id);
    if (!modal) return;
    modal.classList.remove('active');
    syncBackgroundInert();
    const active = getActiveModal();
    if (active) {
        focusModal(active);
    } else {
        restoreFocus();
    }
}

function hideAllModals() {
    document.querySelectorAll('.modal-backdrop').forEach(function(modal) {
        modal.classList.remove('active');
    });
    syncBackgroundInert();
    restoreFocus();
}

document.addEventListener('click', function(e) {
    if (!e.target.classList.contains('modal-backdrop')) return;
    if (e.target.id === 'confirm-modal') {
        hideModal('confirm-modal');
        return;
    }
    const modalContent = e.target.querySelector('#modal-content');
    if (modalContent && modalContent.querySelector('form')) {
        return;
    }
    hideModal(e.target.id);
});

document.addEventListener('keydown', function(e) {
    const activeModal = getActiveModal();
    if (!activeModal) return;

    if (e.key === 'Escape') {
        if (activeModal.id === 'confirm-modal') {
            hideModal('confirm-modal');
            return;
        }
        const modalContent = activeModal.querySelector('#modal-content');
        if (modalContent && modalContent.querySelector('form')) {
            return;
        }
        hideModal(activeModal.id);
        return;
    }

    if (e.key === 'Tab') {
        const focusable = getFocusable(activeModal);
        if (focusable.length === 0) return;
        const first = focusable[0];
        const last = focusable[focusable.length - 1];
        if (e.shiftKey && (document.activeElement === first || !activeModal.contains(document.activeElement))) {
            e.preventDefault();
            last.focus();
        } else if (!e.shiftKey && (document.activeElement === last || !activeModal.contains(document.activeElement))) {
            e.preventDefault();
            first.focus();
        }
    }
});

function showConfirmDelete(key, deleteUrl) {
    const modal = document.getElementById('confirm-modal');
    const keySpan = document.getElementById('confirm-key');
    const confirmBtn = document.getElementById('confirm-delete-btn');

    if (modal && keySpan && confirmBtn) {
        keySpan.textContent = key;
        confirmBtn.setAttribute('hx-delete', deleteUrl);
        htmx.process(confirmBtn);
        showModal('confirm-modal');
    }
}

const EXPLICIT_LIST_CONTROLS = '#secrets-filter-group button, #cards-sort-control select, #cards-sort-control button, #pagination button[hx-get], #keys-table .th-sort, #view-mode-btn';

let activeExplicitXhr = null;
let pendingSearch = false;

function abortSearch() {
    const search = document.getElementById('search-input');
    if (search) {
        htmx.trigger(search, 'htmx:abort');
    }
}

function setListBusy(busy) {
    const table = document.getElementById('keys-table');
    if (table) {
        table.classList.toggle('list-busy', busy);
        if (busy) {
            table.setAttribute('aria-busy', 'true');
        } else {
            table.removeAttribute('aria-busy');
        }
    }
    if (busy) {
        document.querySelectorAll(EXPLICIT_LIST_CONTROLS).forEach(function(el) {
            if (!el.disabled) {
                el.disabled = true;
                el.setAttribute('data-list-busy', '1');
            }
        });
        return;
    }
    document.querySelectorAll('[data-list-busy="1"]').forEach(function(el) {
        el.disabled = false;
        el.removeAttribute('data-list-busy');
    });
}

function flushPendingSearch() {
    if (activeExplicitXhr || !pendingSearch) return;
    pendingSearch = false;
    const search = document.getElementById('search-input');
    if (search) {
        htmx.trigger(search, 'search');
    }
}

// keep one explicit list transition in flight; defer search until it settles and leave writes outside read cancellation
document.body.addEventListener('htmx:beforeRequest', function(evt) {
    const target = evt.detail.target;
    if (!target || target.id !== 'keys-table') return;
    const elt = evt.detail.elt;
    const verb = ((evt.detail.requestConfig && evt.detail.requestConfig.verb) || '').toLowerCase();

    if (elt && elt.id === 'search-input') {
        if (activeExplicitXhr) {
            evt.preventDefault();
            pendingSearch = true;
        }
        return;
    }

    abortSearch();
    pendingSearch = false;

    const isExplicitTransition = (elt && elt.id === 'view-mode-btn') || verb === 'get';
    if (isExplicitTransition) {
        if (activeExplicitXhr) {
            evt.preventDefault();
            return;
        }
        activeExplicitXhr = evt.detail.xhr;
        activeExplicitXhr._listKind = elt && elt.id === 'view-mode-btn' ? 'viewMode' : 'explicitRead';
        setListBusy(true);
        return;
    }

    if (activeExplicitXhr && activeExplicitXhr._listKind === 'explicitRead') {
        const prev = activeExplicitXhr;
        activeExplicitXhr = null;
        setListBusy(false);
        prev.abort();
    }
});

document.body.addEventListener('htmx:afterRequest', function(evt) {
    const xhr = evt.detail.xhr;
    if (xhr && xhr === activeExplicitXhr) {
        activeExplicitXhr = null;
        setListBusy(false);
        queueMicrotask(flushPendingSearch);
    }

    // validation and conflicts return 200 with an updated form
    if (evt.detail.successful) {
        const trigger = evt.detail.elt;
        const retarget = xhr && xhr.getResponseHeader('HX-Retarget');
        if (trigger && trigger.hasAttribute('data-close-modal') && retarget !== '#modal-content') {
            hideAllModals();
        }
    }
});

document.body.addEventListener('htmx:afterSwap', function(evt) {
    const target = evt.detail.target;
    if (target && target.id === 'modal-content') {
        showModal('main-modal');
    }
});
