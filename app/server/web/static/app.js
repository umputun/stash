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
        opener.focus({ preventScroll: true });
        return;
    }
    const search = document.querySelector('input[name="search"]');
    if (search) {
        search.focus({ preventScroll: true });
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
let pendingListRefresh = false;
let prefPostGen = 0;
let lastBusyFocusId = null;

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
        const active = document.activeElement;
        if (active && active.id && active.matches && active.matches(EXPLICIT_LIST_CONTROLS)) {
            lastBusyFocusId = active.id;
        }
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
    if (lastBusyFocusId) {
        const restoreId = lastBusyFocusId;
        lastBusyFocusId = null;
        if (!document.activeElement || document.activeElement === document.body) {
            const next = document.getElementById(restoreId);
            if (next && !next.disabled && typeof next.focus === 'function') {
                next.focus({ preventScroll: true });
            }
        }
    }
}

function refreshCurrentList() {
    const search = document.getElementById('search-input');
    if (!search) return;
    const endpoint = search.getAttribute('hx-get');
    if (!endpoint) return;
    const params = new URLSearchParams();
    if (search.value) params.set('search', search.value);
    ['list-filter', 'list-sort', 'list-dir', 'current-page'].forEach(function(id) {
        const el = document.getElementById(id);
        if (el && el.name && el.value) params.set(el.name, el.value);
    });
    const qs = params.toString();
    htmx.ajax('GET', qs ? endpoint + '?' + qs : endpoint, { target: '#keys-table', swap: 'innerHTML' });
}

function flushPendingSearch() {
    if (activeExplicitXhr) return;
    if (pendingListRefresh) {
        pendingListRefresh = false;
        pendingSearch = false;
        refreshCurrentList();
        return;
    }
    if (!pendingSearch) return;
    pendingSearch = false;
    const search = document.getElementById('search-input');
    if (search) {
        htmx.trigger(search, 'search');
    }
}

function clearActiveExplicit(xhr) {
    if (!xhr || xhr !== activeExplicitXhr) return;
    if (xhr._listKind === 'prefPost' && xhr.status >= 200 && xhr.status < 300) {
        prefPostGen++;
    }
    activeExplicitXhr = null;
    setListBusy(false);
    queueMicrotask(flushPendingSearch);
}

// keep one explicit list transition in flight; defer search until it settles and leave writes/preference POSTs outside read cancellation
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

    const isExplicitPrefPost = Boolean(elt && elt.matches && elt.matches(EXPLICIT_LIST_CONTROLS) && verb === 'post');
    if (isExplicitPrefPost || verb === 'get') {
        if (activeExplicitXhr) {
            evt.preventDefault();
            return;
        }
        abortSearch();
        pendingSearch = false;
        const xhr = evt.detail.xhr;
        activeExplicitXhr = xhr;
        xhr._listKind = isExplicitPrefPost ? 'prefPost' : 'explicitRead';
        xhr.addEventListener('loadend', function() {
            queueMicrotask(function() { clearActiveExplicit(xhr); });
        });
        setListBusy(true);
        return;
    }

    abortSearch();
    pendingSearch = false;
    evt.detail.xhr._listKind = 'mutation';
    evt.detail.xhr._prefPostGen = prefPostGen;
    if (activeExplicitXhr && activeExplicitXhr._listKind === 'explicitRead') {
        const prev = activeExplicitXhr;
        activeExplicitXhr = null;
        setListBusy(false);
        prev.abort();
    }
});

// retire an overlapping explicit read before a mutation swap detaches its source element,
// and skip stale mutation swaps when a newer preference POST already changed list state
document.body.addEventListener('htmx:beforeSwap', function(evt) {
    const target = evt.detail.target;
    if (!target || target.id !== 'keys-table' || !evt.detail.shouldSwap) return;
    const xhr = evt.detail.xhr;
    if (!xhr || xhr._listKind !== 'mutation') return;
    if (xhr._prefPostGen !== prefPostGen) {
        evt.detail.shouldSwap = false;
        pendingListRefresh = true;
        queueMicrotask(flushPendingSearch);
        return;
    }
    if (activeExplicitXhr && activeExplicitXhr._listKind === 'explicitRead') {
        const prev = activeExplicitXhr;
        activeExplicitXhr = null;
        setListBusy(false);
        prev.abort();
        queueMicrotask(flushPendingSearch);
    }
});

document.body.addEventListener('htmx:afterRequest', function(evt) {
    const xhr = evt.detail.xhr;
    clearActiveExplicit(xhr);

    if (!evt.detail.successful && evt.detail.elt && evt.detail.elt.id === 'sort-select') {
        const listSort = document.getElementById('list-sort');
        if (listSort) {
            evt.detail.elt.value = listSort.value;
        }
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
    } else if (target && target.id === 'keys-table' && activeExplicitXhr) {
        setListBusy(true);
    }
});
