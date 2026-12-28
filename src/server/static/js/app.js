// Main Application JS - TEMPLATE.md Compliant (NO JS alerts)

// PWA support is progressive enhancement; every page remains usable without it.
let acceptedWorkerUpdate = false;
let updateReloading = false;
let workerUpdateTimeout = null;
const recoveryFlag = 'tachyonci_recovered';
const translations = {};
const submitButtonStates = new WeakMap();

const navigation = document.querySelector('.site-header .nav-links');
if (navigation && navigation.querySelectorAll('.nav-link').length > 1) {
    const menuCheckbox = document.getElementById('nav-toggle');
    const menuPanel = document.getElementById('nav-panel');
    const updateNavigationOverflow = () => {
        const collapsed = window.matchMedia('(min-width: 768px)').matches && navigation.scrollWidth > navigation.clientWidth;
        document.documentElement.classList.toggle('nav-collapsed', collapsed);
    };
    updateNavigationOverflow();
    window.addEventListener('resize', updateNavigationOverflow, { passive: true });
    if (menuCheckbox && menuPanel) {
        menuCheckbox.addEventListener('change', () => {
            if (menuCheckbox.checked) {
                menuPanel.querySelector('.nav-link')?.focus();
            } else {
                menuCheckbox.focus();
            }
        });
        document.addEventListener('keydown', event => {
            if (!menuCheckbox.checked) return;
            if (event.key === 'Escape') {
                menuCheckbox.checked = false;
                menuCheckbox.dispatchEvent(new Event('change'));
                return;
            }
            if (event.key !== 'Tab') return;
            const focusable = menuPanel.querySelectorAll('a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])');
            if (!focusable.length) return;
            const first = focusable[0];
            const last = focusable[focusable.length - 1];
            if (event.shiftKey && document.activeElement === first) {
                event.preventDefault();
                last.focus();
            } else if (!event.shiftKey && document.activeElement === last) {
                event.preventDefault();
                first.focus();
            }
        });
    }
}
document.querySelectorAll('meta[data-translation]').forEach(meta => {
    translations[meta.dataset.translation] = meta.content;
});

function setBusy(form, busy, submitter = null) {
    Array.from(form.elements).filter(element => element.type === 'submit').forEach(button => {
        if (busy) {
            if (submitButtonStates.has(button)) return;
            const state = {
                name: button.getAttribute('name'),
                value: button.value,
                text: button instanceof HTMLButtonElement ? button.textContent : '',
                holdWidth: button.style.getPropertyValue('--btn-hold-width'),
                proxy: null,
            };
            if (state.name && button === submitter) {
                state.proxy = document.createElement('input');
                state.proxy.type = 'hidden';
                state.proxy.name = state.name;
                state.proxy.value = state.value;
                state.proxy.dataset.submitterProxy = 'true';
                if (!form.contains(button)) state.proxy.setAttribute('form', form.id);
                button.parentNode.insertBefore(state.proxy, button.nextSibling);
                button.removeAttribute('name');
            }
            submitButtonStates.set(button, state);
            button.style.setProperty('--btn-hold-width', `${button.getBoundingClientRect().width}px`);
            button.setAttribute('aria-busy', 'true');
            button.setAttribute('aria-disabled', 'true');
            button.dataset.loadingText ||= 'Working...';
            if (button instanceof HTMLInputElement) button.value = button.dataset.loadingText;
            else button.textContent = button.dataset.loadingText;
        } else {
            const state = submitButtonStates.get(button);
            if (state) {
                if (state.name) button.setAttribute('name', state.name);
                if (button instanceof HTMLInputElement) button.value = state.value;
                else button.textContent = state.text;
                state.proxy?.remove();
                if (state.holdWidth) button.style.setProperty('--btn-hold-width', state.holdWidth);
                else button.style.removeProperty('--btn-hold-width');
                submitButtonStates.delete(button);
            }
            button.removeAttribute('aria-busy');
            button.removeAttribute('aria-disabled');
        }
    });
    if (busy) form.dataset.submitting = 'true';
    else delete form.dataset.submitting;
}

document.addEventListener('submit', event => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || form.method === 'dialog') return;
    if (form.dataset.submitting) {
        event.preventDefault();
        return;
    }
    setBusy(form, true, event.submitter);
}, true);

window.addEventListener('pageshow', event => {
    if (event.persisted) {
        document.querySelectorAll('form[data-submitting]').forEach(form => setBusy(form, false));
    }
});

function wasRecovered() {
    try { return sessionStorage.getItem(recoveryFlag) === '1'; } catch { return false; }
}

function setRecovered() {
    try { sessionStorage.setItem(recoveryFlag, '1'); } catch {}
}

function basePath() {
    const value = document.querySelector('meta[name="base-url"]')?.content || '';
    return value === '/' ? '' : value;
}

function clearRecovered() {
    try { sessionStorage.removeItem(recoveryFlag); } catch {}
}

async function showRecoveryFailure() {
    const fallback = {
        title: 'Offline',
        heading: 'You are offline',
        message: 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
        reload: 'Reload'
    };
    try {
        const cache = await caches.open('tachyonci-offline-strings');
        const response = await cache.match(`${basePath()}/offline-strings.json`) || await (await caches.open('casci-offline-strings')).match(`${basePath()}/offline-strings.json`);
        if (response) Object.assign(fallback, await response.json());
    } catch {}
    document.title = fallback.title;
    document.body.replaceChildren();
    const main = document.createElement('main');
    const heading = document.createElement('h1');
    heading.textContent = fallback.heading;
    const message = document.createElement('p');
    message.textContent = fallback.message;
    const reload = document.createElement('a');
    reload.href = window.location.href;
    reload.textContent = fallback.reload;
    main.append(heading, message, reload);
    document.body.appendChild(main);
}

async function recoverStuckPage() {
    if (wasRecovered()) {
        await showRecoveryFailure();
        return;
    }
    setRecovered();
    const cleanup = Promise.allSettled([
        caches.keys().then(keys => Promise.all(keys.map(key => caches.delete(key)))),
        navigator.serviceWorker?.getRegistrations().then(registrations => Promise.all(registrations.map(registration => registration.unregister())))
    ]);
    await Promise.race([cleanup, new Promise(resolve => window.setTimeout(resolve, 1000))]);
    window.location.reload();
}

if (document.readyState === 'complete') {
    clearRecovered();
} else {
    const bootWatchdog = window.setTimeout(recoverStuckPage, 10000);
    window.addEventListener('load', () => {
        window.clearTimeout(bootWatchdog);
        clearRecovered();
    }, { once: true });
}

function reloadAfterWorkerUpdate() {
    if (updateReloading) return;
    updateReloading = true;
    if (workerUpdateTimeout !== null) window.clearTimeout(workerUpdateTimeout);
    workerUpdateTimeout = null;
    window.location.reload();
}

function hasUnsavedFormChanges() {
    return Array.from(document.forms).some(form => Array.from(form.elements).some(field => {
        if (field.disabled || field.type === 'hidden' || field.type === 'submit' || field.type === 'button' || field.type === 'reset') return false;
        if (field.type === 'checkbox' || field.type === 'radio') return field.checked !== field.defaultChecked;
        if (field.tagName === 'SELECT') return Array.from(field.options).some(option => option.selected !== option.defaultSelected);
        return field.value !== field.defaultValue;
    }));
}

function showBuildUpdate() {
    if (document.querySelector('[data-build-update]')) return;
    const banner = document.createElement('aside');
    banner.className = 'site-banner site-banner-info';
    banner.dataset.buildUpdate = 'true';
    banner.setAttribute('role', 'status');
    const label = document.createElement('span');
    label.className = 'site-banner-text';
    label.textContent = translations['pwa.update_unsaved'];
    const reload = document.createElement('button');
    reload.className = 'btn btn-secondary btn-sm site-banner-dismiss';
    reload.type = 'button';
    reload.textContent = translations['pwa.update_reload'];
    reload.addEventListener('click', () => {
        setRecovered();
        window.location.reload();
    });
    banner.append(label, reload);
    document.body.appendChild(banner);
}

function handleBuildStamp(response) {
    const serverStamp = response.headers.get('X-Build');
    const pageStamp = document.querySelector('meta[name="build-stamp"]')?.content;
    if (!serverStamp || !pageStamp || serverStamp === pageStamp) return;
    if (hasUnsavedFormChanges()) {
        showBuildUpdate();
        return;
    }
    if (!wasRecovered()) {
        setRecovered();
        window.setTimeout(() => window.location.reload(), 0);
    }
}

const nativeFetch = window.fetch.bind(window);
window.fetch = async (input, options = {}) => {
    const controller = new AbortController();
    const requestSignal = options.signal || (input instanceof Request ? input.signal : null);
    const abortFromRequest = () => controller.abort(requestSignal.reason);
    if (requestSignal?.aborted) abortFromRequest();
    else requestSignal?.addEventListener('abort', abortFromRequest, { once: true });
    const timeout = window.setTimeout(() => controller.abort(new DOMException('Request timed out', 'TimeoutError')), 30000);
    try {
        const response = await nativeFetch(input, { ...options, signal: controller.signal });
        handleBuildStamp(response);
        return response;
    } finally {
        window.clearTimeout(timeout);
        requestSignal?.removeEventListener('abort', abortFromRequest);
    }
};

document.querySelectorAll('#cookie-consent form').forEach(form => {
    form.addEventListener('submit', async event => {
        event.preventDefault();
        const submitter = event.submitter;
        const formData = new FormData(form);
        if (submitter?.name) formData.append(submitter.name, submitter.value);
        let nativeFallback = false;
        try {
            const response = await fetch(form.action, { method: 'POST', body: formData, credentials: 'same-origin' });
            if (response.ok) {
                document.getElementById('cookie-consent')?.remove();
                return;
            }
        } catch {
            setBusy(form, false);
            nativeFallback = true;
            form.dataset.nativeFallback = 'true';
            if (submitter) form.requestSubmit(submitter);
            else form.requestSubmit();
        } finally {
            if (!nativeFallback) setBusy(form, false);
        }
    });
});

document.querySelectorAll('[data-js-cookie-preferences]').forEach(link => {
    link.addEventListener('click', event => {
        const dialog = document.getElementById('cookie-preferences-modal');
        if (dialog?.showModal) {
            event.preventDefault();
            dialog.showModal();
        }
    });
});

function isInstalledApp() {
    return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
}

function updateApp() {
    if (acceptedWorkerUpdate) return;
    acceptedWorkerUpdate = true;
    workerUpdateTimeout = window.setTimeout(reloadAfterWorkerUpdate, 5000);
    navigator.serviceWorker.ready.then(registration => {
        if (registration.waiting) {
            registration.waiting.postMessage({ type: 'SKIP_WAITING' });
        } else {
            reloadAfterWorkerUpdate();
        }
    }).catch(reloadAfterWorkerUpdate);
}

function showUpdateNotification(registration) {
    if (!isInstalledApp()) {
        if (registration.waiting) registration.waiting.postMessage({ type: 'SKIP_WAITING' });
        return;
    }
    const dock = document.getElementById('banner-dock');
    if (!dock || dock.querySelector('[data-update-banner]')) return;
    const labels = dock.dataset;
    const banner = document.createElement('div');
    banner.className = 'site-banner site-banner-info';
    banner.setAttribute('data-update-banner', '');
    const label = document.createElement('span');
    label.className = 'site-banner-text';
    label.textContent = labels.updateAvailable;
    const updateButton = document.createElement('button');
    updateButton.type = 'button';
    updateButton.className = 'btn btn-primary btn-sm';
    updateButton.textContent = labels.updateNow;
    updateButton.addEventListener('click', updateApp);
    const laterButton = document.createElement('button');
    laterButton.type = 'button';
    laterButton.className = 'btn btn-secondary btn-sm';
    laterButton.textContent = labels.updateLater;
    laterButton.addEventListener('click', () => banner.remove());
    banner.append(label, updateButton, laterButton);
    dock.appendChild(banner);
}

if ('serviceWorker' in navigator) {
    navigator.serviceWorker.addEventListener('controllerchange', () => {
        if (acceptedWorkerUpdate) reloadAfterWorkerUpdate();
    });
    window.addEventListener('load', async () => {
        try {
            const stamp = document.querySelector('meta[name="build-stamp"]')?.content || 'unknown';
            const strings = {
                lang: document.documentElement.lang || 'en',
                dir: document.documentElement.dir || 'ltr',
                title: document.querySelector('meta[name="offline-title"]')?.content || 'Offline',
                heading: document.querySelector('meta[name="offline-heading"]')?.content || 'You are offline',
                message: document.querySelector('meta[name="offline-message"]')?.content || 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
                unavailable_title: document.querySelector('meta[name="offline-unavailable-title"]')?.content || 'Unavailable',
                unavailable_heading: document.querySelector('meta[name="offline-unavailable-heading"]')?.content || 'This page could not be loaded',
                unavailable_message: document.querySelector('meta[name="offline-unavailable-message"]')?.content || 'The site did not respond. It may be restarting; this page tries again automatically.',
                reload: document.querySelector('meta[name="offline-reload"]')?.content || 'Reload'
            };
            const root = basePath();
            caches.open('tachyonci-offline-strings').then(cache => cache.put(`${root}/offline-strings.json`, new Response(JSON.stringify(strings), { headers: { 'Content-Type': 'application/json' } }))).catch(() => {});
            const registration = await navigator.serviceWorker.register(`${root}/sw.js?v=` + encodeURIComponent(stamp), { scope: `${root}/` });
            const update = () => registration.update().catch(() => {});
            const variant = document.querySelector('meta[name="offline-variant"]')?.content;
            const worker = navigator.serviceWorker.controller || registration.active;
            if (variant && worker) worker.postMessage({ type: 'OFFLINE_VARIANT', variant });
            const check = worker => worker?.addEventListener('statechange', () => {
                if (worker.state === 'installed' && navigator.serviceWorker.controller) showUpdateNotification(registration);
            });
            check(registration.installing);
            registration.addEventListener('updatefound', () => check(registration.installing));
            if (registration.waiting && navigator.serviceWorker.controller) showUpdateNotification(registration);
            update();
            document.addEventListener('visibilitychange', () => {
                if (document.visibilityState === 'visible') update();
            });
            window.addEventListener('online', update);
            window.setInterval(update, 60 * 60 * 1000);
        } catch (error) {
            console.error('Service worker registration failed:', error);
        }
    });
}

let deferredInstallPrompt = null;
const installAction = document.querySelector('[data-install-action]');
if (installAction) {
    window.addEventListener('beforeinstallprompt', event => {
        event.preventDefault();
        deferredInstallPrompt = event;
        installAction.hidden = false;
    });
    installAction.addEventListener('click', async () => {
        if (!deferredInstallPrompt) return;
        await deferredInstallPrompt.prompt();
        await deferredInstallPrompt.userChoice;
        deferredInstallPrompt = null;
        installAction.hidden = true;
    });
    window.addEventListener('appinstalled', () => {
        deferredInstallPrompt = null;
        installAction.hidden = true;
    });
}

// Route prefixes are operator-configurable (server.api_version, server.admin_path),
// so they are published as meta tags by head.tmpl rather than hardcoded here.
function metaContent(name, fallback) {
    const tag = document.querySelector(`meta[name="${name}"]`);
    return tag && tag.content ? tag.content : fallback;
}

function apiBase() {
    return `${basePath()}/api/` + metaContent('api-version', 'v1') + '/server';
}

function adminPath() {
    return metaContent('admin-path', 'administration');
}

async function copyValue(button) {
    const value = button.dataset.copyTarget ? document.getElementById(button.dataset.copyTarget) : null;
    const text = button.dataset.copy ?? (value && ('value' in value ? value.value : value.textContent));
    if (text == null) return;
    const status = document.getElementById(`${button.dataset.copyTarget}-copy-status`);
    const label = button.querySelector('.copy-text');
    const originalText = label ? label.textContent : button.textContent;
    const feedback = button.dataset.copiedLabel || translations['frontend.copy_success'];
    if (button.copyFeedbackTimer) window.clearTimeout(button.copyFeedbackTimer);
    button.copyFeedbackTimer = null;
    button.classList.remove('is-copied');
    const showFeedback = message => {
        if (label) label.textContent = message;
        else button.textContent = message;
    };
    const restoreFeedback = () => showFeedback(originalText);
    const scheduleRestore = () => {
        button.copyFeedbackTimer = window.setTimeout(() => {
            button.classList.remove('is-copied');
            restoreFeedback();
            button.copyFeedbackTimer = null;
        }, 2000);
    };
    try {
        await navigator.clipboard.writeText(text);
        button.classList.add('is-copied');
        showFeedback(feedback);
        scheduleRestore();
        if (status) status.textContent = translations['frontend.copy_success'];
    } catch {
        value?.focus?.();
        if (value && 'select' in value) value.select();
        showFeedback(button.dataset.copyFailedLabel || translations['frontend.copy_manual']);
        scheduleRestore();
        if (status) status.textContent = translations['frontend.copy_manual'];
    }
}

// Initialize on DOMContentLoaded
document.addEventListener('DOMContentLoaded', () => {
    // Auto-hide toasts after 5 seconds
    setTimeout(() => {
        document.querySelectorAll('.toast').forEach(toast => {
            if (!toast.hasAttribute('data-persist')) {
                toast.remove();
            }
        });
    }, 5000);
});

// Delegated dispatcher for controls that previously carried onclick attributes.
// The Content-Security-Policy allows only nonced script, so inline handlers
// would never fire.
document.addEventListener('click', (e) => {
    const copyButton = e.target.closest('[data-js-copy]');
    if (copyButton) {
        void copyValue(copyButton);
        return;
    }
    const target = e.target.closest('[data-js-action]');
    if (!target) return;

    switch (target.dataset.jsAction) {
        case 'toast-close':
            dismissToast(target.closest('.toast').id);
            break;
        default:
            break;
    }
});

document.querySelectorAll('.site-banner .site-banner-dismiss').forEach((form) => {
    form.addEventListener('submit', async event => {
        if (form.dataset.nativeFallback) {
            delete form.dataset.nativeFallback;
            return;
        }
        event.preventDefault();
        const banner = form.closest('.site-banner');
        if (!banner) return;
        const submitter = event.submitter;
        const formData = new FormData(form);
        if (submitter?.name) formData.append(submitter.name, submitter.value);
        let nativeFallback = false;
        try {
            const response = await fetch(form.action, { method: 'POST', body: formData, credentials: 'same-origin' });
            if (response.ok) banner.remove();
        } catch {
            setBusy(form, false);
            nativeFallback = true;
            form.dataset.nativeFallback = 'true';
            if (submitter) form.requestSubmit(submitter);
            else form.requestSubmit();
        } finally {
            if (!nativeFallback) setBusy(form, false);
        }
    });
});


// Page enhancements use the shared application script.

if (document.getElementById('passkey-login')) {
(() => {
          const button = document.getElementById('passkey-login');
          const error = document.getElementById('passkey-login-error');
          const b64 = value => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
          const unb64 = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((value.length + 3) % 4)), c => c.charCodeAt(0));
          button.addEventListener('click', async () => {
            const username = document.getElementById('login-username').value.trim();
            if (!username) { error.textContent = translations['frontend.passkey_username_required']; error.hidden = false; return; }
            button.disabled = true;
            try {
              const start = await fetch('/server/auth/passkey/challenge', {method: 'POST', headers: {'Content-Type': 'application/json', 'Accept': 'application/json', 'Accept-Language': document.documentElement.lang}, body: JSON.stringify({username})});
              const envelope = await start.json();
              const challenge = envelope.data || envelope;
              if (!start.ok) throw new Error(envelope.message || translations['frontend.passkey_signin_unavailable']);
              challenge.options.publicKey.challenge = unb64(challenge.options.publicKey.challenge);
              if (challenge.options.publicKey.allowCredentials) challenge.options.publicKey.allowCredentials.forEach(item => item.id = unb64(item.id));
              const credential = await navigator.credentials.get(challenge.options);
              const response = credential.response;
              const finish = await fetch('/server/auth/passkey/verify', {method: 'POST', headers: {'Content-Type': 'application/json', 'Accept': 'application/json', 'Accept-Language': document.documentElement.lang}, body: JSON.stringify({challenge_token: challenge.challenge_token, id: credential.id, rawId: b64(credential.rawId), type: credential.type, response: {authenticatorData: b64(response.authenticatorData), clientDataJSON: b64(response.clientDataJSON), signature: b64(response.signature), userHandle: response.userHandle ? b64(response.userHandle) : ''}})});
              if (!finish.ok) { const result = await finish.json(); throw new Error(result.message || translations['frontend.passkey_signin_failed']); }
              location.href = button.dataset.successPath;
            } catch (e) { error.textContent = e.message || translations['frontend.passkey_signin_failed']; error.hidden = false; button.disabled = false; }
          });
        })();
}

(() => {
      const form = document.getElementById('user-passkey-form');
      if (!form) return;
      const message = document.getElementById('passkey-message');
      const recovery = document.getElementById('passkey-recovery');
      const csrf = form.querySelector('[name="csrf_token"]').value;
      const endpoint = '/users/security/passkeys/registration/';
      const decode = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((value.length + 3) % 4)), c => c.charCodeAt(0));
      const encode = value => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
      const request = async (step, body) => {
        const response = await fetch(endpoint + step, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf, 'Accept': 'application/json', 'Accept-Language': document.documentElement.lang}, body: JSON.stringify(body)});
        const envelope = await response.json();
        if (!response.ok) throw new Error(envelope.message || translations['user_security.js_request_failed']);
        return envelope.data || envelope;
      };
      form.addEventListener('submit', async event => {
        event.preventDefault();
        const button = form.querySelector('button[type="submit"]');
        button.disabled = true;
        message.hidden = true;
        try {
          if (!window.PublicKeyCredential) throw new Error(translations['user_security.js_browser_unsupported']);
          const name = document.getElementById('passkey-name').value.trim();
          const start = await request('start', {current_password: document.getElementById('passkey-password').value});
          start.options.publicKey.challenge = decode(start.options.publicKey.challenge);
          start.options.publicKey.user.id = decode(start.options.publicKey.user.id);
          const credential = await navigator.credentials.create(start.options);
          const result = await request('complete', {challenge_id: start.challenge_id, name, credential: {id: credential.id, rawId: encode(credential.rawId), type: credential.type,
            response: {clientDataJSON: encode(credential.response.clientDataJSON), attestationObject: encode(credential.response.attestationObject), transports: credential.response.getTransports ? credential.response.getTransports() : []}}});
          if (result.acknowledgement_id) {
            document.getElementById('passkey-ack-id').value = result.acknowledgement_id;
            const list = document.getElementById('passkey-recovery-codes');
            list.replaceChildren(...result.recovery_keys.map(code => { const item = document.createElement('li'); const value = document.createElement('code'); value.textContent = code; item.appendChild(value); return item; }));
            recovery.hidden = false;
          } else location.reload();
        } catch (error) { message.textContent = error.message || translations['user_security.js_registration_failed']; message.className = 'alert alert-error'; message.hidden = false; }
        finally { button.disabled = false; }
      });
    })();

(() => {
    const forms = document.querySelectorAll('form[data-admin-reauth-form]');
    if (!forms.length) return;
    const decode = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((value.length + 3) % 4)), char => char.charCodeAt(0));
    const encode = value => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    forms.forEach(form => {
      form.addEventListener('submit', async event => {
        const totp = form.querySelector('[name="totp_code"]');
        const challengeID = form.querySelector('[name="passkey_challenge_id"], [name="challenge_id"]');
        const proof = form.querySelector('[name="passkey_credential"], [name="credential"]');
        if (form.dataset.passkeyEnabled !== 'true' || (totp && totp.value.trim()) || (challengeID.value && proof.value)) return;
        event.preventDefault();
        const button = form.querySelector('button[type="submit"]');
        const error = form.querySelector('[data-admin-reauth-error]');
        const csrf = form.querySelector('[name="csrf_token"]').value;
        button.disabled = true;
        error.hidden = true;
        try {
          if (!window.PublicKeyCredential) throw new Error(totp ? translations['frontend.passkey_proof_prompt'] : translations['user_security.passkey_recovery_no_javascript']);
          const response = await fetch(form.dataset.passkeyChallengeUrl, {method: 'POST', credentials: 'same-origin', headers: {'Accept': 'application/json', 'Accept-Language': document.documentElement.lang, 'X-CSRF-Token': csrf}});
          const envelope = await response.json();
          if (!response.ok) throw new Error(envelope.message || translations['frontend.passkey_verification_unavailable']);
          const challenge = envelope.data || envelope;
          const options = challenge.public_key.publicKey || challenge.public_key;
          options.challenge = decode(options.challenge);
          if (options.allowCredentials) options.allowCredentials = options.allowCredentials.map(item => ({...item, id: decode(item.id)}));
          const credential = await navigator.credentials.get({publicKey: options});
          challengeID.value = challenge.challenge_id;
          proof.value = JSON.stringify({id: credential.id, rawId: encode(credential.rawId), type: credential.type, response: {
            authenticatorData: encode(credential.response.authenticatorData), clientDataJSON: encode(credential.response.clientDataJSON),
            signature: encode(credential.response.signature), userHandle: credential.response.userHandle ? encode(credential.response.userHandle) : null
          }, clientExtensionResults: credential.getClientExtensionResults()});
          form.requestSubmit(button);
        } catch (cause) {
          error.textContent = cause.message || translations['frontend.passkey_verification_failed'];
          error.hidden = false;
        } finally {
          button.disabled = false;
        }
      });
    });
  })();

(() => {
    const form = document.querySelector('form[action$="/users/settings/email/account"]');
    if (!form) return;
    const proof = document.getElementById('account-email-passkey-proof');
    const challengeID = document.getElementById('account-email-passkey-challenge');
    const error = document.getElementById('account-email-passkey-error');
    const csrf = form.querySelector('[name="csrf_token"]').value;
    const endpoint = form.dataset.passkeyChallengeUrl;
    const decode = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((value.length + 3) % 4)), char => char.charCodeAt(0));
    const encode = value => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    form.addEventListener('submit', async event => {
      if (proof.value || document.getElementById('account-email-totp').value.trim()) return;
      event.preventDefault();
      const button = form.querySelector('button[type="submit"]');
      button.disabled = true;
      error.hidden = true;
      try {
        if (!window.PublicKeyCredential) throw new Error(translations['frontend.passkey_proof_prompt']);
        const response = await fetch(endpoint, {method: 'POST', credentials: 'same-origin', headers: {'Accept': 'application/json', 'Accept-Language': document.documentElement.lang, 'X-CSRF-Token': csrf}});
        const envelope = await response.json();
        if (!response.ok) throw new Error(envelope.message || translations['frontend.passkey_verification_unavailable']);
        const challenge = envelope.data || envelope;
        const options = challenge.public_key.publicKey || challenge.public_key;
        options.challenge = decode(options.challenge);
        if (options.allowCredentials) options.allowCredentials = options.allowCredentials.map(item => ({...item, id: decode(item.id)}));
        const credential = await navigator.credentials.get({publicKey: options});
        challengeID.value = challenge.challenge_id;
        proof.value = JSON.stringify({id: credential.id, rawId: encode(credential.rawId), type: credential.type, response: {
          authenticatorData: encode(credential.response.authenticatorData), clientDataJSON: encode(credential.response.clientDataJSON),
          signature: encode(credential.response.signature), userHandle: credential.response.userHandle ? encode(credential.response.userHandle) : null
        }, clientExtensionResults: credential.getClientExtensionResults()});
        form.requestSubmit(button);
      } catch (cause) {
        error.textContent = cause.message || translations['frontend.passkey_verification_failed'];
        error.hidden = false;
      } finally {
        button.disabled = false;
      }
    });
  })();

if (document.getElementById('passkey-register')) {
(() => {
          const button = document.getElementById('passkey-register');
          const error = document.getElementById('passkey-error');
          const options = JSON.parse(document.getElementById('passkey-options').textContent);
          const token = button.dataset.challenge;
          const returnTo = button.dataset.returnTo;
          const name = button.dataset.name;
          const b64 = value => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
          button.addEventListener('click', async () => {
            button.disabled = true;
            try {
              options.publicKey.challenge = Uint8Array.from(atob(options.publicKey.challenge.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((options.publicKey.challenge.length + 3) % 4)), c => c.charCodeAt(0));
              options.publicKey.user.id = Uint8Array.from(atob(options.publicKey.user.id.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((options.publicKey.user.id.length + 3) % 4)), c => c.charCodeAt(0));
              const credential = await navigator.credentials.create(options);
              const response = credential.response;
              const result = await fetch(location.pathname.replace(/\/setup$/, '/register'), {
                method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': document.querySelector('#passkey-recovery-ack [name=csrf_token]').value, 'Accept': 'application/json', 'Accept-Language': document.documentElement.lang},
                body: JSON.stringify({name, return_to: returnTo, challenge_token: token, id: credential.id, rawId: b64(credential.rawId), type: credential.type,
                  response: {clientDataJSON: b64(response.clientDataJSON), attestationObject: b64(response.attestationObject), transports: response.getTransports ? response.getTransports() : []}})
              });
              const envelope = await result.json();
              const data = envelope.data || envelope;
              if (!result.ok) throw new Error(envelope.message || translations['frontend.passkey_registration_failed']);
              if (data.acknowledgment_required) {
                document.getElementById('passkey-register').hidden = true;
                document.getElementById('passkey-recovery-id').value = data.passkey.id;
                document.getElementById('passkey-recovery-ack-id').value = data.acknowledgement_id;
                const list = document.getElementById('passkey-recovery-codes');
                data.recovery_keys.forEach(code => { const item = document.createElement('li'); const value = document.createElement('code'); value.textContent = code; item.appendChild(value); list.appendChild(item); });
                document.getElementById('passkey-recovery').hidden = false;
              }
              else location.href = returnTo === 'setup' ? button.dataset.setupPath : button.dataset.profilePath;
            } catch (e) { error.textContent = e.message || translations['frontend.passkey_registration_failed']; error.hidden = false; button.disabled = false; }
          });
        })();
}

if (document.getElementById('passkey-second-factor')) {
(() => {
          const button = document.getElementById('passkey-second-factor');
          const error = document.getElementById('passkey-second-factor-error');
          const partialToken = document.querySelector('form [name=partial_token]').value;
          const b64 = value => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
          const unb64 = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((value.length + 3) % 4)), c => c.charCodeAt(0));
          button.addEventListener('click', async () => {
            button.disabled = true;
            try {
              const start = await fetch('/server/auth/passkey/challenge', {method: 'POST', headers: {'Content-Type': 'application/json', 'Accept': 'application/json', 'Accept-Language': document.documentElement.lang}, body: JSON.stringify({partial_token: partialToken})});
              const envelope = await start.json();
              const challenge = envelope.data || envelope;
              if (!start.ok) throw new Error(envelope.message || translations['frontend.passkey_verification_unavailable']);
              challenge.options.publicKey.challenge = unb64(challenge.options.publicKey.challenge);
              if (challenge.options.publicKey.allowCredentials) challenge.options.publicKey.allowCredentials.forEach(item => item.id = unb64(item.id));
              const credential = await navigator.credentials.get(challenge.options);
              const response = credential.response;
              const finish = await fetch('/server/auth/passkey/verify', {method: 'POST', headers: {'Content-Type': 'application/json', 'Accept': 'application/json', 'Accept-Language': document.documentElement.lang}, body: JSON.stringify({challenge_token: challenge.challenge_token, partial_token: partialToken, id: credential.id, rawId: b64(credential.rawId), type: credential.type, response: {authenticatorData: b64(response.authenticatorData), clientDataJSON: b64(response.clientDataJSON), signature: b64(response.signature), userHandle: response.userHandle ? b64(response.userHandle) : ''}})});
              if (!finish.ok) { const result = await finish.json(); throw new Error(result.message || translations['frontend.passkey_verification_failed']); }
              location.href = button.dataset.successPath;
            } catch (e) { error.textContent = e.message || translations['frontend.passkey_verification_failed']; error.hidden = false; button.disabled = false; }
          });
        })();
}




// Native dialog helpers. The markup and close behavior remain HTML-first.
function openModal(modalId) {
    const dialog = document.getElementById(modalId);
    if (dialog instanceof HTMLDialogElement && !dialog.open) dialog.showModal();
}

function closeModal(modalId) {
    const dialog = document.getElementById(modalId);
    if (dialog instanceof HTMLDialogElement && dialog.open) dialog.close();
}

document.addEventListener('click', event => {
    if (event.target instanceof HTMLDialogElement && event.target.open) {
        closeModal(event.target.id);
        return;
    }
    const trigger = event.target.closest('[data-js-action="dialog-open"], [data-js-action="dialog-close"]');
    if (!trigger) return;
    if (trigger.dataset.jsAction === 'dialog-open') openModal(trigger.dataset.target);
    if (trigger.dataset.jsAction === 'dialog-close') closeModal(trigger.dataset.target);
});

// Toast notifications use the durations declared on the server-rendered region.
const toastQueue = [];
const activeToasts = new Map();
let nextToastID = 0;

function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return null;

    const normalizedType = ['success', 'error', 'warning', 'info'].includes(type) ? type : 'info';
    const toastID = `toast-${++nextToastID}`;
    const item = { id: toastID, message: String(message), type: normalizedType };
    if (container.children.length >= 5) {
        toastQueue.push(item);
    } else {
        renderToast(container, item);
    }
    return toastID;
}

function renderToast(container, item) {
    const toast = document.createElement('div');
    toast.id = item.id;
    toast.className = `toast toast-${item.type}`;
    toast.dataset.type = item.type;
    toast.setAttribute('role', 'alert');
    toast.setAttribute('aria-live', 'polite');

    const icon = document.createElement('span');
    icon.className = 'toast-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.textContent = getToastIcon(item.type);

    const message = document.createElement('span');
    message.className = 'toast-message';
    message.textContent = item.message;

    const progress = document.createElement('span');
    progress.className = 'toast-progress';
    progress.setAttribute('aria-hidden', 'true');

    const close = document.createElement('button');
    close.className = 'toast-close';
    close.type = 'button';
    close.setAttribute('aria-label', translations['frontend.toast_dismiss']);
    close.dataset.jsAction = 'toast-close';
    close.textContent = '×';

    toast.append(icon, message, close, progress);
    container.prepend(toast);

    const duration = toastDuration(container, item.type);
    const state = { element: toast, timer: null, removeTimer: null, dismissing: false, remaining: duration, startedAt: 0 };
    activeToasts.set(item.id, state);
    if (duration > 0) startToastTimer(item.id, state);

    toast.addEventListener('mouseenter', () => pauseToastTimer(state));
    toast.addEventListener('mouseleave', () => resumeToastTimer(item.id, state));
    toast.addEventListener('click', (event) => {
        if (event.target.closest('button')) return;
        dismissToast(item.id);
    });
}

function toastDuration(container, type) {
    if (type === 'error') return 0;
    const attribute = type === 'warning' ? 'data-toast-warning-duration' : 'data-toast-duration';
    const seconds = Number.parseFloat(container.getAttribute(attribute) || '0');
    return Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : 0;
}

function startToastTimer(id, state) {
    if (state.remaining <= 0) return;
    state.startedAt = Date.now();
    state.timer = window.setTimeout(() => dismissToast(id), state.remaining);
}

function pauseToastTimer(state) {
    if (state.timer === null) return;
    window.clearTimeout(state.timer);
    state.timer = null;
    state.remaining = Math.max(0, state.remaining - (Date.now() - state.startedAt));
}

function resumeToastTimer(id, state) {
    if (state.timer === null) startToastTimer(id, state);
}

function dismissToast(id) {
    const state = activeToasts.get(id);
    if (!state) {
        const queuedIndex = toastQueue.findIndex((item) => item.id === id);
        if (queuedIndex >= 0) toastQueue.splice(queuedIndex, 1);
        return;
    }
    if (state.dismissing) return;
    state.dismissing = true;
    if (state.timer !== null) window.clearTimeout(state.timer);
    const finishRemoval = () => {
        if (activeToasts.get(id) !== state) return;
        if (state.removeTimer !== null) window.clearTimeout(state.removeTimer);
        state.element.remove();
        activeToasts.delete(id);

        const container = document.getElementById('toast-container');
        const next = toastQueue.shift();
        if (container && next) renderToast(container, next);
    };
    state.element.classList.add('toast-removing');
    state.element.addEventListener('animationend', (event) => {
        if (event.target === state.element) finishRemoval();
    }, { once: true });
    state.removeTimer = window.setTimeout(finishRemoval, 350);
}

function dismissAllToasts() {
    toastQueue.length = 0;
    for (const id of activeToasts.keys()) dismissToast(id);
}

function getToastIcon(type) {
    return { success: '✓', error: '✗', warning: '⚠', info: 'ℹ' }[type] || 'ℹ';
}

document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    const adminMenu = event.target.closest('details.admin-notification-menu[open], details.admin-online-menu[open], details.admin-profile-menu[open]');
    if (adminMenu) {
        adminMenu.open = false;
        adminMenu.querySelector('summary')?.focus();
        return;
    }
    const profileMenu = document.querySelector('.profile-menu[open]');
    if (profileMenu) {
        profileMenu.open = false;
        profileMenu.querySelector('summary')?.focus();
    }
    const top = document.querySelector('#toast-container .toast');
    if (top) dismissToast(top.id);
});

function initializeAdminNotificationMenu(menu) {
    if (typeof WebSocket === 'undefined') return;

    let socket;
    let retryTimer;
    let retryDelay = 1000;
    let stopped = false;

    const csrfToken = () => menu.closest('.admin-header')?.querySelector('.admin-profile-dropdown input[name="csrf_token"]')?.value || menu.closest('.site-header')?.querySelector('.profile-dropdown input[name="csrf_token"]')?.value || '';
    const submitRead = (form, id) => {
        if (!socket || socket.readyState !== WebSocket.OPEN) return false;
        socket.send(JSON.stringify({ type: 'read', id }));
        form.closest('.admin-notification-item')?.classList.remove('unread');
        form.remove();
        return true;
    };
    const updateCount = (rawCount) => {
        const count = Number(rawCount);
        if (!Number.isSafeInteger(count) || count < 0) return;
        menu.dataset.unreadCount = String(count);
        const summary = menu.querySelector('.admin-notification-button');
        if (!summary) return;
        let badge = summary.querySelector('.admin-notification-badge');
        if (count === 0) {
            badge?.remove();
            summary.setAttribute('aria-label', menu.dataset.notificationsLabel || '');
            menu.querySelectorAll('.admin-notification-item.unread').forEach((item) => {
                item.classList.remove('unread');
                item.querySelector('.admin-notification-read-form')?.remove();
            });
            menu.querySelector('.admin-notification-read-all-form')?.remove();
            return;
        }
        if (!badge) {
            badge = document.createElement('span');
            badge.className = 'admin-notification-badge';
            summary.append(badge);
        }
        badge.textContent = count > 9 ? '9+' : String(count);
        const category = new Intl.PluralRules(document.documentElement.lang || 'en').select(count);
        const template = menu.dataset[`unread${category[0].toUpperCase()}${category.slice(1)}`] || menu.dataset.unreadOther || '';
        summary.setAttribute('aria-label', template.replace('{count}', new Intl.NumberFormat(document.documentElement.lang || 'en').format(count)) || menu.dataset.notificationsLabel || '');
        const heading = menu.querySelector('.admin-notification-heading');
        if (heading && !heading.querySelector('.admin-notification-read-all-form')) {
            const form = document.createElement('form');
            form.className = 'admin-notification-read-all-form';
            form.action = menu.dataset.readAllUrl;
            form.method = 'post';
            const token = document.createElement('input');
            token.type = 'hidden';
            token.name = 'csrf_token';
            token.value = csrfToken();
            const button = document.createElement('button');
            button.type = 'submit';
            button.className = 'admin-notification-action';
            button.textContent = menu.dataset.markAllReadLabel || '';
            form.append(token, button);
            heading.append(form);
        }
    };
    const refreshHistory = async () => {
        try {
            const response = await fetch(menu.dataset.historyUrl, { credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'text/html' } });
            if (!response.ok || new URL(response.url).origin !== window.location.origin) return;
            const documentCopy = new DOMParser().parseFromString(await response.text(), 'text/html');
            const freshMenu = documentCopy.querySelector('.admin-notification-menu');
            const freshDropdown = freshMenu?.querySelector('.admin-notification-dropdown');
            const dropdown = menu.querySelector('.admin-notification-dropdown');
            const freshSummary = freshMenu?.querySelector('.admin-notification-button');
            const summary = menu.querySelector('.admin-notification-button');
            if (!freshMenu || !freshDropdown || !dropdown || !freshSummary || !summary) return;
            dropdown.replaceWith(freshDropdown.cloneNode(true));
            summary.querySelector('.admin-notification-badge')?.remove();
            const freshBadge = freshSummary.querySelector('.admin-notification-badge');
            if (freshBadge) summary.append(freshBadge.cloneNode(true));
            summary.setAttribute('aria-label', freshSummary.getAttribute('aria-label') || menu.dataset.notificationsLabel || '');
            for (const name of ['unreadCount', 'unreadZero', 'unreadOne', 'unreadTwo', 'unreadFew', 'unreadMany', 'unreadOther']) {
                if (freshMenu.dataset[name] !== undefined) menu.dataset[name] = freshMenu.dataset[name];
            }
            updateCount(menu.dataset.unreadCount || 0);
        } catch {
            return;
        }
    };
    const addNotification = (message) => {
        const id = Number(message.id);
        if (!Number.isSafeInteger(id) || id < 1) return;
        let dropdown = menu.querySelector('.admin-notification-dropdown');
        if (!dropdown) return;
        let list = dropdown.querySelector('.admin-notification-list');
        if (!list) {
            dropdown.querySelector('.admin-dropdown-state')?.remove();
            list = document.createElement('ul');
            list.className = 'admin-notification-list';
            dropdown.insertBefore(list, dropdown.querySelector('.admin-notification-view-all'));
        }
        if (list.querySelector(`[data-notification-id="${id}"]`)) return;
        const item = document.createElement('li');
        item.className = 'admin-notification-item unread';
        item.dataset.notificationId = String(id);
        const copy = document.createElement('div');
        copy.className = 'admin-notification-copy';
        const type = document.createElement('span');
        type.className = 'admin-notification-type';
        type.setAttribute('aria-hidden', 'true');
        type.textContent = ({ success: '✓', warning: '!', error: '×' })[message.level] || 'i';
        const title = document.createElement('strong');
        title.textContent = String(message.title || '');
        const body = document.createElement('p');
        body.textContent = String(message.body || '');
        const time = document.createElement('time');
        const created = new Date(message.created_at);
        if (!Number.isNaN(created.valueOf())) {
            time.dateTime = created.toISOString();
            const elapsed = Math.max(0, Date.now() - created.valueOf());
            const relative = new Intl.RelativeTimeFormat(document.documentElement.lang || 'en', { numeric: 'auto' });
            if (elapsed < 60_000) {
                time.textContent = relative.format(0, 'second');
            } else if (elapsed < 60 * 60_000) {
                time.textContent = relative.format(-Math.floor(elapsed / 60_000), 'minute');
            } else if (elapsed < 24 * 60 * 60_000) {
                time.textContent = relative.format(-Math.floor(elapsed / (60 * 60_000)), 'hour');
            } else if (elapsed < 7 * 24 * 60 * 60_000) {
                time.textContent = relative.format(-Math.floor(elapsed / (24 * 60 * 60_000)), 'day');
            } else {
                time.textContent = new Intl.DateTimeFormat(document.documentElement.lang || 'en', { dateStyle: 'medium' }).format(created);
            }
        }
        copy.append(type, title);
        if (body.textContent) copy.append(body);
        if (time.textContent) copy.append(time);
        const actions = document.createElement('div');
        actions.className = 'admin-notification-item-actions';
        const form = document.createElement('form');
        form.className = 'admin-notification-read-form';
        form.dataset.notificationId = String(id);
        form.action = `${menu.dataset.readPrefix}${id}/read`;
        form.method = 'post';
        const token = document.createElement('input');
        token.type = 'hidden';
        token.name = 'csrf_token';
        token.value = csrfToken();
        const button = document.createElement('button');
        button.type = 'submit';
        button.className = 'admin-notification-action';
        button.textContent = menu.dataset.markReadLabel || '';
        form.append(token, button);
        actions.append(form);
        item.append(copy, actions);
        list.prepend(item);
        while (list.children.length > 100) list.lastElementChild?.remove();
    };
    const connect = () => {
        if (stopped) return;
        const endpoint = new URL(menu.dataset.websocketUrl, window.location.href);
        endpoint.protocol = endpoint.protocol === 'https:' ? 'wss:' : 'ws:';
        socket = new WebSocket(endpoint.href);
        socket.addEventListener('open', () => {
            retryDelay = 1000;
            void refreshHistory();
        });
        socket.addEventListener('message', (event) => {
            let frame;
            try {
                frame = JSON.parse(event.data);
            } catch {
                socket.close(1008, 'invalid message');
                return;
            }
            if (frame.type === 'ping') {
                socket.send(JSON.stringify({ type: 'pong' }));
            } else if (frame.type === 'unread_count') {
                updateCount(frame.count);
            } else if (frame.type === 'notification') {
                addNotification(frame);
            }
        });
        socket.addEventListener('close', () => {
            if (stopped) return;
            const wait = Math.min(30000, retryDelay * (0.75 + Math.random() * 0.5));
            retryDelay = Math.min(30000, retryDelay * 2);
            retryTimer = window.setTimeout(connect, wait);
        });
        socket.addEventListener('error', () => socket.close());
    };

    menu.addEventListener('submit', (event) => {
        const form = event.target;
        if (!(form instanceof HTMLFormElement) || !socket || socket.readyState !== WebSocket.OPEN) return;
        if (form.matches('.admin-notification-read-form')) {
            event.preventDefault();
            submitRead(form, form.dataset.notificationId);
        } else if (form.matches('.admin-notification-read-all-form')) {
            event.preventDefault();
            socket.send(JSON.stringify({ type: 'read_all' }));
            menu.querySelectorAll('.admin-notification-item.unread').forEach((item) => item.classList.remove('unread'));
            menu.querySelectorAll('.admin-notification-read-form').forEach((readForm) => readForm.remove());
        }
    });
    menu.addEventListener('click', (event) => {
        const link = event.target.closest('.admin-notification-item-actions a');
        if (!link || !link.closest('.admin-notification-item.unread')) return;
        const form = link.closest('.admin-notification-item')?.querySelector('.admin-notification-read-form');
        if (!form) return;
        event.preventDefault();
        fetch(form.action, { method: 'POST', body: new FormData(form), credentials: 'same-origin', cache: 'no-store' })
            .then(() => window.location.assign(link.href))
            .catch(() => window.location.assign(link.href));
    });
    window.addEventListener('pagehide', () => {
        stopped = true;
        window.clearTimeout(retryTimer);
        socket?.close(1000, 'page closed');
    }, { once: true });

    connect();
}

document.querySelectorAll('.notification-menu[data-websocket-url]').forEach(initializeAdminNotificationMenu);

(() => {
    const body = document.getElementById('template-body');
    const subject = document.getElementById('template-subject');
    const highlighted = document.getElementById('template-highlight');
    const previewSubject = document.getElementById('template-preview-subject');
    const previewBody = document.getElementById('template-preview-body');
    const suggestionBox = document.getElementById('template-suggestions');
    if (!body || !subject || !highlighted || !previewSubject || !previewBody || !suggestionBox) return;

    const samples = new Map();
    document.querySelectorAll('[data-template-sample]').forEach((item) => {
        samples.set(item.dataset.templateSample, item.dataset.value || '');
    });
    const variables = [...document.querySelectorAll('[data-template-variable]')]
        .map((item) => item.dataset.templateVariable)
        .filter(Boolean);

    const render = (value) => value.replace(/\{([a-z][a-z0-9_]*)\}/g, (whole, name) =>
        samples.has(name) ? samples.get(name) : whole);

    const update = () => {
        const tokens = /\{([a-z][a-z0-9_]*)\}/g;
        const fragment = document.createDocumentFragment();
        let cursor = 0;
        let match;
        while ((match = tokens.exec(body.value)) !== null) {
            fragment.append(document.createTextNode(body.value.slice(cursor, match.index)));
            const token = document.createElement('span');
            token.className = 'email-template-token';
            token.textContent = match[0];
            fragment.append(token);
            cursor = match.index + match[0].length;
        }
        fragment.append(document.createTextNode(`${body.value.slice(cursor)}\n`));
        highlighted.replaceChildren(fragment);
        previewSubject.textContent = render(subject.value);
        previewBody.textContent = render(body.value);
        highlighted.parentElement.scrollTop = body.scrollTop;
        highlighted.parentElement.scrollLeft = body.scrollLeft;
        updateSuggestions();
    };

    const insertVariable = (name) => {
        const start = body.selectionStart;
        const end = body.selectionEnd;
        const prefix = body.value.slice(0, start);
        const openBrace = prefix.lastIndexOf('{');
        const replaceStart = openBrace >= 0 && !prefix.slice(openBrace).includes('}') ? openBrace : start;
        body.setRangeText(`{${name}}`, replaceStart, end, 'end');
        body.focus();
        update();
    };

    const updateSuggestions = () => {
        const beforeCursor = body.value.slice(0, body.selectionStart);
        const match = beforeCursor.match(/\{([a-z0-9_]*)$/i);
        suggestionBox.replaceChildren();
        if (!match) {
            suggestionBox.hidden = true;
            return;
        }
        const prefix = match[1].toLowerCase();
        const matches = variables.filter((name) => name.startsWith(prefix));
        if (!matches.length) {
            suggestionBox.hidden = true;
            return;
        }
        matches.slice(0, 8).forEach((name) => {
            const option = document.createElement('button');
            option.type = 'button';
            option.className = 'email-template-variable';
            option.textContent = `{${name}}`;
            option.addEventListener('click', () => insertVariable(name));
            suggestionBox.append(option);
        });
        suggestionBox.hidden = false;
    };

    document.querySelectorAll('[data-template-variable]').forEach((item) => {
        item.addEventListener('click', () => insertVariable(item.dataset.templateVariable));
    });
    body.addEventListener('input', update);
    body.addEventListener('click', updateSuggestions);
    body.addEventListener('keyup', updateSuggestions);
    body.addEventListener('scroll', update);
    body.addEventListener('keydown', (event) => {
        if (event.key === 'Tab' && !suggestionBox.hidden) {
            const first = suggestionBox.querySelector('button');
            if (first) {
                event.preventDefault();
                insertVariable(first.textContent.slice(1, -1));
            }
        }
    });
    subject.addEventListener('input', update);
    update();
})();
