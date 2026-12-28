(() => {
  const form = document.querySelector('form[data-js-user-recovery]');
  if (!form) return;

  const password = form.querySelector('[name="current_password"]');
  const message = document.querySelector('[role="alert"]');
  const result = document.getElementById('recovery-new-keys');
  const values = document.querySelectorAll('#recovery-new-key-list code');
  const translations = Object.fromEntries(Array.from(document.querySelectorAll('meta[data-translation]')).map(item => [item.dataset.translation, item.content]));
  const apiVersion = document.querySelector('meta[name="api-version"]')?.content;
  const api = `/api/${encodeURIComponent(apiVersion)}/users`;
  const csrf = form.querySelector('[name="csrf_token"]').value;
  const decode = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((value.length + 3) % 4)), character => character.charCodeAt(0));
  const encode = value => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  const request = async (url, body) => {
    const response = await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf, 'Accept': 'application/json', 'Accept-Language': document.documentElement.lang}, body: JSON.stringify(body)});
    const envelope = await response.json();
    if (!response.ok) throw new Error(envelope.message || translations['user_security.js_request_failed']);
    return envelope.data || envelope;
  };

  form.addEventListener('submit', async event => {
    event.preventDefault();
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    if (message) message.hidden = true;
    try {
      if (!window.PublicKeyCredential) throw new Error(translations['user_security.js_browser_unsupported']);
      const start = await request(`${api}/reauthenticate/passkey/challenge`, {});
      start.public_key.challenge = decode(start.public_key.challenge);
      const assertion = await navigator.credentials.get({publicKey: start.public_key});
      const data = await request(`${api}/security/recovery/regenerate`, {
        current_password: password.value,
        challenge_id: start.challenge_id,
        credential: {
          id: assertion.id,
          rawId: encode(assertion.rawId),
          type: assertion.type,
          response: {
            authenticatorData: encode(assertion.response.authenticatorData),
            clientDataJSON: encode(assertion.response.clientDataJSON),
            signature: encode(assertion.response.signature),
            userHandle: assertion.response.userHandle ? encode(assertion.response.userHandle) : null
          }
        }
      });
      if (!Array.isArray(data.recovery_codes) || data.recovery_codes.length !== values.length) throw new Error(translations['user_security.js_request_failed']);
      data.recovery_codes.forEach((code, index) => { values[index].textContent = code; });
      form.hidden = true;
      result.hidden = false;
    } catch (error) {
      if (message) {
        message.textContent = error.message || translations['user_security.js_request_failed'];
        message.hidden = false;
      }
    } finally {
      button.disabled = false;
    }
  });
})();
