(() => {
  const el = (id) => document.getElementById(id);
  if (!el('securityCenter')) return;

  const csrf = () => decodeURIComponent(document.cookie.split('; ').find((v) => v.startsWith('vajranakh_csrf='))?.split('=')[1] || '');
  const headers = (json = false) => ({
    ...(json ? { 'Content-Type': 'application/json' } : {}),
    'X-CSRF-Token': csrf(),
  });

  async function request(url, options = {}) {
    const response = await fetch(url, options);
    const contentType = response.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await response.json() : await response.text();
    if (response.status === 401) {
      location.href = '/login';
      throw new Error('Authentication required');
    }
    if (!response.ok) throw new Error(data?.detail || data || 'Request failed');
    return data;
  }

  function textNode(tag, text, className = '') {
    const node = document.createElement(tag);
    node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  function row(title, detail, actionLabel, action) {
    const wrap = document.createElement('div');
    wrap.className = 'compact-row';
    const copy = document.createElement('div');
    copy.append(textNode('strong', title), textNode('span', detail));
    wrap.append(copy);
    if (actionLabel) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'text-btn';
      button.textContent = actionLabel;
      button.addEventListener('click', action);
      wrap.append(button);
    }
    return wrap;
  }

  function reveal(target, label, secret) {
    target.hidden = false;
    target.replaceChildren(textNode('strong', label), textNode('code', secret), textNode('span', 'Shown once. Store it securely; VAJRANAKH does not retain the plaintext value.'));
  }

  async function loadPolicy() {
    const data = await request('/api/policy');
    const p = data.policy;
    el('policyThreshold').value = p.high_value_threshold;
    el('policyIndependent').checked = p.require_independent_verification;
    el('policyCritical').checked = p.block_on_critical;
    el('policyUnknownDevice').checked = p.unknown_device_step_up;
    el('policyBeneficiary').checked = p.new_beneficiary_step_up;
  }

  async function loadSecurity() {
    const [overview, sessions] = await Promise.all([
      request('/api/security/overview'),
      request('/api/security/sessions'),
    ]);
    el('securityHealth').textContent = `${overview.active_sessions} active session${overview.active_sessions === 1 ? '' : 's'}`;

    const devices = el('deviceList');
    devices.replaceChildren();
    if (!overview.devices.length) devices.append(textNode('div', 'No remembered devices.', 'empty'));
    overview.devices.forEach((d) => devices.append(row(d.label, `${d.trusted ? 'Trusted' : 'Observed'} · last seen ${new Date(d.last_seen_at).toLocaleString()}`, 'Remove', async () => {
      await request(`/api/security/devices/${encodeURIComponent(d.id)}`, { method: 'DELETE', headers: headers() });
      await loadSecurity();
    })));

    const list = el('sessionList');
    list.replaceChildren();
    sessions.items.forEach((s) => list.append(row(s.current ? 'Current session' : 'Signed-in session', `${s.revoked ? 'Revoked' : 'Active'} · expires ${new Date(s.expires_at).toLocaleString()}`, s.current || s.revoked ? '' : 'Revoke', async () => {
      await request(`/api/security/sessions/${encodeURIComponent(s.id)}`, { method: 'DELETE', headers: headers() });
      await loadSecurity();
    })));
  }

  async function loadApiKeys() {
    const data = await request('/api/api-credentials');
    const list = el('apiKeyList');
    list.replaceChildren();
    if (!data.items.length) list.append(textNode('div', 'No API credentials.', 'empty'));
    data.items.forEach((key) => list.append(row(key.name, `${key.prefix}… · ${key.revoked ? 'revoked' : key.scopes.join(', ')}`, key.revoked ? '' : 'Revoke', async () => {
      await request(`/api/api-credentials/${encodeURIComponent(key.id)}`, { method: 'DELETE', headers: headers() });
      await loadApiKeys();
    })));
  }

  async function loadIntegrations() {
    const data = await request('/api/integrations');
    const list = el('integrationList');
    list.replaceChildren();
    if (!data.items.length) list.append(textNode('div', 'No integrations configured.', 'empty'));
    data.items.forEach((item) => list.append(row(item.name, `${item.kind.toUpperCase()} · ${item.endpoint}`, 'Remove', async () => {
      await request(`/api/integrations/${encodeURIComponent(item.id)}`, { method: 'DELETE', headers: headers() });
      await loadIntegrations();
    })));
  }

  el('policyForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = event.submitter;
    button.disabled = true;
    try {
      await request('/api/policy', {
        method: 'PUT',
        headers: headers(true),
        body: JSON.stringify({
          high_value_threshold: Number(el('policyThreshold').value || 0),
          require_independent_verification: el('policyIndependent').checked,
          block_on_critical: el('policyCritical').checked,
          unknown_device_step_up: el('policyUnknownDevice').checked,
          new_beneficiary_step_up: el('policyBeneficiary').checked,
        }),
      });
      button.textContent = 'Saved';
      setTimeout(() => { button.textContent = 'Save policy'; }, 1200);
    } catch (error) {
      alert(error.message);
    } finally {
      button.disabled = false;
    }
  });

  el('trustDeviceBtn').addEventListener('click', async () => {
    try {
      await request('/api/security/devices/current', { method: 'POST', headers: headers(true), body: JSON.stringify({ label: 'Trusted browser', trusted: true }) });
      await loadSecurity();
    } catch (error) { alert(error.message); }
  });
  el('refreshSecurityBtn').addEventListener('click', () => loadSecurity().catch((e) => alert(e.message)));

  el('apiKeyForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const name = el('apiKeyName').value.trim();
    if (!name) return;
    try {
      const data = await request('/api/api-credentials', {
        method: 'POST', headers: headers(true), body: JSON.stringify({ name, scopes: ['analysis:read', 'analysis:write', 'incidents:read', 'profiles:read'] }),
      });
      reveal(el('apiTokenReveal'), 'New API credential', data.credential.token);
      el('apiKeyName').value = '';
      await loadApiKeys();
    } catch (error) { alert(error.message); }
  });

  el('integrationForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      const data = await request('/api/integrations', {
        method: 'POST', headers: headers(true), body: JSON.stringify({ name: el('integrationName').value.trim(), endpoint: el('integrationUrl').value.trim(), kind: el('integrationKind').value }),
      });
      reveal(el('integrationSecretReveal'), 'Webhook signing secret', data.integration.signing_secret);
      event.target.reset();
      await loadIntegrations();
    } catch (error) { alert(error.message); }
  });

  el('exportBtn').addEventListener('click', async () => {
    try {
      const data = await request('/api/account/export');
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `vajranakh-account-export-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.append(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (error) { alert(error.message); }
  });

  el('deleteAccountBtn').addEventListener('click', async () => {
    const phrase = prompt('This permanently deletes your VAJRANAKH account, profiles, sessions and incidents. Type DELETE VAJRANAKH to continue.');
    if (phrase !== 'DELETE VAJRANAKH') return;
    if (!confirm('Final confirmation: permanently delete this account?')) return;
    try {
      await request('/api/account', { method: 'DELETE', headers: headers(true), body: JSON.stringify({ confirmation: phrase }) });
      location.href = '/';
    } catch (error) { alert(error.message); }
  });

  Promise.all([loadPolicy(), loadSecurity(), loadApiKeys(), loadIntegrations()]).catch((error) => {
    el('securityHealth').textContent = 'Needs attention';
    console.error('VAJRANAKH security center:', error);
  });
})();
