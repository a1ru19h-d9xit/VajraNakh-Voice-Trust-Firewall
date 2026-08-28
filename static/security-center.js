(() => {
  const el = (id) => document.getElementById(id);
  if (!el('securityCenter')) return;
  let lastCallSessionId = '';

  const csrf = () => decodeURIComponent(document.cookie.split('; ').find((v) => v.startsWith('vajranakh_csrf='))?.split('=')[1] || '');
  const headers = (json = false) => ({ ...(json ? { 'Content-Type': 'application/json' } : {}), 'X-CSRF-Token': csrf() });

  async function request(url, options = {}) {
    const response = await fetch(url, options);
    const contentType = response.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await response.json() : await response.text();
    if (response.status === 401) { location.href = '/login'; throw new Error('Authentication required'); }
    if (!response.ok) throw new Error(data?.detail || data || 'Request failed');
    return data;
  }

  function textNode(tag, text, className = '') { const node = document.createElement(tag); node.textContent = text; if (className) node.className = className; return node; }
  function row(title, detail, actionLabel, action) {
    const wrap = document.createElement('div'); wrap.className = 'compact-row';
    const copy = document.createElement('div'); copy.append(textNode('strong', title), textNode('span', detail)); wrap.append(copy);
    if (actionLabel) { const button = document.createElement('button'); button.type = 'button'; button.className = 'text-btn'; button.textContent = actionLabel; button.addEventListener('click', action); wrap.append(button); }
    return wrap;
  }
  function reveal(target, label, secret) { target.hidden = false; target.replaceChildren(textNode('strong', label), textNode('code', secret), textNode('span', 'Shown once. Store it securely; VAJRANAKH does not retain the plaintext value.')); }

  function trackCallSessions() {
    const node = el('sessionId');
    if (!node) return;
    const remember = () => {
      const value = (node.textContent || '').trim();
      if (value.startsWith('vj_')) lastCallSessionId = value;
    };
    remember();
    new MutationObserver(remember).observe(node, { childList: true, characterData: true, subtree: true });
  }

  async function loadPolicy() {
    const { policy: p } = await request('/api/policy');
    el('policyThreshold').value = p.high_value_threshold; el('policyIndependent').checked = p.require_independent_verification; el('policyCritical').checked = p.block_on_critical; el('policyUnknownDevice').checked = p.unknown_device_step_up; el('policyBeneficiary').checked = p.new_beneficiary_step_up;
  }

  async function loadSecurity() {
    const [overview, sessions] = await Promise.all([request('/api/security/overview'), request('/api/security/sessions')]);
    el('securityHealth').textContent = `${overview.active_sessions} active session${overview.active_sessions === 1 ? '' : 's'}`;
    const devices = el('deviceList'); devices.replaceChildren();
    if (!overview.devices.length) devices.append(textNode('div', 'No remembered devices.', 'empty'));
    overview.devices.forEach((d) => devices.append(row(d.label, `${d.trusted ? 'Trusted' : 'Observed'} · last seen ${new Date(d.last_seen_at).toLocaleString()}`, 'Remove', async () => { await request(`/api/security/devices/${encodeURIComponent(d.id)}`, { method: 'DELETE', headers: headers() }); await loadSecurity(); })));
    const list = el('sessionList'); list.replaceChildren();
    sessions.items.forEach((s) => list.append(row(s.current ? 'Current session' : 'Signed-in session', `${s.revoked ? 'Revoked' : 'Active'} · expires ${new Date(s.expires_at).toLocaleString()}`, s.current || s.revoked ? '' : 'Revoke', async () => { await request(`/api/security/sessions/${encodeURIComponent(s.id)}`, { method: 'DELETE', headers: headers() }); await loadSecurity(); })));
  }

  async function loadApiKeys() {
    const data = await request('/api/api-credentials'), list = el('apiKeyList'); list.replaceChildren();
    if (!data.items.length) list.append(textNode('div', 'No API credentials.', 'empty'));
    data.items.forEach((key) => list.append(row(key.name, `${key.prefix}… · ${key.revoked ? 'revoked' : key.scopes.join(', ')}`, key.revoked ? '' : 'Revoke', async () => { await request(`/api/api-credentials/${encodeURIComponent(key.id)}`, { method: 'DELETE', headers: headers() }); await loadApiKeys(); })));
  }

  async function loadIntegrations() {
    const data = await request('/api/integrations'), list = el('integrationList'); list.replaceChildren();
    if (!data.items.length) list.append(textNode('div', 'No integrations configured.', 'empty'));
    data.items.forEach((item) => list.append(row(item.name, `${item.kind.toUpperCase()} · ${item.endpoint}`, 'Remove', async () => { await request(`/api/integrations/${encodeURIComponent(item.id)}`, { method: 'DELETE', headers: headers() }); await loadIntegrations(); })));
  }

  function injectProfileEnhancements() {
    const accountForm = el('accountForm'); if (!accountForm || el('birthDate')) return;
    const panel = accountForm.closest('.panel');
    const meta = document.createElement('div'); meta.className = 'profile-meta';
    const avatar = document.createElement('img'); avatar.id = 'accountAvatar'; avatar.className = 'profile-avatar'; avatar.alt = 'Profile picture'; avatar.hidden = true;
    const placeholder = document.createElement('div'); placeholder.id = 'avatarPlaceholder'; placeholder.className = 'profile-avatar profile-avatar-placeholder'; placeholder.textContent = 'VN';
    const fields = document.createElement('div'); fields.style.flex = '1';
    const birthLabel = document.createElement('label'); birthLabel.textContent = 'Birth date (optional)';
    const birth = document.createElement('input'); birth.type = 'date'; birth.id = 'birthDate'; birth.autocomplete = 'bday'; birthLabel.append(birth);
    const avatarLabel = document.createElement('label'); avatarLabel.textContent = 'Profile picture (PNG, JPEG or WebP · max 400 KB)';
    const file = document.createElement('input'); file.type = 'file'; file.id = 'avatarFile'; file.accept = 'image/png,image/jpeg,image/webp'; avatarLabel.append(file);
    fields.append(birthLabel, avatarLabel); meta.append(avatar, placeholder, fields);
    const save = document.createElement('button'); save.type = 'button'; save.id = 'saveMetadataBtn'; save.className = 'secondary'; save.textContent = 'Save profile details'; save.style.marginTop = '12px';
    panel.insertBefore(meta, panel.querySelector('.footnote')); panel.insertBefore(save, panel.querySelector('.footnote'));

    let avatarData = null;
    file.addEventListener('change', () => {
      const selected = file.files?.[0]; if (!selected) return;
      if (!['image/png','image/jpeg','image/webp'].includes(selected.type) || selected.size > 400000) { file.value = ''; alert('Choose a PNG, JPEG or WebP image smaller than 400 KB.'); return; }
      const reader = new FileReader(); reader.onload = () => { avatarData = String(reader.result || ''); avatar.src = avatarData; avatar.hidden = false; placeholder.hidden = true; }; reader.readAsDataURL(selected);
    });
    save.addEventListener('click', async () => {
      save.disabled = true;
      try { const current = await request('/api/account/metadata'); const payload = { birth_date: birth.value || null, avatar_data_url: avatarData ?? current.metadata.avatar_data_url ?? null }; const data = await request('/api/account/metadata', { method: 'PUT', headers: headers(true), body: JSON.stringify(payload) }); avatarData = data.metadata.avatar_data_url; save.textContent = 'Saved'; setTimeout(() => { save.textContent = 'Save profile details'; }, 1200); }
      catch (error) { alert(error.message); } finally { save.disabled = false; }
    });
  }

  async function loadAccountMetadata() {
    injectProfileEnhancements(); const data = await request('/api/account/metadata');
    el('birthDate').value = data.metadata.birth_date || '';
    if (data.metadata.avatar_data_url) { el('accountAvatar').src = data.metadata.avatar_data_url; el('accountAvatar').hidden = false; el('avatarPlaceholder').hidden = true; }
  }

  function injectFeedback() {
    const timelinePanel = el('incidents')?.closest('.panel') || el('incidents'); if (!timelinePanel || el('feedbackOutcome')) return;
    const wrap = document.createElement('div'); wrap.className = 'call-feedback';
    const title = textNode('strong', 'After-call feedback'); const copy = textNode('p', 'Tell VAJRANAKH what happened. This creates evaluation data for reviewing false positives and missed fraud signals.', 'panel-copy');
    const outcome = document.createElement('select'); outcome.id = 'feedbackOutcome'; [['legitimate','Legitimate'],['suspected_fraud','Suspected fraud'],['false_positive','False positive'],['uncertain','Uncertain']].forEach(([v,t])=>{const o=document.createElement('option');o.value=v;o.textContent=t;outcome.append(o)});
    const rating = document.createElement('select'); rating.id = 'feedbackRating'; const empty=document.createElement('option');empty.value='';empty.textContent='Optional rating';rating.append(empty); [1,2,3,4,5].forEach(v=>{const o=document.createElement('option');o.value=String(v);o.textContent=`${v}/5`;rating.append(o)});
    const comment = document.createElement('textarea'); comment.id = 'feedbackComment'; comment.maxLength = 2000; comment.placeholder = 'Optional notes about the call or decision';
    const actions = document.createElement('div'); actions.className = 'feedback-actions'; actions.append(outcome, rating); const submit = document.createElement('button'); submit.type='button'; submit.className='secondary'; submit.textContent='Save feedback'; actions.append(submit);
    wrap.append(title, copy, actions, comment); timelinePanel.append(wrap);
    submit.addEventListener('click', async () => {
      const current = (el('sessionId')?.textContent || '').trim();
      const sessionId = current.startsWith('vj_') ? current : lastCallSessionId;
      if (!sessionId) { alert('Complete at least one call analysis session first. Feedback is linked to a real account-owned session.'); return; }
      submit.disabled = true;
      try { await request('/api/feedback', { method:'POST', headers: headers(true), body: JSON.stringify({ session_id: sessionId, outcome: outcome.value, rating: rating.value ? Number(rating.value) : null, comment: comment.value.trim() }) }); submit.textContent='Saved'; comment.value=''; setTimeout(()=>{submit.textContent='Save feedback'},1200); }
      catch(error){ alert(error.message); } finally { submit.disabled=false; }
    });
  }

  el('policyForm').addEventListener('submit', async (event) => { event.preventDefault(); const button = event.submitter; button.disabled = true; try { await request('/api/policy', { method: 'PUT', headers: headers(true), body: JSON.stringify({ high_value_threshold: Number(el('policyThreshold').value || 0), require_independent_verification: el('policyIndependent').checked, block_on_critical: el('policyCritical').checked, unknown_device_step_up: el('policyUnknownDevice').checked, new_beneficiary_step_up: el('policyBeneficiary').checked }) }); button.textContent = 'Saved'; setTimeout(() => { button.textContent = 'Save policy'; }, 1200); } catch (error) { alert(error.message); } finally { button.disabled = false; } });
  el('trustDeviceBtn').addEventListener('click', async () => { try { await request('/api/security/devices/current', { method: 'POST', headers: headers(true), body: JSON.stringify({ label: 'Trusted browser', trusted: true }) }); await loadSecurity(); } catch (error) { alert(error.message); } });
  el('refreshSecurityBtn').addEventListener('click', () => loadSecurity().catch((e) => alert(e.message)));
  el('apiKeyForm').addEventListener('submit', async (event) => { event.preventDefault(); const name = el('apiKeyName').value.trim(); if (!name) return; try { const data = await request('/api/api-credentials', { method: 'POST', headers: headers(true), body: JSON.stringify({ name, scopes: ['incidents:read', 'profiles:read', 'model:read'] }) }); reveal(el('apiTokenReveal'), 'New Bearer API credential', data.credential.token); el('apiKeyName').value = ''; await loadApiKeys(); } catch (error) { alert(error.message); } });
  el('integrationForm').addEventListener('submit', async (event) => { event.preventDefault(); try { const data = await request('/api/integrations', { method: 'POST', headers: headers(true), body: JSON.stringify({ name: el('integrationName').value.trim(), endpoint: el('integrationUrl').value.trim(), kind: el('integrationKind').value }) }); reveal(el('integrationSecretReveal'), 'Endpoint signing secret', data.integration.signing_secret); event.target.reset(); await loadIntegrations(); } catch (error) { alert(error.message); } });
  el('exportBtn').addEventListener('click', async () => { try { const data = await request('/api/account/export'); const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }); const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = `vajranakh-account-export-${new Date().toISOString().slice(0, 10)}.json`; document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(url); } catch (error) { alert(error.message); } });
  el('deleteAccountBtn').addEventListener('click', async () => { const phrase = prompt('This permanently deletes your VAJRANAKH account, profiles, sessions and incidents. Type DELETE VAJRANAKH to continue.'); if (phrase !== 'DELETE VAJRANAKH' || !confirm('Final confirmation: permanently delete this account?')) return; try { await request('/api/account', { method: 'DELETE', headers: headers(true), body: JSON.stringify({ confirmation: phrase }) }); location.href = '/'; } catch (error) { alert(error.message); } });

  trackCallSessions();
  injectFeedback();
  Promise.all([loadPolicy(), loadSecurity(), loadApiKeys(), loadIntegrations(), loadAccountMetadata()]).catch((error) => { el('securityHealth').textContent = 'Needs attention'; console.error('VAJRANAKH security center:', error); });
})();
