const $ = (id) => document.getElementById(id);

const state = {
  running: false,
  ws: null,
  ctx: null,
  source: null,
  processor: null,
  processorMode: null,
  silentGain: null,
  stream: null,
  events: [],
  enrolling: false,
  enrollSamples: [],
  sessionId: null,
  lastLevel: null,
  profiles: [],
  reconnectTimer: null,
  reconnectAttempts: 0,
  manualStop: false,
};

function cookie(name) {
  return document.cookie.split('; ').find((v) => v.startsWith(`${name}=`))?.split('=')[1] || '';
}

function csrfHeaders(extra = {}) {
  return { ...extra, 'X-CSRF-Token': decodeURIComponent(cookie('vajranakh_csrf')) };
}

async function api(url, opts = {}) {
  const response = await fetch(url, opts);
  if (response.status === 401 && location.pathname === '/app') {
    location.href = '/login';
    throw new Error('Authentication required');
  }
  return response;
}

function safeText(value) {
  return value == null ? '' : String(value);
}

function initLanding() {
  const elements = [...document.querySelectorAll('.reveal')];
  if (!elements.length) return;
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (reduced) {
    elements.forEach((element) => element.classList.add('in'));
    return;
  }
  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (entry.isIntersecting) {
        entry.target.classList.add('in');
        observer.unobserve(entry.target);
      }
    });
  }, { threshold: 0.12 });
  elements.forEach((element) => observer.observe(element));

  const visual = document.querySelector('.hero-visual');
  if (visual && matchMedia('(pointer:fine)').matches) {
    window.addEventListener('pointermove', (event) => {
      const x = (event.clientX / innerWidth - 0.5) * 6;
      const y = (event.clientY / innerHeight - 0.5) * 6;
      visual.style.transform = `translate3d(${x}px,${y}px,0)`;
    }, { passive: true });
  }
}

function initLogin() {
  const emailForm = $('emailForm');
  if (!emailForm) return;
  const codeForm = $('codeForm');
  const message = $('authMessage');
  const email = $('email');
  const code = $('code');
  const show = (text) => { message.textContent = text; };

  emailForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = event.submitter;
    button.disabled = true;
    show('Sending secure verification code…');
    try {
      const response = await fetch('/api/auth/request-otp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.value.trim() }),
      });
      const data = await response.json();
      if (!response.ok) {
        show(data.detail || 'Could not send verification code');
        return;
      }
      emailForm.hidden = true;
      codeForm.hidden = false;
      show('Verification code sent. Enter it to sign in or create your account.');
      code.focus();
    } catch (_) {
      show('Network error. Check your connection and try again.');
    } finally {
      button.disabled = false;
    }
  });

  codeForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = event.submitter;
    button.disabled = true;
    show('Verifying…');
    try {
      const response = await fetch('/api/auth/verify-otp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.value.trim(), code: code.value.trim() }),
      });
      const data = await response.json();
      if (!response.ok) {
        show(data.detail || 'Verification failed');
        return;
      }
      location.href = '/app';
    } catch (_) {
      show('Network error. Check your connection and try again.');
    } finally {
      button.disabled = false;
    }
  });

  $('backBtn').onclick = () => {
    codeForm.hidden = true;
    emailForm.hidden = false;
    code.value = '';
    show('');
  };
}

function contextPayload() {
  return {
    transaction_amount: Number($('amount').value || 0),
    new_beneficiary: $('newBeneficiary').checked,
    privileged_action: $('privileged').checked,
    unknown_device: $('unknownDevice').checked,
    caller_known: $('callerKnown').checked,
    urgency_language: $('urgency').checked,
  };
}

function setBar(id, value) {
  $(id).style.width = `${Math.max(0, Math.min(100, (value || 0) * 100))}%`;
}

function pct(value) {
  return value == null ? 'Unavailable' : `${Math.round(value * 100)}%`;
}

function addEvent(level, title, detail, at = null) {
  const timeline = $('timeline');
  if (!timeline) return;
  if (timeline.querySelector('.empty')) timeline.replaceChildren();

  const event = document.createElement('div');
  event.className = `event ${safeText(level).toLowerCase()}`;
  const heading = document.createElement('strong');
  const body = document.createElement('p');
  const stamp = at ? new Date(at) : new Date();
  heading.textContent = `${stamp.toLocaleTimeString()} · ${safeText(title)}`;
  body.textContent = safeText(detail);
  event.append(heading, body);
  timeline.prepend(event);

  state.events.push({ level, title, detail });
  $('incidentCount').textContent = String(state.events.filter((item) => ['HIGH', 'CRITICAL'].includes(item.level)).length);
}

async function health() {
  const response = await api('/api/security/status');
  if (!response.ok) return;
  const data = await response.json();
  const db = data.database === 'ok' ? 'Database connected' : 'Database unavailable';
  if (data.anti_spoof_model === 'configured') {
    $('modelMode').textContent = 'Learned anti-spoof active';
    $('modelNote').textContent = `${db}. Configured anti-spoof model contributes to live risk.`;
  } else {
    $('modelMode').textContent = 'Forensic fallback mode';
    $('modelNote').textContent = `${db}. A trained anti-spoof checkpoint is not yet configured; synthetic-speech confidence remains limited.`;
  }
}

async function loadMe() {
  const response = await api('/api/auth/me');
  if (!response.ok) return;
  const data = await response.json();
  $('userEmail').textContent = data.user.display_name || data.user.email;
  if ($('displayName')) $('displayName').value = data.user.display_name || '';
}

async function loadIncidents() {
  const response = await api('/api/incidents?limit=20');
  if (!response.ok) return;
  const data = await response.json();
  if (!data.items?.length) return;
  $('timeline').replaceChildren();
  state.events = [];
  [...data.items].reverse().forEach((item) => {
    addEvent(item.classification, `${item.classification} · risk ${item.overall_risk}`, item.reasons?.[0] || item.recommended_action, item.created_at);
  });
}

function renderProfiles() {
  const select = $('profileId');
  const list = $('profileList');
  if (!select || !list) return;

  const selected = select.value;
  select.replaceChildren();
  const emptyOption = document.createElement('option');
  emptyOption.value = '';
  emptyOption.textContent = 'No profile selected';
  select.append(emptyOption);

  list.replaceChildren();
  if (!state.profiles.length) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = 'No voice profiles yet. Create one to begin enrollment.';
    list.append(empty);
  }

  state.profiles.forEach((profile) => {
    const option = document.createElement('option');
    option.value = profile.id;
    option.textContent = `${profile.name}${profile.enrolled ? ' · enrolled' : ' · not enrolled'}`;
    select.append(option);

    const row = document.createElement('div');
    row.className = 'profile-row';
    const info = document.createElement('div');
    const name = document.createElement('strong');
    const status = document.createElement('span');
    name.textContent = profile.name;
    status.textContent = profile.enrolled ? `Enrolled · ${profile.embedding_dim || 0} dimensions` : 'Enrollment required';
    info.append(name, status);

    const actions = document.createElement('div');
    const useButton = document.createElement('button');
    useButton.type = 'button';
    useButton.className = 'text-btn';
    useButton.textContent = 'Use';
    useButton.onclick = () => {
      select.value = profile.id;
      select.dispatchEvent(new Event('change'));
    };
    const deleteButton = document.createElement('button');
    deleteButton.type = 'button';
    deleteButton.className = 'text-btn danger-text';
    deleteButton.textContent = 'Delete';
    deleteButton.onclick = () => deleteProfile(profile.id, profile.name);
    actions.append(useButton, deleteButton);
    row.append(info, actions);
    list.append(row);
  });

  if (selected && state.profiles.some((profile) => profile.id === selected)) select.value = selected;
  $('profileCount').textContent = String(state.profiles.length);
}

async function loadProfiles() {
  const response = await api('/api/profiles');
  if (!response.ok) return;
  const data = await response.json();
  state.profiles = data.items || [];
  renderProfiles();
}

async function createProfile(name) {
  const response = await api('/api/profiles', {
    method: 'POST',
    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ name }),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.detail || 'Could not create profile');
  await loadProfiles();
  $('profileId').value = data.profile.id;
  addEvent('LOW', 'Voice profile created', data.profile.name);
}

async function deleteProfile(profileId, name) {
  if (!confirm(`Delete the voice profile “${name}”? This also removes its stored enrollment embedding.`)) return;
  const response = await api(`/api/profiles/${encodeURIComponent(profileId)}`, {
    method: 'DELETE',
    headers: csrfHeaders(),
  });
  const data = await response.json();
  if (!response.ok) {
    addEvent('HIGH', 'Profile deletion failed', data.detail || 'Could not delete profile');
    return;
  }
  if ($('profileId').value === profileId) $('profileId').value = '';
  await loadProfiles();
  addEvent('LOW', 'Voice profile deleted', name);
}

async function persistOperator(eventType, severity, detail) {
  await api('/api/events', {
    method: 'POST',
    headers: csrfHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ session_id: state.sessionId, event_type: eventType, severity, detail }),
  });
}

function updateUI(data) {
  const risk = data.risk;
  $('score').textContent = risk.overall_risk;
  const deg = Math.round(risk.overall_risk * 3.6);
  const color = risk.overall_risk >= 80 ? '#cf4154' : risk.overall_risk >= 60 ? '#d27632' : risk.overall_risk >= 30 ? '#b97816' : '#0f8f83';
  $('scoreRing').style.background = `conic-gradient(${color} ${deg}deg,#e7eef1 ${deg}deg)`;
  $('statusPill').textContent = risk.classification;
  $('statusPill').className = `pill ${risk.classification.toLowerCase()}`;
  $('confidence').textContent = `Confidence ${pct(risk.confidence)}`;
  $('forensicLabel').textContent = pct(risk.forensic_anomaly);
  setBar('forensicBar', risk.forensic_anomaly);
  $('spoofLabel').textContent = pct(risk.learned_spoof_probability);
  setBar('spoofBar', risk.learned_spoof_probability || 0);
  $('speakerLabel').textContent = risk.speaker_match == null ? 'Not enrolled / insufficient' : pct(risk.speaker_match);
  setBar('speakerBar', risk.speaker_match || 0);
  $('contextLabel').textContent = pct(risk.context_risk);
  setBar('contextBar', risk.context_risk);
  $('qualityLabel').textContent = pct(risk.quality_score);
  setBar('qualityBar', risk.quality_score);

  const evidence = $('evidence');
  evidence.replaceChildren();
  (risk.reasons || []).forEach((reason) => {
    const item = document.createElement('div');
    item.className = 'evidence-item';
    item.textContent = safeText(reason);
    evidence.append(item);
  });

  const copy = {
    LOW: ['Continue with monitoring', 'No strong risk signal in this analysis window. Authorization remains governed by policy.'],
    ELEVATED: ['Enhanced monitoring', 'Risk is elevated. Avoid bypassing normal verification.'],
    HIGH: ['Independent verification required', 'Do not authorize the requested action from voice alone.'],
    CRITICAL: ['Pause sensitive action', 'Critical interaction risk. Verify through a trusted independent channel.'],
  };
  const action = copy[risk.classification] || copy.HIGH;
  $('actionTitle').textContent = action[0];
  $('actionText').textContent = action[1];
  if (['HIGH', 'CRITICAL'].includes(risk.classification) && state.lastLevel !== risk.classification) {
    addEvent(risk.classification, `${risk.classification} interaction risk`, risk.reasons?.[0] || risk.recommended_action);
  }
  state.lastLevel = risk.classification;
}

function downsampleToInt16(input, inputRate, outputRate = 16000) {
  if (outputRate > inputRate) outputRate = inputRate;
  const ratio = inputRate / outputRate;
  const length = Math.round(input.length / ratio);
  const out = new Int16Array(length);
  for (let i = 0; i < length; i += 1) {
    const start = Math.round(i * ratio);
    const end = Math.min(input.length, Math.round((i + 1) * ratio));
    let sum = 0;
    let count = 0;
    for (let j = start; j < end; j += 1) {
      sum += input[j];
      count += 1;
    }
    const sample = Math.max(-1, Math.min(1, sum / Math.max(1, count)));
    out[i] = sample < 0 ? sample * 0x8000 : sample * 0x7fff;
  }
  return out;
}

function processAudioChunk(channel) {
  if (!channel?.length || !state.ctx) return;
  drawWave(channel);
  const pcm = downsampleToInt16(channel, state.ctx.sampleRate, 16000);
  if (state.ws?.readyState === WebSocket.OPEN) state.ws.send(pcm.buffer);
  if (state.enrolling) state.enrollSamples.push(new Float32Array(channel));
}

function sendConfiguration() {
  if (state.ws?.readyState !== WebSocket.OPEN) return;
  state.ws.send(JSON.stringify({
    type: 'config',
    sample_rate: 16000,
    profile_id: $('profileId').value || null,
    context: contextPayload(),
  }));
}

function scheduleReconnect() {
  if (!state.running || state.manualStop || state.reconnectTimer) return;
  if (state.reconnectAttempts >= 6) {
    addEvent('HIGH', 'Connection unavailable', 'Live analysis could not reconnect after multiple attempts. Stop and restart analysis after checking connectivity.');
    return;
  }
  const delay = Math.min(8000, 600 * (2 ** state.reconnectAttempts));
  state.reconnectAttempts += 1;
  $('connection').textContent = 'RECONNECTING';
  $('connection').className = 'pill elevated';
  state.reconnectTimer = setTimeout(() => {
    state.reconnectTimer = null;
    connectWebSocket();
  }, delay);
}

function connectWebSocket() {
  if (!state.running || state.manualStop) return;
  if (state.ws && [WebSocket.OPEN, WebSocket.CONNECTING].includes(state.ws.readyState)) return;
  const protocol = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${protocol}://${location.host}/ws/analyze`);
  state.ws = ws;
  ws.binaryType = 'arraybuffer';
  ws.onopen = () => {
    if (state.ws !== ws) return;
    state.reconnectAttempts = 0;
    sendConfiguration();
    $('connection').textContent = 'LIVE';
    $('connection').className = 'pill low';
  };
  ws.onclose = (event) => {
    if (state.ws === ws) state.ws = null;
    if (event.code === 4401) {
      location.href = '/login';
      return;
    }
    if (state.running && !state.manualStop) scheduleReconnect();
  };
  ws.onerror = () => {
    if (state.running) addEvent('ELEVATED', 'Connection interrupted', 'VAJRANAKH will attempt a bounded reconnect automatically.');
  };
  ws.onmessage = (event) => {
    let data;
    try { data = JSON.parse(event.data); } catch (_) { return; }
    if (data.type === 'session') {
      state.sessionId = data.session_id;
      $('sessionId').textContent = data.session_id;
      addEvent('LOW', 'Session started', data.session_id);
    }
    if (data.type === 'analysis') updateUI(data);
    if (data.type === 'error') addEvent('HIGH', 'Backend error', data.detail);
  };
}

async function createAudioProcessor() {
  state.silentGain = state.ctx.createGain();
  state.silentGain.gain.value = 0;

  if (state.ctx.audioWorklet && window.AudioWorkletNode) {
    try {
      await state.ctx.audioWorklet.addModule('/static/audio-worklet.js');
      state.processor = new AudioWorkletNode(state.ctx, 'vajranakh-capture', {
        numberOfInputs: 1,
        numberOfOutputs: 1,
        outputChannelCount: [1],
      });
      state.processor.port.onmessage = (event) => processAudioChunk(event.data);
      state.source.connect(state.processor);
      state.processor.connect(state.silentGain);
      state.silentGain.connect(state.ctx.destination);
      state.processorMode = 'AudioWorklet';
      return;
    } catch (error) {
      console.warn('AudioWorklet unavailable, using compatibility processor:', error);
    }
  }

  state.processor = state.ctx.createScriptProcessor(4096, 1, 1);
  state.processor.onaudioprocess = (event) => processAudioChunk(event.inputBuffer.getChannelData(0));
  state.source.connect(state.processor);
  state.processor.connect(state.silentGain);
  state.silentGain.connect(state.ctx.destination);
  state.processorMode = 'ScriptProcessor compatibility';
}

async function start() {
  if (state.running) {
    stop();
    return;
  }
  if (!window.isSecureContext && location.hostname !== 'localhost' && location.hostname !== '127.0.0.1') {
    throw new Error('Microphone analysis requires a secure HTTPS context.');
  }
  if (!navigator.mediaDevices?.getUserMedia) throw new Error('Microphone capture is not supported in this browser. Use a current browser over HTTPS.');
  if (!window.WebSocket) throw new Error('WebSocket support is required for live analysis.');

  state.manualStop = false;
  state.reconnectAttempts = 0;
  state.stream = await navigator.mediaDevices.getUserMedia({
    audio: { echoCancellation: false, noiseSuppression: false, autoGainControl: false },
  });
  const AudioContextClass = window.AudioContext || window.webkitAudioContext;
  if (!AudioContextClass) throw new Error('Web Audio is not supported in this browser.');
  state.ctx = new AudioContextClass();
  if (state.ctx.state === 'suspended') await state.ctx.resume();
  state.source = state.ctx.createMediaStreamSource(state.stream);
  await createAudioProcessor();

  state.running = true;
  $('startBtn').textContent = 'Stop analysis';
  connectWebSocket();
}

function stop() {
  state.running = false;
  state.manualStop = true;
  if (state.reconnectTimer) clearTimeout(state.reconnectTimer);
  state.reconnectTimer = null;
  state.reconnectAttempts = 0;
  $('startBtn').textContent = 'Start live analysis';
  $('connection').textContent = 'OFFLINE';
  $('connection').className = 'pill neutral';
  if (state.processor?.port) state.processor.port.onmessage = null;
  if (state.processor) state.processor.disconnect();
  if (state.source) state.source.disconnect();
  if (state.silentGain) state.silentGain.disconnect();
  if (state.ctx) state.ctx.close();
  if (state.stream) state.stream.getTracks().forEach((track) => track.stop());
  if (state.ws) {
    state.ws.onclose = null;
    state.ws.close();
  }
  state.processor = null;
  state.processorMode = null;
  state.source = null;
  state.silentGain = null;
  state.ctx = null;
  state.stream = null;
  state.ws = null;
  state.sessionId = null;
  if ($('sessionId')) $('sessionId').textContent = 'No active session';
}

function drawWave(samples) {
  const canvas = $('wave');
  if (!canvas) return;
  const context = canvas.getContext('2d');
  const width = canvas.width;
  const height = canvas.height;
  context.clearRect(0, 0, width, height);
  context.strokeStyle = '#0f8f83';
  context.lineWidth = 2;
  context.beginPath();
  const step = Math.max(1, Math.floor(samples.length / width));
  for (let i = 0; i < width; i += 1) {
    const value = samples[i * step] || 0;
    const y = height / 2 - value * height * 0.38;
    if (i) context.lineTo(i, y); else context.moveTo(i, y);
  }
  context.stroke();
}

function mergeFloat32(chunks) {
  const size = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const output = new Float32Array(size);
  let offset = 0;
  chunks.forEach((chunk) => {
    output.set(chunk, offset);
    offset += chunk.length;
  });
  return output;
}

function wavBlob(samples, sampleRate) {
  const buffer = new ArrayBuffer(44 + samples.length * 2);
  const view = new DataView(buffer);
  const write = (offset, text) => [...text].forEach((char, index) => view.setUint8(offset + index, char.charCodeAt(0)));
  write(0, 'RIFF');
  view.setUint32(4, 36 + samples.length * 2, true);
  write(8, 'WAVE');
  write(12, 'fmt ');
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true);
  view.setUint16(22, 1, true);
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  write(36, 'data');
  view.setUint32(40, samples.length * 2, true);
  let offset = 44;
  for (const sample of samples) {
    const clipped = Math.max(-1, Math.min(1, sample));
    view.setInt16(offset, clipped < 0 ? clipped * 32768 : clipped * 32767, true);
    offset += 2;
  }
  return new Blob([view], { type: 'audio/wav' });
}

function downsampleFloat(input, inputRate, outputRate) {
  if (outputRate >= inputRate) return input;
  const ratio = inputRate / outputRate;
  const length = Math.round(input.length / ratio);
  const out = new Float32Array(length);
  for (let i = 0; i < length; i += 1) {
    const start = Math.round(i * ratio);
    const end = Math.min(input.length, Math.round((i + 1) * ratio));
    let sum = 0;
    for (let j = start; j < end; j += 1) sum += input[j];
    out[i] = sum / Math.max(1, end - start);
  }
  return out;
}

async function enroll() {
  const profileId = $('profileId').value;
  if (!profileId) {
    addEvent('HIGH', 'Enrollment blocked', 'Create and select a voice profile before enrollment.');
    return;
  }
  if (!state.running) {
    await start();
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  state.enrolling = true;
  state.enrollSamples = [];
  $('enrollBtn').disabled = true;
  $('enrollBtn').textContent = 'Recording…';
  await new Promise((resolve) => setTimeout(resolve, 6000));
  state.enrolling = false;

  const raw = mergeFloat32(state.enrollSamples);
  if (!raw.length) {
    $('enrollBtn').disabled = false;
    $('enrollBtn').textContent = 'Record 6s enrollment';
    throw new Error('No microphone samples were captured. Check microphone permission and try again.');
  }
  const pcm = downsampleFloat(raw, state.ctx?.sampleRate || 48000, 16000);
  const blob = wavBlob(pcm, 16000);
  const form = new FormData();
  form.append('audio', blob, 'enrollment.wav');
  const response = await api(`/api/profiles/${encodeURIComponent(profileId)}/enroll`, {
    method: 'POST',
    headers: csrfHeaders(),
    body: form,
  });
  const data = await response.json();
  if (!response.ok) {
    addEvent('HIGH', 'Enrollment failed', data.detail || 'Unknown error');
  } else {
    addEvent('LOW', 'Voice profile enrolled', `${data.embedding_dim} dimensions stored for this account.`);
    await loadProfiles();
    $('profileId').value = profileId;
  }
  $('enrollBtn').disabled = false;
  $('enrollBtn').textContent = 'Record 6s enrollment';
}

function registerPwa() {
  if ('serviceWorker' in navigator && location.protocol === 'https:') {
    navigator.serviceWorker.register('/static/sw.js').catch((error) => console.warn('PWA registration failed:', error));
  }
}

function browserReadiness() {
  const issues = [];
  if (!window.isSecureContext && !['localhost', '127.0.0.1'].includes(location.hostname)) issues.push('HTTPS is required for microphone access');
  if (!navigator.mediaDevices?.getUserMedia) issues.push('microphone capture API unavailable');
  if (!(window.AudioContext || window.webkitAudioContext)) issues.push('Web Audio unavailable');
  if (!window.WebSocket) issues.push('WebSocket unavailable');
  if (issues.length) addEvent('ELEVATED', 'Browser compatibility warning', issues.join('; '));
}

function initConsole() {
  if (!$('startBtn')) return;
  ['amount', 'newBeneficiary', 'privileged', 'unknownDevice', 'callerKnown', 'urgency'].forEach((id) => {
    $(id).addEventListener('change', () => {
      if (state.ws?.readyState === WebSocket.OPEN) state.ws.send(JSON.stringify({ type: 'context', context: contextPayload() }));
    });
  });
  $('profileId').addEventListener('change', () => sendConfiguration());
  $('startBtn').onclick = () => start().catch((error) => {
    stop();
    addEvent('HIGH', 'Microphone error', error.message);
  });
  $('enrollBtn').onclick = () => enroll().catch((error) => addEvent('HIGH', 'Enrollment error', error.message));
  $('verifyBtn').onclick = async () => {
    const detail = 'Independent verification requested. Production passkey/device approval will be bound to the final HTTPS domain before launch.';
    addEvent('LOW', 'Independent verification requested', detail);
    await persistOperator('VERIFY_DEVICE', 'INFO', detail);
  };
  $('pauseBtn').onclick = async () => {
    const detail = 'Operator paused the current sensitive workflow pending independent verification.';
    addEvent('CRITICAL', 'Sensitive action paused', detail);
    await persistOperator('PAUSE_ACTION', 'CRITICAL', detail);
  };
  $('clearBtn').onclick = () => {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = 'No security events in this view.';
    $('timeline').replaceChildren(empty);
    state.events = [];
    $('incidentCount').textContent = '0';
  };
  $('logoutBtn').onclick = async () => {
    stop();
    await api('/api/auth/logout', { method: 'POST', headers: csrfHeaders() });
    location.href = '/';
  };
  $('profileForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const name = $('newProfileName').value.trim();
    if (!name) return;
    try {
      await createProfile(name);
      $('newProfileName').value = '';
    } catch (error) {
      addEvent('HIGH', 'Profile creation failed', error.message);
    }
  });
  $('accountForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const response = await api('/api/account', {
      method: 'PATCH',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ display_name: $('displayName').value.trim() || null }),
    });
    const data = await response.json();
    if (!response.ok) {
      addEvent('HIGH', 'Account update failed', data.detail || 'Could not update account');
      return;
    }
    $('userEmail').textContent = data.user.display_name || data.user.email;
    addEvent('LOW', 'Account updated', 'Your display name was saved.');
  });

  browserReadiness();
  health();
  loadMe();
  loadProfiles();
  loadIncidents();
}

initLanding();
initLogin();
initConsole();
registerPwa();
