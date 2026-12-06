import { pipeline, env } from 'https://cdn.jsdelivr.net/npm/@huggingface/transformers@3.8.1';

env.allowLocalModels = false;

// Optional: Paste your public Supabase Project URL & Anon Key to persist users & scans in Supabase.
// Note: Turn OFF "Confirm email" in Supabase -> Authentication -> Providers -> Email to skip email verification.
const SUPABASE_URL = 'https://dnvutkwiafnfvlcdnrcw.supabase.co';
const SUPABASE_ANON_KEY = 'sb_publishable_tkMWD1HcVzL6xcn5k_qOAw_LT7HvgH5';

const MODEL_ID = 'ai8shiro/deepfake-audio-wav2vec2-ONNX';
const MAX_FILE_BYTES = 10 * 1024 * 1024;
const MAX_ANALYZE_SECONDS = 30;
const ALLOWED_EXTENSIONS = ['.wav', '.mp3', '.ogg', '.flac', '.webm', '.m4a'];
const DISCLAIMER_TEXT =
  'Detection results are probabilistic indicators based on acoustic pattern analysis and do not constitute proof of speaker identity, authenticity, or fraud.';

const state = {
  supabase: null,
  session: null,
  user: null,
  detectorPromise: null,
  detectorDtype: null,
  currentAudio: {
    blob: null,
    fileName: null,
    mimeType: null,
    durationSeconds: null,
    sourceType: null,
    objectUrl: null,
  },
  currentReport: null,
  historyItems: [],
  recorder: {
    mediaRecorder: null,
    stream: null,
    chunks: [],
    audioCtx: null,
    analyser: null,
    rafId: null,
    timerId: null,
    startedAt: 0,
  },
};

const $ = (id) => document.getElementById(id);

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function showToast(message, type = 'info') {
  const container = $('toast-container');
  if (!container) return;
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 4200);
}

function formatDuration(seconds) {
  if (seconds === null || seconds === undefined || Number.isNaN(Number(seconds))) return '--:--';
  const total = Math.max(0, Math.round(Number(seconds)));
  return `${String(Math.floor(total / 60)).padStart(2, '0')}:${String(total % 60).padStart(2, '0')}`;
}

function formatBytes(bytes) {
  if (!bytes && bytes !== 0) return '--';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDate(iso) {
  if (!iso) return '--';
  try {
    return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  } catch {
    return iso;
  }
}

function statusBadgeHtml(status) {
  const s = (status || 'inconclusive').toLowerCase();
  const label = s === 'genuine' ? 'Genuine' : s === 'suspicious' ? 'Suspicious' : 'Inconclusive';
  return `<span class="status-badge status-${escapeHtml(s)}">${escapeHtml(label)}</span>`;
}

// ==================== Auth & Storage (No Email Verification) ====================
const LS_USER_KEY = 'echoshield_local_user';
const LS_ACCOUNTS_KEY = 'echoshield_local_accounts';
const LS_SCANS_KEY = 'echoshield_local_scans';

function usingSupabase() {
  return Boolean(state.supabase);
}

async function hashPassword(password) {
  if (window.crypto?.subtle) {
    const data = new TextEncoder().encode(password);
    const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(hashBuffer))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return btoa(unescape(encodeURIComponent(password)));
}

function loadLocalAccounts() {
  try {
    return JSON.parse(localStorage.getItem(LS_ACCOUNTS_KEY) || '[]');
  } catch {
    return [];
  }
}

function saveLocalAccounts(accounts) {
  localStorage.setItem(LS_ACCOUNTS_KEY, JSON.stringify(accounts));
}

async function initAuth() {
  if (SUPABASE_URL && SUPABASE_ANON_KEY && window.supabase?.createClient) {
    state.supabase = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
    const { data } = await state.supabase.auth.getSession();
    state.session = data?.session || null;
    state.user = state.session?.user || null;
    state.supabase.auth.onAuthStateChange((_ev, session) => {
      state.session = session;
      state.user = session?.user || null;
      updateAuthUI();
    });
  } else {
    const saved = localStorage.getItem(LS_USER_KEY);
    if (saved) {
      try {
        state.user = JSON.parse(saved);
        state.session = { user: state.user };
      } catch {
        localStorage.removeItem(LS_USER_KEY);
      }
    }
  }
  updateAuthUI();
}

function updateAuthUI() {
  const isAuthed = Boolean(state.session && state.user);
  document.querySelectorAll('.auth-only').forEach((el) => el.classList.toggle('hidden', !isAuthed));
  document.querySelectorAll('.public-only').forEach((el) => el.classList.toggle('hidden', isAuthed));

  if (isAuthed && $('dash-user-name')) {
    $('dash-user-name').textContent =
      state.user.user_metadata?.full_name || state.user.full_name || state.user.email?.split('@')[0] || 'Analyst';
  }
  if ($('storage-mode-label')) {
    $('storage-mode-label').textContent = usingSupabase() ? 'Supabase PostgreSQL' : 'Local Browser Storage';
  }
}

async function handleLogin(e) {
  e.preventDefault();
  const errEl = $('login-error');
  errEl.classList.add('hidden');
  const email = $('login-email').value.trim().toLowerCase();
  const password = $('login-password').value;

  if (!email || !email.includes('@') || password.length < 6) {
    errEl.textContent = 'Enter a valid email and password (min 6 characters).';
    errEl.classList.remove('hidden');
    return;
  }

  const btn = $('login-submit-btn');
  btn.disabled = true;
  btn.textContent = 'Signing in...';

  try {
    if (usingSupabase()) {
      const { data, error } = await state.supabase.auth.signInWithPassword({ email, password });
      if (error) throw error;
      state.session = data.session;
      state.user = data.user;
    } else {
      const accounts = loadLocalAccounts();
      const account = accounts.find((acc) => acc.email === email);
      if (!account) {
        throw new Error('No account found for this email. Please click "Create one instantly" below.');
      }
      const pwHash = await hashPassword(password);
      if (account.passwordHash !== pwHash) {
        throw new Error('Incorrect password. Please try again.');
      }
      const activeUser = {
        id: account.id,
        email: account.email,
        full_name: account.full_name,
        organization: account.organization,
        role: account.role,
        created_at: account.created_at,
      };
      localStorage.setItem(LS_USER_KEY, JSON.stringify(activeUser));
      state.user = activeUser;
      state.session = { user: activeUser };
    }
    updateAuthUI();
    showToast('Signed in successfully.', 'success');
    navigateTo('dashboard');
  } catch (err) {
    errEl.textContent = err.message || 'Login failed.';
    errEl.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Sign In';
  }
}

async function handleRegister(e) {
  e.preventDefault();
  const errEl = $('register-error');
  const okEl = $('register-success');
  errEl.classList.add('hidden');
  okEl.classList.add('hidden');

  const fullName = $('reg-name').value.trim();
  const organization = $('reg-org').value.trim();
  const email = $('reg-email').value.trim().toLowerCase();
  const password = $('reg-password').value;
  const confirm = $('reg-confirm').value;

  if (fullName.length < 2) {
    errEl.textContent = 'Please enter your full name.';
    errEl.classList.remove('hidden');
    return;
  }
  if (!email || !email.includes('@')) {
    errEl.textContent = 'Please enter a valid email format (e.g., name@example.com).';
    errEl.classList.remove('hidden');
    return;
  }
  if (password.length < 6) {
    errEl.textContent = 'Password must be at least 6 characters.';
    errEl.classList.remove('hidden');
    return;
  }
  if (password !== confirm) {
    errEl.textContent = 'Passwords do not match.';
    errEl.classList.remove('hidden');
    return;
  }

  const btn = $('register-submit-btn');
  btn.disabled = true;
  btn.textContent = 'Creating account...';

  try {
    if (usingSupabase()) {
      const { data, error } = await state.supabase.auth.signUp({
        email,
        password,
        options: { data: { full_name: fullName, organization } },
      });
      if (error) throw error;
      if (data.session) {
        state.session = data.session;
        state.user = data.user;
        updateAuthUI();
        showToast('Account created and signed in!', 'success');
        navigateTo('dashboard');
      } else {
        throw new Error(
          'Your Supabase project still has "Confirm email" enabled. Turn it OFF in Supabase Dashboard -> Authentication -> Providers -> Email.'
        );
      }
    } else {
      const accounts = loadLocalAccounts();
      if (accounts.some((acc) => acc.email === email)) {
        throw new Error('An account with this email already exists. Please sign in.');
      }
      const pwHash = await hashPassword(password);
      const newAccount = {
        id: 'local-' + (crypto.randomUUID ? crypto.randomUUID().slice(0, 8) : Date.now().toString(36)),
        email,
        passwordHash: pwHash,
        full_name: fullName,
        organization,
        role: 'Security Analyst',
        created_at: new Date().toISOString(),
      };
      accounts.push(newAccount);
      saveLocalAccounts(accounts);

      const activeUser = {
        id: newAccount.id,
        email: newAccount.email,
        full_name: newAccount.full_name,
        organization: newAccount.organization,
        role: newAccount.role,
        created_at: newAccount.created_at,
      };
      localStorage.setItem(LS_USER_KEY, JSON.stringify(activeUser));
      state.user = activeUser;
      state.session = { user: activeUser };
      updateAuthUI();
      showToast('Account created and signed in!', 'success');
      navigateTo('dashboard');
    }
  } catch (err) {
    errEl.textContent = err.message || 'Registration failed.';
    errEl.classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Create Account';
  }
}

async function handleLogout() {
  stopRecordingCleanup();
  clearSelectedAudio();
  if (usingSupabase()) await state.supabase.auth.signOut();
  localStorage.removeItem(LS_USER_KEY);
  state.session = null;
  state.user = null;
  updateAuthUI();
  showToast('Logged out.');
  navigateTo('landing');
}

function loadLocalScans() {
  try {
    const all = JSON.parse(localStorage.getItem(LS_SCANS_KEY) || '[]');
    if (!state.user) return all;
    return all.filter((s) => !s.user_id || s.user_id === state.user.id);
  } catch {
    return [];
  }
}

async function saveScanReport(report) {
  if (usingSupabase() && state.user) {
    const { data: scanRow, error: scanErr } = await state.supabase
      .from('audio_scans')
      .insert({
        user_id: state.user.id,
        file_name: report.file_name,
        mime_type: report.mime_type,
        file_size_bytes: report.file_size_bytes,
        duration_seconds: report.duration_seconds,
        source_type: report.source_type,
      })
      .select()
      .single();
    if (scanErr) throw scanErr;

    const { error: resErr } = await state.supabase.from('detection_results').insert({
      scan_id: scanRow.id,
      user_id: state.user.id,
      status: report.status,
      risk_score: report.risk_score,
      confidence: report.confidence,
      model_id: report.model_id,
      raw_predictions: report.raw_predictions,
      audio_metadata: report.audio_metadata,
      summary: report.summary,
      recommended_actions: report.recommended_actions,
    });
    if (resErr) throw resErr;
    report.id = scanRow.id;
    report.created_at = scanRow.created_at;
    return report;
  }

  let all = [];
  try {
    all = JSON.parse(localStorage.getItem(LS_SCANS_KEY) || '[]');
  } catch {
    all = [];
  }
  const entry = { ...report, user_id: state.user?.id || null };
  all.unshift(entry);
  localStorage.setItem(LS_SCANS_KEY, JSON.stringify(all.slice(0, 100)));
  return entry;
}

async function fetchScans() {
  if (usingSupabase() && state.user) {
    const { data, error } = await state.supabase
      .from('audio_scans')
      .select('*, detection_results(*)')
      .order('created_at', { ascending: false });
    if (error) throw error;
    return (data || []).map((row) => {
      const dr = Array.isArray(row.detection_results)
        ? row.detection_results[0] || {}
        : row.detection_results || {};
      return { ...row, ...dr, id: row.id, created_at: row.created_at, disclaimer: DISCLAIMER_TEXT };
    });
  }
  return loadLocalScans();
}

async function deleteScanById(scanId) {
  if (usingSupabase() && state.user) {
    const { error } = await state.supabase.from('audio_scans').delete().eq('id', scanId);
    if (error) throw error;
    return;
  }
  let all = [];
  try {
    all = JSON.parse(localStorage.getItem(LS_SCANS_KEY) || '[]');
  } catch {
    all = [];
  }
  localStorage.setItem(LS_SCANS_KEY, JSON.stringify(all.filter((s) => s.id !== scanId)));
}

// ==================== Real ONNX AI Inference ====================
async function loadDetectorWithDtype(dtype) {
  const label = dtype || 'default';
  $('scanner-loading-step').textContent = `Loading ONNX model (${label}) from Hugging Face...`;
  const options = {
    progress_callback: (prog) => {
      if (prog?.status === 'progress' && typeof prog.progress === 'number') {
        const pct = Math.round(prog.progress);
        $('model-progress-bar').style.width = `${pct}%`;
        $('scanner-loading-step').textContent =
          `Downloading ${prog.file || 'ONNX weights'} (${pct}%) — cached after first load...`;
      }
    },
  };
  if (dtype) options.dtype = dtype;
  const pipe = await pipeline('audio-classification', MODEL_ID, options);
  state.detectorDtype = label;
  return pipe;
}

async function runInferenceWithFallback(samples) {
  const dtypes = state.detectorDtype ? [state.detectorDtype] : ['q8', 'fp16', 'fp32', undefined];
  let lastError;

  for (const dtype of dtypes) {
    try {
      if (!state.detectorPromise || (dtype && state.detectorDtype !== dtype)) {
        state.detectorPromise = loadDetectorWithDtype(dtype);
      }
      const detector = await state.detectorPromise;
      $('model-progress-bar').style.width = '100%';
      $('scanner-loading-step').textContent = 'Running Wav2Vec2 anti-spoofing classification...';
      return await detector(samples, { top_k: 5 });
    } catch (err) {
      lastError = err;
      state.detectorPromise = null;
      state.detectorDtype = null;
    }
  }

  try {
    state.detectorPromise = loadDetectorWithDtype('fp32');
    const detector = await state.detectorPromise;
    return await detector(samples, { top_k: 5 });
  } catch (err) {
    state.detectorPromise = null;
    state.detectorDtype = null;
    throw lastError || err;
  }
}

async function decodeTo16kMono(blob) {
  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  const ctx = new AudioCtx();
  try {
    const arrayBuf = await blob.arrayBuffer();
    const decoded = await ctx.decodeAudioData(arrayBuf);
    const analyzeSec = Math.min(MAX_ANALYZE_SECONDS, decoded.duration);
    const targetRate = 16000;
    const length = Math.max(1, Math.ceil(analyzeSec * targetRate));
    const offline = new OfflineAudioContext(1, length, targetRate);
    const src = offline.createBufferSource();
    src.buffer = decoded;
    src.connect(offline.destination);
    src.start(0);
    const rendered = await offline.startRendering();
    return {
      samples: rendered.getChannelData(0),
      fullDuration: decoded.duration,
      analyzedDuration: analyzeSec,
      originalSampleRate: decoded.sampleRate,
      channels: decoded.numberOfChannels,
    };
  } finally {
    await ctx.close();
  }
}

function calibratePredictions(predictions, durationSeconds) {
  const spoofKeys = ['spoof', 'fake', 'ai', 'synthetic', 'deepfake', 'clone', 'generated', 'label_1'];
  const realKeys = ['bonafide', 'bona-fide', 'real', 'human', 'genuine', 'authentic', 'label_0'];

  let spoofProb = 0;
  let realProb = 0;

  for (const p of predictions) {
    const lbl = String(p.label || '').toLowerCase();
    const score = Math.max(0, Math.min(1, Number(p.score || 0)));
    if (spoofKeys.some((k) => lbl.includes(k))) spoofProb += score;
    else if (realKeys.some((k) => lbl.includes(k))) realProb += score;
  }

  const total = spoofProb + realProb;
  if (total <= 0) {
    throw new Error('Model returned unrecognized classification labels.');
  }

  const spoofNorm = spoofProb / total;
  const realNorm = realProb / total;
  const margin = Math.abs(spoofNorm - realNorm);
  const topProb = Math.max(spoofNorm, realNorm);

  const riskScore = Math.round(spoofNorm * 100);
  const confidence = Math.round(topProb * 1000) / 10;

  let status = 'genuine';
  let summary = '';
  let actions = [];

  if ((durationSeconds && durationSeconds < 1.5) || margin < 0.18 || topProb < 0.62) {
    status = 'inconclusive';
    summary = `Confidence margin is too narrow (${(margin * 100).toFixed(1)}%) to classify with high certainty (risk ${riskScore}/100).`;
    actions = [
      'Provide a clearer 3–15 second speech-only clip without background music.',
      'Verify speaker identity via an independent callback before acting.',
    ];
  } else if (spoofNorm >= 0.59) {
    status = 'suspicious';
    summary = `Acoustic features align with synthetic or AI-cloned speech patterns (risk ${riskScore}/100, confidence ${confidence}%).`;
    actions = [
      'Pause any sensitive financial or credential request from this audio.',
      'Confirm identity through a known trusted phone number or multi-factor check.',
    ];
  } else {
    status = 'genuine';
    summary = `Acoustic patterns align more closely with genuine human speech (risk ${riskScore}/100, confidence ${confidence}%).`;
    actions = [
      'No strong AI synthesis artifacts detected; still apply standard identity verification for sensitive requests.',
    ];
  }

  return { status, riskScore, confidence, summary, actions };
}

async function analyzeCurrentAudio() {
  if (!state.currentAudio.blob) {
    showToast('Upload or record audio first.', 'error');
    return;
  }

  const errBox = $('scanner-error');
  errBox.classList.add('hidden');
  $('scanner-loading').classList.remove('hidden');
  $('analyze-btn').disabled = true;
  $('model-progress-bar').style.width = '5%';

  try {
    $('scanner-loading-step').textContent = 'Decoding and resampling audio to 16 kHz mono...';
    const audioInfo = await decodeTo16kMono(state.currentAudio.blob);
    if (audioInfo.fullDuration < 0.5) {
      throw new Error('Audio clip is shorter than 0.5 seconds. Please provide a longer speech sample.');
    }

    const predictions = await runInferenceWithFallback(audioInfo.samples);
    const calibrated = calibratePredictions(predictions, audioInfo.analyzedDuration);

    const report = {
      id: crypto.randomUUID ? crypto.randomUUID() : Date.now().toString(36),
      file_name: state.currentAudio.fileName,
      mime_type: state.currentAudio.mimeType,
      file_size_bytes: state.currentAudio.blob.size,
      duration_seconds: Number(audioInfo.fullDuration.toFixed(2)),
      source_type: state.currentAudio.sourceType || 'upload',
      created_at: new Date().toISOString(),
      status: calibrated.status,
      risk_score: calibrated.riskScore,
      confidence: calibrated.confidence,
      model_id: `${MODEL_ID} (${state.detectorDtype || 'onnx'})`,
      raw_predictions: predictions,
      audio_metadata: {
        format: state.currentAudio.mimeType,
        sample_rate_hz: audioInfo.originalSampleRate,
        channels: audioInfo.channels,
        analyzed_window_sec: Number(audioInfo.analyzedDuration.toFixed(2)),
      },
      summary: calibrated.summary,
      recommended_actions: calibrated.actions,
      disclaimer: DISCLAIMER_TEXT,
    };

    try {
      state.currentReport = await saveScanReport(report);
      showToast('Real-time AI analysis complete.', 'success');
    } catch (saveErr) {
      state.currentReport = report;
      showToast(`Analysis complete (DB save warning: ${saveErr.message})`, 'error');
    }
    navigateTo('results');

    
  } catch (err) {
    errBox.textContent = `Detection unavailable: ${err.message}`;
    errBox.classList.remove('hidden');
    showToast('Detection failed. See details below.', 'error');
  } finally {
    $('scanner-loading').classList.add('hidden');
    $('analyze-btn').disabled = false;
  }
}

// ==================== Navigation & UI ====================
function navigateTo(routeName) {
  const valid = ['landing', 'login', 'register', 'dashboard', 'scanner', 'results', 'history', 'profile'];
  let target = valid.includes(routeName) ? routeName : 'landing';

  if (['dashboard', 'history', 'profile'].includes(target) && !state.session) {
    target = 'login';
    showToast('Sign in to view your saved dashboard & history.', 'info');
  }

  document.querySelectorAll('.page').forEach((sec) => {
    const active = sec.id === `page-${target}`;
    sec.classList.toggle('hidden', !active);
    sec.classList.toggle('active', active);
  });

  document.querySelectorAll('.nav-link').forEach((l) => {
    l.classList.toggle('active', l.dataset.route === target);
  });

  $('nav-links')?.classList.remove('open');
  if (window.location.hash !== `#${target}`) {
    try {
      history.replaceState(null, '', `#${target}`);
    } catch {
      window.location.hash = `#${target}`;
    }
  }
  window.scrollTo({ top: 0, behavior: 'smooth' });

  if (target === 'dashboard') loadDashboard();
  if (target === 'history') loadHistory();
  if (target === 'profile') loadProfile();
  if (target === 'results') renderResultsPage();
}

async function loadDashboard() {
  try {
    const scans = await fetchScans();
    const total = scans.length;
    const genuine = scans.filter((s) => s.status === 'genuine').length;
    const suspicious = scans.filter((s) => s.status === 'suspicious').length;
    const inconclusive = scans.filter((s) => s.status === 'inconclusive').length;
    const avg = total ? Math.round(scans.reduce((a, b) => a + Number(b.risk_score || 0), 0) / total) : 0;

    $('kpi-total').textContent = total;
    $('kpi-genuine').textContent = genuine;
    $('kpi-suspicious').textContent = suspicious;
    $('kpi-avg-risk').textContent = `${avg}%`;
    $('kpi-inconclusive-sub').textContent = `${inconclusive} Inconclusive`;

    drawDonutChart(genuine, suspicious, inconclusive);
    drawTrendChart([...scans].slice(0, 10).reverse());

    const tbody = $('dash-recent-tbody');
    const empty = $('dash-recent-empty');
    const wrap = $('dash-recent-wrap');
    if (!total) {
      empty.classList.remove('hidden');
      wrap.classList.add('hidden');
      tbody.innerHTML = '';
    } else {
      empty.classList.add('hidden');
      wrap.classList.remove('hidden');
      tbody.innerHTML = scans
        .slice(0, 5)
        .map(
          (s) => `
        <tr>
          <td><strong>${escapeHtml(s.file_name)}</strong></td>
          <td class="mono-tag">${escapeHtml(s.source_type || 'upload')}</td>
          <td>${escapeHtml(formatDate(s.created_at))}</td>
          <td><strong>${escapeHtml(s.risk_score)}/100</strong></td>
          <td>${statusBadgeHtml(s.status)}</td>
          <td><button type="button" class="btn btn-outline btn-sm view-report-btn" data-id="${escapeHtml(s.id)}">View</button></td>
        </tr>`
        )
        .join('');
    }
  } catch (err) {
    showToast(`Dashboard error: ${err.message}`, 'error');
  }
}

function drawDonutChart(genuine, suspicious, inconclusive) {
  const canvas = $('dash-donut-chart');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const total = genuine + suspicious + inconclusive;
  const cx = canvas.width / 2;
  const cy = canvas.height / 2;
  ctx.clearRect(0, 0, canvas.width, canvas.height);

  const segments = [
    { label: 'Genuine', value: genuine, color: '#10b981' },
    { label: 'Suspicious', value: suspicious, color: '#ef4444' },
    { label: 'Inconclusive', value: inconclusive, color: '#f59e0b' },
  ];

  if (!total) {
    ctx.beginPath();
    ctx.arc(cx, cy, 78, 0, Math.PI * 2);
    ctx.strokeStyle = 'rgba(148,163,184,0.2)';
    ctx.lineWidth = 22;
    ctx.stroke();
  } else {
    let start = -Math.PI / 2;
    segments.forEach((seg) => {
      if (!seg.value) return;
      const slice = (seg.value / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.arc(cx, cy, 78, start, start + slice);
      ctx.strokeStyle = seg.color;
      ctx.lineWidth = 22;
      ctx.stroke();
      start += slice;
    });
  }

  ctx.fillStyle = '#f8fafc';
  ctx.font = '700 24px Inter, sans-serif';
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText(String(total), cx, cy - 6);
  ctx.fillStyle = '#94a3b8';
  ctx.font = '500 12px Inter, sans-serif';
  ctx.fillText('Total Scans', cx, cy + 16);

  $('dash-donut-legend').innerHTML = segments
    .map(
      (s) =>
        `<span class="legend-item"><span class="legend-dot" style="background:${s.color}"></span>${s.label} (${s.value})</span>`
    )
    .join('');
}

function drawTrendChart(items) {
  const canvas = $('dash-trend-chart');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  ctx.fillStyle = '#94a3b8';
  ctx.font = '600 12px Inter, sans-serif';
  ctx.fillText('Recent Risk Scores (0-100)', 8, 18);

  if (!items.length) {
    ctx.fillStyle = '#64748b';
    ctx.textAlign = 'center';
    ctx.fillText('Run scans to see trend data', w / 2, h / 2);
    ctx.textAlign = 'left';
    return;
  }

  const padLeft = 34;
  const padBottom = 26;
  const padTop = 32;
  const chartW = w - padLeft - 14;
  const chartH = h - padTop - padBottom;

  ctx.strokeStyle = 'rgba(148,163,184,0.14)';
  ctx.lineWidth = 1;
  [0, 50, 100].forEach((val) => {
    const y = padTop + chartH - (val / 100) * chartH;
    ctx.beginPath();
    ctx.moveTo(padLeft, y);
    ctx.lineTo(w - 10, y);
    ctx.stroke();
    ctx.fillStyle = '#64748b';
    ctx.font = '11px JetBrains Mono, monospace';
    ctx.fillText(String(val), 4, y + 4);
  });

  const slotW = chartW / items.length;
  const barW = Math.min(28, slotW * 0.62);

  items.forEach((item, idx) => {
    const score = Math.max(0, Math.min(100, Number(item.risk_score || 0)));
    const barH = Math.max(4, (score / 100) * chartH);
    const x = padLeft + idx * slotW + (slotW - barW) / 2;
    const y = padTop + chartH - barH;
    ctx.fillStyle =
      item.status === 'suspicious' ? '#ef4444' : item.status === 'genuine' ? '#10b981' : '#f59e0b';
    ctx.fillRect(x, y, barW, barH);
    ctx.fillStyle = '#cbd5e1';
    ctx.font = '10px JetBrains Mono, monospace';
    ctx.textAlign = 'center';
    ctx.fillText(`${score}`, x + barW / 2, y - 5);
  });
  ctx.textAlign = 'left';
}

// ==================== Scanner File & Mic Handling ====================
function switchScannerTab(tabName) {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabName);
  });
  $('panel-upload')?.classList.toggle('hidden', tabName !== 'upload');
  $('panel-record')?.classList.toggle('hidden', tabName !== 'record');
}

function validateClientFile(file) {
  const lower = (file.name || '').toLowerCase();
  const validExt = ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext));
  const validMime = (file.type || '').startsWith('audio/');
  if (!validExt && !validMime) {
    throw new Error('Unsupported format. Please upload WAV, MP3, OGG, FLAC, or WebM audio.');
  }
  if (file.size <= 0) throw new Error('Audio file is empty.');
  if (file.size > MAX_FILE_BYTES) throw new Error('Audio file exceeds 10 MB.');
}

async function setSelectedAudio(blob, fileName, sourceType) {
  clearSelectedAudio();
  $('scanner-error')?.classList.add('hidden');

  const objectUrl = URL.createObjectURL(blob);
  state.currentAudio = {
    blob,
    fileName,
    mimeType: blob.type || 'audio/wav',
    durationSeconds: null,
    sourceType,
    objectUrl,
  };

  const player = $('audio-player');
  player.src = objectUrl;

  $('preview-source-badge').textContent =
    sourceType === 'recording' ? 'Microphone Recording' : 'Uploaded Audio';
  $('preview-filename').textContent = fileName;
  $('preview-meta').textContent = `Duration: calculating... • Size: ${formatBytes(blob.size)}`;
  $('audio-preview-box').classList.remove('hidden');

  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    const ctx = new AudioCtx();
    try {
      const buf = await blob.arrayBuffer();
      const audioBuf = await ctx.decodeAudioData(buf);
      state.currentAudio.durationSeconds = audioBuf.duration;
      drawStaticWaveform(audioBuf);
      $('preview-meta').textContent =
        `Duration: ${formatDuration(audioBuf.duration)} (${audioBuf.duration.toFixed(1)}s) • Size: ${formatBytes(blob.size)}`;
    } finally {
      await ctx.close();
    }
  } catch {
    player.addEventListener(
      'loadedmetadata',
      () => {
        if (Number.isFinite(player.duration)) {
          state.currentAudio.durationSeconds = player.duration;
          $('preview-meta').textContent =
            `Duration: ${formatDuration(player.duration)} (${player.duration.toFixed(1)}s) • Size: ${formatBytes(blob.size)}`;
        }
      },
      { once: true }
    );
  }
}

function clearSelectedAudio() {
  if (state.currentAudio.objectUrl) URL.revokeObjectURL(state.currentAudio.objectUrl);
  state.currentAudio = {
    blob: null,
    fileName: null,
    mimeType: null,
    durationSeconds: null,
    sourceType: null,
    objectUrl: null,
  };
  const player = $('audio-player');
  if (player) {
    player.pause();
    player.removeAttribute('src');
    player.load();
  }
  if ($('scanner-file-input')) $('scanner-file-input').value = '';
  $('audio-preview-box')?.classList.add('hidden');
  $('scanner-error')?.classList.add('hidden');
}

function drawStaticWaveform(audioBuffer) {
  const canvas = $('static-waveform');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const data = audioBuffer.getChannelData(0);
  const w = canvas.width;
  const h = canvas.height;
  const step = Math.max(1, Math.floor(data.length / 110));
  const barCount = Math.floor(data.length / step);
  const slotW = w / barCount;

  ctx.clearRect(0, 0, w, h);
  const grad = ctx.createLinearGradient(0, 0, w, 0);
  grad.addColorStop(0, '#3b82f6');
  grad.addColorStop(1, '#8b5cf6');
  ctx.fillStyle = grad;

  for (let i = 0; i < barCount; i++) {
    let peak = 0;
    for (let j = 0; j < step; j++) {
      const val = Math.abs(data[i * step + j] || 0);
      if (val > peak) peak = val;
    }
    const barH = Math.max(4, peak * (h - 14));
    ctx.fillRect(i * slotW, (h - barH) / 2, Math.max(2, slotW * 0.68), barH);
  }
}

async function startRecording() {
  if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
    showToast('Microphone recording is not supported in this browser.', 'error');
    return;
  }

  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const mediaRecorder = new MediaRecorder(stream);
    const chunks = [];

    mediaRecorder.ondataavailable = (ev) => {
      if (ev.data?.size > 0) chunks.push(ev.data);
    };

    mediaRecorder.onstop = async () => {
      stopRecordingCleanup(false);
      const rawBlob = new Blob(chunks, { type: mediaRecorder.mimeType || 'audio/webm' });
      if (rawBlob.size === 0) {
        showToast('Recording was empty. Please try again.', 'error');
        return;
      }
      const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      await setSelectedAudio(rawBlob, `mic-recording-${ts}.webm`, 'recording');
    };

    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    const audioCtx = new AudioCtx();
    const source = audioCtx.createMediaStreamSource(stream);
    const analyser = audioCtx.createAnalyser();
    analyser.fftSize = 256;
    source.connect(analyser);

    state.recorder = {
      mediaRecorder,
      stream,
      chunks,
      audioCtx,
      analyser,
      rafId: null,
      timerId: null,
      startedAt: Date.now(),
    };

    mediaRecorder.start(200);
    $('rec-indicator').classList.add('recording');
    $('rec-status-text').textContent = 'Recording Live Audio...';
    $('start-rec-btn').classList.add('hidden');
    $('stop-rec-btn').classList.remove('hidden');

    state.recorder.timerId = setInterval(() => {
      const elapsed = (Date.now() - state.recorder.startedAt) / 1000;
      $('rec-timer').textContent = formatDuration(elapsed);
      if (elapsed >= 45) stopRecording();
    }, 250);

    drawLiveWaveform();
  } catch (err) {
    showToast(`Microphone error: ${err.message}`, 'error');
  }
}

function drawLiveWaveform() {
  const { analyser } = state.recorder;
  if (!analyser) return;
  const canvas = $('live-waveform');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const bufLen = analyser.frequencyBinCount;
  const dataArray = new Uint8Array(bufLen);

  const render = () => {
    if (!state.recorder.analyser) return;
    analyser.getByteTimeDomainData(dataArray);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.lineWidth = 2.5;
    ctx.strokeStyle = '#60a5fa';
    ctx.beginPath();
    const sliceW = canvas.width / bufLen;
    let x = 0;
    for (let i = 0; i < bufLen; i++) {
      const y = ((dataArray[i] / 128.0) * canvas.height) / 2;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
      x += sliceW;
    }
    ctx.lineTo(canvas.width, canvas.height / 2);
    ctx.stroke();
    state.recorder.rafId = requestAnimationFrame(render);
  };
  render();
}

function stopRecording() {
  const rec = state.recorder.mediaRecorder;
  if (rec && rec.state !== 'inactive') rec.stop();
  else stopRecordingCleanup();
}

function stopRecordingCleanup(stopRec = true) {
  if (stopRec && state.recorder.mediaRecorder?.state === 'recording') {
    try { state.recorder.mediaRecorder.stop(); } catch { /* ignore */ }
  }
  if (state.recorder.rafId) cancelAnimationFrame(state.recorder.rafId);
  if (state.recorder.timerId) clearInterval(state.recorder.timerId);
  if (state.recorder.stream) state.recorder.stream.getTracks().forEach((t) => t.stop());
  if (state.recorder.audioCtx && state.recorder.audioCtx.state !== 'closed') {
    state.recorder.audioCtx.close().catch(() => {});
  }
  state.recorder.analyser = null;
  state.recorder.stream = null;
  $('rec-indicator')?.classList.remove('recording');
  if ($('rec-status-text')) $('rec-status-text').textContent = 'Microphone Ready';
  $('start-rec-btn')?.classList.remove('hidden');
  $('stop-rec-btn')?.classList.add('hidden');
}

// ==================== Results, History, Profile ====================
function renderResultsPage() {
  const report = state.currentReport;
  if (!report) {
    $('results-empty')?.classList.remove('hidden');
    $('results-content')?.classList.add('hidden');
    return;
  }

  $('results-empty').classList.add('hidden');
  $('results-content').classList.remove('hidden');

  const score = Math.max(0, Math.min(100, Number(report.risk_score ?? 0)));
  const status = (report.status || 'inconclusive').toLowerCase();
  const circumference = 2 * Math.PI * 52;
  const ring = $('risk-ring-fill');
  ring.style.strokeDasharray = `${circumference}`;
  ring.style.strokeDashoffset = `${circumference - (score / 100) * circumference}`;
  ring.style.stroke = status === 'suspicious' ? '#ef4444' : status === 'genuine' ? '#10b981' : '#f59e0b';

  $('res-risk-score').textContent = String(score);
  const badge = $('res-status-badge');
  badge.className = `status-badge status-${status}`;
  badge.textContent =
    status === 'suspicious' ? 'Suspicious • Potential AI Clone' : status === 'genuine' ? 'Genuine • Likely Human' : 'Inconclusive';

  $('res-headline').textContent =
    status === 'suspicious'
      ? 'Synthetic or Cloned Speech Indicators Detected'
      : status === 'genuine'
        ? 'No Strong AI Spoofing Artifacts Detected'
        : 'Signal Margin Too Narrow for High-Confidence Call';

  $('res-summary').textContent = report.summary || '';
  $('res-confidence').textContent = `${Number(report.confidence || 0).toFixed(1)}%`;
  $('res-model-id').textContent = report.model_id || MODEL_ID;

  const meta = report.audio_metadata || {};
  const details = [
    ['File Name', report.file_name || '--'],
    ['Source', report.source_type === 'recording' ? 'Microphone' : 'File Upload'],
    ['Duration', report.duration_seconds ? `${Number(report.duration_seconds).toFixed(2)} sec` : '--'],
    ['File Size', formatBytes(report.file_size_bytes)],
    ['Sample Rate', meta.sample_rate_hz ? `${meta.sample_rate_hz} Hz` : '--'],
    ['Analyzed At', formatDate(report.created_at)],
  ];
  $('res-audio-details').innerHTML = details
    .map(([k, v]) => `<div><dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd></div>`)
    .join('');

  const preds = Array.isArray(report.raw_predictions) ? report.raw_predictions : [];
  $('res-class-bars').innerHTML = preds
    .map((p) => {
      const pct = Math.round(Number(p.score || 0) * 1000) / 10;
      return `
        <div>
          <div class="class-bar-head">
            <strong>${escapeHtml(String(p.label || '').toUpperCase())}</strong>
            <span class="mono-tag">${pct.toFixed(1)}%</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${Math.min(100, Math.max(0, pct))}%"></div></div>
        </div>`;
    })
    .join('');

  $('res-actions-list').innerHTML = (report.recommended_actions || [])
    .map((a) => `<li>${escapeHtml(a)}</li>`)
    .join('');
  $('res-disclaimer').textContent = report.disclaimer || DISCLAIMER_TEXT;
}

function downloadJsonReport() {
  if (!state.currentReport) return;
  const blob = new Blob([JSON.stringify(state.currentReport, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `echoshield-report-${state.currentReport.id || 'scan'}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

async function loadHistory() {
  try {
    state.historyItems = await fetchScans();
    renderHistoryTable();
  } catch (err) {
    showToast(`History error: ${err.message}`, 'error');
  }
}

function renderHistoryTable() {
  const query = ($('history-search')?.value || '').trim().toLowerCase();
  const filter = $('history-filter')?.value || 'all';
  const filtered = state.historyItems.filter(
    (item) =>
      (item.file_name || '').toLowerCase().includes(query) &&
      (filter === 'all' || (item.status || '').toLowerCase() === filter)
  );

  const tbody = $('history-tbody');
  const empty = $('history-empty');
  const wrap = $('history-table-wrap');
  if (!filtered.length) {
    empty.classList.remove('hidden');
    wrap.classList.add('hidden');
    tbody.innerHTML = '';
    return;
  }

  empty.classList.add('hidden');
  wrap.classList.remove('hidden');
  tbody.innerHTML = filtered
    .map(
      (item) => `
    <tr>
      <td><strong>${escapeHtml(item.file_name)}</strong></td>
      <td>${escapeHtml(formatDate(item.created_at))}</td>
      <td class="mono-tag">${item.duration_seconds ? `${Number(item.duration_seconds).toFixed(1)}s` : '--'}</td>
      <td><strong>${escapeHtml(item.risk_score)}/100</strong></td>
      <td>${statusBadgeHtml(item.status)}</td>
      <td>
        <div class="table-actions">
          <button type="button" class="btn btn-outline btn-sm view-report-btn" data-id="${escapeHtml(item.id)}">View</button>
          <button type="button" class="btn btn-danger btn-sm delete-report-btn" data-id="${escapeHtml(item.id)}">Delete</button>
        </div>
      </td>
    </tr>`
    )
    .join('');
}

async function openReportById(scanId) {
  const items = state.historyItems.length ? state.historyItems : await fetchScans();
  const found = items.find((s) => s.id === scanId);
  if (found) {
    state.currentReport = found;
    navigateTo('results');
  } else {
    showToast('Report not found.', 'error');
  }
}

async function handleDeleteReport(scanId) {
  if (!window.confirm('Delete this scan report permanently?')) return;
  try {
    await deleteScanById(scanId);
    state.historyItems = state.historyItems.filter((s) => s.id !== scanId);
    if (state.currentReport?.id === scanId) state.currentReport = null;
    renderHistoryTable();
    showToast('Report deleted.', 'success');
  } catch (err) {
    showToast(`Delete failed: ${err.message}`, 'error');
  }
}

function loadProfile() {
  if (!state.user) return;
  $('prof-email').value = state.user.email || '';
  $('prof-name').value = state.user.user_metadata?.full_name || state.user.full_name || '';
  $('prof-org').value = state.user.user_metadata?.organization || state.user.organization || '';
  $('prof-role').value = state.user.role || 'Security Analyst';
  $('profile-msg').classList.add('hidden');
}

async function saveProfile(e) {
  e.preventDefault();
  if (!state.user) return;
  const fullName = $('prof-name').value.trim();
  const organization = $('prof-org').value.trim();
  const role = $('prof-role').value.trim() || 'Security Analyst';

  try {
    if (usingSupabase()) {
      const { error } = await state.supabase.from('user_profiles').upsert({
        id: state.user.id,
        email: state.user.email,
        full_name: fullName,
        organization,
        role,
        updated_at: new Date().toISOString(),
      });
      if (error) throw error;
    } else {
      state.user = { ...state.user, full_name: fullName, organization, role };
      localStorage.setItem(LS_USER_KEY, JSON.stringify(state.user));

      const accounts = loadLocalAccounts();
      const idx = accounts.findIndex((a) => a.email === state.user.email);
      if (idx !== -1) {
        accounts[idx] = { ...accounts[idx], full_name: fullName, organization, role };
        saveLocalAccounts(accounts);
      }
    }
    updateAuthUI();
    const msgEl = $('profile-msg');
    msgEl.className = 'alert alert-success';
    msgEl.textContent = 'Profile saved.';
    msgEl.classList.remove('hidden');
  } catch (err) {
    const msgEl = $('profile-msg');
    msgEl.className = 'alert alert-error';
    msgEl.textContent = err.message || 'Save failed.';
    msgEl.classList.remove('hidden');
  }
}

// ==================== Event Bindings & Startup ====================
function setupDropzone(zoneId, inputId, onFile) {
  const zone = $(zoneId);
  const input = $(inputId);
  if (!zone || !input) return;

  input.addEventListener('change', () => {
    if (input.files?.[0]) onFile(input.files[0]);
  });
  zone.addEventListener('dragover', (e) => {
    e.preventDefault();
    zone.classList.add('dragover');
  });
  zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('dragover');
    if (e.dataTransfer?.files?.[0]) onFile(e.dataTransfer.files[0]);
  });
}

function bindEvents() {
  document.addEventListener('click', (e) => {
    const scrollEl = e.target.closest('[data-scroll]');
    if (scrollEl) {
      e.preventDefault();
      navigateTo('landing');
      setTimeout(() => document.getElementById(scrollEl.dataset.scroll)?.scrollIntoView({ behavior: 'smooth' }), 60);
      return;
    }

    const routeEl = e.target.closest('[data-route]');
    if (routeEl) {
      e.preventDefault();
      navigateTo(routeEl.dataset.route);
      return;
    }

    const viewBtn = e.target.closest('.view-report-btn');
    if (viewBtn) {
      openReportById(viewBtn.dataset.id);
      return;
    }

    const delBtn = e.target.closest('.delete-report-btn');
    if (delBtn) handleDeleteReport(delBtn.dataset.id);
  });

  window.addEventListener('hashchange', () => {
    const route = window.location.hash.replace('#', '').replace(/^\//, '');
    navigateTo(route === 'scan' ? 'scanner' : route || 'landing');
  });

  $('mobile-menu-btn')?.addEventListener('click', () => {
    const open = $('nav-links').classList.toggle('open');
    $('mobile-menu-btn').setAttribute('aria-expanded', String(open));
  });

  $('hero-start-btn')?.addEventListener('click', () => navigateTo('scanner'));

  document.querySelectorAll('.toggle-pw').forEach((btn) => {
    btn.addEventListener('click', () => {
      const input = $(btn.dataset.target);
      if (!input) return;
      const hidden = input.type === 'password';
      input.type = hidden ? 'text' : 'password';
      btn.textContent = hidden ? 'Hide' : 'Show';
    });
  });

  $('login-form')?.addEventListener('submit', handleLogin);
  $('register-form')?.addEventListener('submit', handleRegister);
  $('nav-logout-btn')?.addEventListener('click', handleLogout);
  $('profile-logout-btn')?.addEventListener('click', handleLogout);
  $('profile-form')?.addEventListener('submit', saveProfile);

  setupDropzone('quick-dropzone', 'quick-file-input', async (file) => {
    try {
      validateClientFile(file);
      navigateTo('scanner');
      switchScannerTab('upload');
      await setSelectedAudio(file, file.name, 'upload');
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchScannerTab(btn.dataset.tab));
  });

  setupDropzone('scanner-dropzone', 'scanner-file-input', async (file) => {
    try {
      validateClientFile(file);
      await setSelectedAudio(file, file.name, 'upload');
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  $('start-rec-btn')?.addEventListener('click', startRecording);
  $('stop-rec-btn')?.addEventListener('click', stopRecording);
  $('delete-audio-btn')?.addEventListener('click', clearSelectedAudio);
  $('analyze-btn')?.addEventListener('click', analyzeCurrentAudio);
  $('download-json-btn')?.addEventListener('click', downloadJsonReport);
  $('print-report-btn')?.addEventListener('click', () => window.print());
  $('history-search')?.addEventListener('input', renderHistoryTable);
  $('history-filter')?.addEventListener('change', renderHistoryTable);
}

async function init() {
  bindEvents();
  await initAuth();
  const raw = window.location.hash.replace('#', '').replace(/^\//, '');
  navigateTo(raw === 'scan' ? 'scanner' : raw || 'landing');
}

document.addEventListener('DOMContentLoaded', init);
