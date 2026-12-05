/* =====================================================================
   EchoShield AI – single-file application logic
   ---------------------------------------------------------------------
   Auth + database : Supabase (anon key is PUBLIC by design; data is
                     protected by Row Level Security – SQL below).
   Voice detection : A pretrained audio-classification model run in the
                     browser with Transformers.js (real inference, no
                     secret keys, audio never leaves the device).

   ONE-TIME SUPABASE SQL (Supabase dashboard → SQL Editor → run):

   create table public.scans (
     id uuid primary key default gen_random_uuid(),
     user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
     file_name text not null,
     duration numeric,
     label text not null,          -- 'genuine' | 'ai' | 'inconclusive'
     risk text not null,           -- 'Low' | 'Medium' | 'High'
     fake_score numeric,           -- 0..1 probability of AI-generated
     scores jsonb,                 -- raw model output
     model text,
     created_at timestamptz not null default now()
   );
   alter table public.scans enable row level security;
   create policy "select own" on public.scans for select using (auth.uid() = user_id);
   create policy "insert own" on public.scans for insert with check (auth.uid() = user_id);
   create policy "delete own" on public.scans for delete using (auth.uid() = user_id);
   ===================================================================== */

/* ------------------------- CONFIG (edit these) ------------------------- */
const CONFIG = {
  SUPABASE_URL: "https://dnvutkwiafnfvlcdnrcw.supabase.co/rest/v1/",        // e.g. https://abcdxyz.supabase.co
  SUPABASE_ANON_KEY: "sb_publishable_tkMWD1HcVzL6xcn5k_qOAw_LT7HvgH5",   // Project Settings → API → "anon public" key (NOT service_role!)

  // Hugging Face model id used for detection. It MUST have ONNX weights
  // (an /onnx folder) to run with Transformers.js, and be an audio-classification
  // model whose labels distinguish real vs fake (e.g. "real"/"fake", "bonafide"/"spoof").
  MODEL_ID: "MelodyMachine/Deepfake-audio-detection-V2",

  TRANSFORMERS_URL: "https://cdn.jsdelivr.net/npm/@huggingface/transformers@3.0.2",
  MAX_MB: 10,
  MAX_SECONDS: 30,           // only first N seconds are analysed
  MIN_SECONDS: 1.5,
  AI_THRESHOLD: 0.70,        // fake prob >= this  → Potentially AI-Generated (High)
  GENUINE_THRESHOLD: 0.30,   // fake prob <= this  → Likely Genuine (Low)
};

/* ------------------------------ helpers ------------------------------ */
const $ = (s, r = document) => r.querySelector(s);
const app = $("#app");
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtDate = (s) => new Date(s).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
const configured = () => CONFIG.SUPABASE_URL && CONFIG.SUPABASE_ANON_KEY;
let sb = null, user = null;
let pending = null;          // {file, url, recorded}
let recorder = null;         // active recording state
let classifier = null;       // cached model pipeline

function toast(msg, type = "") {
  const t = document.createElement("div");
  t.className = "toast " + type; t.textContent = msg;
  $("#toasts").appendChild(t); setTimeout(() => t.remove(), 4500);
}
const go = (h) => { if (location.hash === h) route(); else location.hash = h; };
const fmtSize = (b) => (b / 1024 / 1024).toFixed(2) + " MB";
const LABEL_TEXT = { genuine: "Likely Genuine Voice", ai: "Potentially AI-Generated Voice", inconclusive: "Inconclusive – More Analysis Required" };
const badge = (risk) => `<span class="badge b-${risk.toLowerCase()}">${esc(risk)} risk</span>`;

/* ------------------------------- nav -------------------------------- */
function renderNav(page) {
  const a = (h, t, key) => `<a href="${h}" class="${page === key ? "active" : ""}">${t}</a>`;
  const links = user
    ? a("#/dashboard", "Dashboard", "dashboard") + a("#/scan", "New Scan", "scan") + a("#/history", "History", "history") + a("#/profile", "Profile", "profile") + `<button class="linkbtn" id="logout">Logout</button>`
    : a("#/", "Home", "") + a("#/login", "Login", "login") + `<a class="btn sm" href="#/signup">Sign Up</a>`;
  $("#nav").innerHTML = `<div class="nav"><div class="nav-in">
    <a class="brand" href="${user ? "#/dashboard" : "#/"}">🛡️ <span>EchoShield AI</span></a>
    <button class="burger" id="burger" aria-label="Menu">☰</button>
    <nav class="links" id="links">${links}</nav></div></div>`;
  $("#burger").onclick = () => $("#links").classList.toggle("open");
  $("#links").onclick = (e) => { if (e.target.closest("a,button")) $("#links").classList.remove("open"); };
  const lo = $("#logout"); if (lo) lo.onclick = logout;
}

/* ------------------------------- auth ------------------------------- */
function validatePassword(p) {
  if (p.length < 8) return "Password must be at least 8 characters.";
  if (!/[a-z]/.test(p)) return "Password needs a lowercase letter.";
  if (!/[A-Z]/.test(p)) return "Password needs an uppercase letter.";
  if (!/[0-9]/.test(p)) return "Password needs a number.";
  return null;
}
async function logout() {
  await sb.auth.signOut(); user = null; pending = null; toast("Logged out.", "ok"); go("#/");
}
function needConfig() {
  app.innerHTML = `<div class="card auth"><h2>Setup required</h2>
    <p class="muted mt">Authentication and history storage need a Supabase project. Open <code>app.js</code>, fill in
    <code>SUPABASE_URL</code> and <code>SUPABASE_ANON_KEY</code>, run the SQL at the top of the file, then redeploy.</p></div>`;
}

function authPage(mode) {
  if (!configured()) return needConfig();
  const signup = mode === "signup";
  app.innerHTML = `<form class="card auth" id="af" novalidate>
    <h2>${signup ? "Create your account" : "Welcome back"}</h2>
    <p class="muted">${signup ? "Start detecting cloned voices in minutes." : "Log in to your EchoShield dashboard."}</p>
    ${signup ? `<label for="name">Full name</label><input id="name" type="text" autocomplete="name" required />` : ""}
    <label for="email">Email</label><input id="email" type="email" autocomplete="email" required />
    <label for="pw">Password</label><input id="pw" type="password" autocomplete="${signup ? "new-password" : "current-password"}" required />
    ${signup ? `<div class="hint">At least 8 characters with upper-case, lower-case and a number.</div>
    <label for="pw2">Confirm password</label><input id="pw2" type="password" autocomplete="new-password" required />` : ""}
    <div id="msg"></div>
    <button class="btn mt" style="width:100%" id="sub">${signup ? "Sign Up" : "Login"}</button>
    <p class="muted small mt">${signup ? `Already have an account? <a href="#/login">Login</a>` : `New here? <a href="#/signup">Create an account</a>`}</p>
  </form>`;
  $("#af").onsubmit = async (e) => {
    e.preventDefault();
    const msg = $("#msg"), btn = $("#sub");
    const email = $("#email").value.trim(), pw = $("#pw").value;
    const fail = (t) => (msg.innerHTML = `<div class="err">${esc(t)}</div>`);
    if (!/^\S+@\S+\.\S+$/.test(email)) return fail("Enter a valid email address.");
    if (signup) {
      const name = $("#name").value.trim();
      if (!name) return fail("Please enter your name.");
      const pe = validatePassword(pw); if (pe) return fail(pe);
      if (pw !== $("#pw2").value) return fail("Passwords do not match.");
      btn.disabled = true; btn.textContent = "Creating…";
      const { data, error } = await sb.auth.signUp({ email, password: pw, options: { data: { full_name: name } } });
      btn.disabled = false; btn.textContent = "Sign Up";
      if (error) return fail(error.message);
      if (!data.session) { msg.innerHTML = `<div class="ok">Account created. Check your email to confirm your address, then log in.</div>`; return; }
      toast("Welcome to EchoShield AI!", "ok");
    } else {
      btn.disabled = true; btn.textContent = "Signing in…";
      const { error } = await sb.auth.signInWithPassword({ email, password: pw });
      btn.disabled = false; btn.textContent = "Login";
      if (error) return fail(error.message);
    }
    go("#/dashboard");
  };
}

/* ------------------------------- home ------------------------------- */
function homePage() {
  const cta = user
    ? `<a class="btn lg" href="#/scan">Start a Scan</a><a class="btn ghost lg" href="#/dashboard">Dashboard</a>`
    : `<a class="btn lg" href="#/signup">Get Started</a><a class="btn ghost lg" href="#/login">Login</a><a class="btn ghost lg" href="#/signup">Sign Up</a>`;
  app.innerHTML = `
  <section class="hero">
    <span class="pill">AI voice-clone & deepfake audio detection</span>
    <h1><span class="grad">EchoShield AI</span></h1>
    <p class="tagline">Detect the Fake. Protect the Voice.</p>
    <div class="row">${cta}</div>
  </section>

  <section class="mt2"><h2>How voice-cloning scams work</h2>
    <div class="grid g3 mt">
      <div class="card"><div class="step-n">1</div><h3>Collect a sample</h3><p class="muted">Scammers grab a few seconds of someone's voice from social media, voicemails or calls.</p></div>
      <div class="card"><div class="step-n">2</div><h3>Clone the voice</h3><p class="muted">Cheap AI tools turn that sample into a convincing synthetic voice that can say anything.</p></div>
      <div class="card"><div class="step-n">3</div><h3>Create urgency</h3><p class="muted">A "relative" or "boss" calls in an emergency and pushes you to send money or share codes immediately.</p></div>
    </div></section>

  <section class="mt2"><h2>Key features</h2>
    <div class="grid g3 mt">
      <div class="card"><div class="icon">🎙️</div><h3>Upload or record</h3><p class="muted">Analyse WAV/MP3 files or record straight from your microphone.</p></div>
      <div class="card"><div class="icon">🧠</div><h3>Real model inference</h3><p class="muted">Results come from an actual pretrained deepfake-audio model – never random numbers.</p></div>
      <div class="card"><div class="icon">📊</div><h3>Clear risk reports</h3><p class="muted">Low / Medium / High risk, confidence and practical safety advice.</p></div>
      <div class="card"><div class="icon">🔒</div><h3>Private by design</h3><p class="muted">Audio is analysed on your device. Only the result is saved to your account.</p></div>
      <div class="card"><div class="icon">🗂️</div><h3>Personal history</h3><p class="muted">Review or delete past reports whenever you like.</p></div>
      <div class="card"><div class="icon">📱</div><h3>Works everywhere</h3><p class="muted">Responsive on desktop, tablet and mobile.</p></div>
    </div></section>

  <section class="mt2 warn"><strong>Important:</strong> automated detection is not perfect. A result cannot independently prove who is speaking or that fraud has occurred. Always verify through a trusted channel.</section>`;
}

/* ----------------------------- data layer ---------------------------- */
async function fetchScans() {
  const { data, error } = await sb.from("scans").select("*").order("created_at", { ascending: false });
  if (error) throw error; return data;
}

/* ----------------------------- dashboard ----------------------------- */
function donut(g, a, i) {
  const total = g + a + i, C = 2 * Math.PI * 40;
  if (!total) return `<svg width="130" height="130" viewBox="0 0 100 100"><circle cx="50" cy="50" r="40" fill="none" stroke="#243063" stroke-width="14"/></svg>`;
  let off = 0;
  const seg = (n, col) => { const len = (n / total) * C; const s = `<circle cx="50" cy="50" r="40" fill="none" stroke="${col}" stroke-width="14" stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-off}" transform="rotate(-90 50 50)"/>`; off += len; return n ? s : ""; };
  return `<svg width="130" height="130" viewBox="0 0 100 100"><circle cx="50" cy="50" r="40" fill="none" stroke="#0a1030" stroke-width="14"/>${seg(g, "#22c55e")}${seg(i, "#f59e0b")}${seg(a, "#ef4444")}</svg>`;
}
async function dashboardPage() {
  app.innerHTML = `<div class="empty"><span class="spin"></span></div>`;
  let scans; try { scans = await fetchScans(); } catch (e) { return app.innerHTML = `<div class="err">Could not load data: ${esc(e.message)}. Did you run the SQL setup?</div>`; }
  const g = scans.filter((s) => s.label === "genuine").length, a = scans.filter((s) => s.label === "ai").length, i = scans.length - g - a;
  const name = user.user_metadata?.full_name || user.email;
  app.innerHTML = `
  <div class="page-head row between"><div><h1>Hello, ${esc(name.split(" ")[0])} 👋</h1><p class="muted">Your voice-security overview.</p></div>
    <a class="btn lg" href="#/scan">＋ New Audio Scan</a></div>
  <div class="grid g4">
    <div class="card stat"><div class="num">${scans.length}</div><div class="lbl">Audio files analysed</div></div>
    <div class="card stat"><div class="num" style="color:var(--red)">${a}</div><div class="lbl">Potentially AI-generated</div></div>
    <div class="card stat"><div class="num" style="color:var(--green)">${g}</div><div class="lbl">Likely genuine</div></div>
    <div class="card stat"><div class="num" style="color:var(--amber)">${i}</div><div class="lbl">Inconclusive</div></div>
  </div>
  <div class="grid g2 mt">
    <div class="card"><h3>Result breakdown</h3><div class="donut mt">${donut(g, a, i)}
      <div class="legend"><div><i style="background:#22c55e"></i>Genuine: ${g}</div><div><i style="background:#ef4444"></i>AI-generated: ${a}</div><div><i style="background:#f59e0b"></i>Inconclusive: ${i}</div></div></div></div>
    <div class="card"><h3>Recent activity</h3>
      ${scans.length ? `<div class="mt">${scans.slice(0, 5).map((s) => `<div class="row between" style="padding:10px 0;border-bottom:1px solid var(--line)">
        <div><a href="#/result/${s.id}">${esc(s.file_name)}</a><div class="muted small">${fmtDate(s.created_at)}</div></div>${badge(s.risk)}</div>`).join("")}</div>
        <a class="small" href="#/history">View all →</a>` : `<div class="empty">No scans yet. <a href="#/scan">Analyse your first recording</a>.</div>`}
    </div>
  </div>`;
}

/* ------------------------------ scan page ---------------------------- */
function setPending(file, recorded = false) {
  clearPending();
  pending = { file, url: URL.createObjectURL(file), recorded };
}
function clearPending() { if (pending) URL.revokeObjectURL(pending.url); pending = null; }

function validateFile(file, recorded) {
  if (!recorded && !/\.(wav|mp3)$/i.test(file.name) && !/^audio\/(wav|x-wav|wave|mpeg|mp3)$/.test(file.type)) return "Unsupported format. Please upload a WAV or MP3 file.";
  if (file.size === 0) return "This file is empty.";
  if (file.size > CONFIG.MAX_MB * 1024 * 1024) return `File too large (${fmtSize(file.size)}). Maximum is ${CONFIG.MAX_MB} MB.`;
  return null;
}

function scanPage() {
  const draw = () => {
    app.innerHTML = `
    <div class="page-head"><h1>Audio Detection</h1><p class="muted">Upload a WAV/MP3 or record with your microphone. Max ${CONFIG.MAX_MB} MB; the first ${CONFIG.MAX_SECONDS}s are analysed.</p></div>
    <div class="card">
      ${pending ? `
        <div class="file-row"><div><strong>${esc(pending.file.name)}</strong><div class="muted small">${fmtSize(pending.file.size)}${pending.recorded ? " · recorded" : ""}</div></div>
          <button class="btn ghost sm" id="rm">✕ Remove</button></div>
        <audio controls src="${pending.url}"></audio>
        <div class="row mt"><button class="btn lg" id="an">🔍 Analyze Audio</button></div>
        <div id="prog"></div>`
      : recorder ? `
        <div class="row" style="justify-content:center;padding:30px 0"><span class="rec-dot"></span><strong id="rt">Recording… 0s</strong>
          <button class="btn danger" id="stop">■ Stop</button></div>`
      : `
        <div class="drop" id="drop" tabindex="0" role="button" aria-label="Upload audio"><div class="big">🎧</div>
          <h3>Drop an audio file here or click to browse</h3><p class="muted small">WAV or MP3 · up to ${CONFIG.MAX_MB} MB</p>
          <input id="file" type="file" accept=".wav,.mp3,audio/wav,audio/mpeg" hidden /></div>
        <div class="row mt" style="justify-content:center"><span class="muted">or</span><button class="btn ghost" id="rec">🎙️ Record with microphone</button></div>`}
      <div id="serr"></div>
    </div>`;
    bind();
  };
  const showErr = (t) => { const e = $("#serr"); if (e) e.innerHTML = `<div class="err">${esc(t)}</div>`; };
  const accept = (file, rec) => { const err = validateFile(file, rec); if (err) return showErr(err); setPending(file, rec); draw(); };

  function bind() {
    const drop = $("#drop");
    if (drop) {
      const inp = $("#file");
      drop.onclick = () => inp.click();
      drop.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") inp.click(); };
      inp.onchange = () => inp.files[0] && accept(inp.files[0], false);
      ["dragover", "dragenter"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
      ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
      drop.addEventListener("drop", (e) => e.dataTransfer.files[0] && accept(e.dataTransfer.files[0], false));
    }
    const rec = $("#rec"); if (rec) rec.onclick = startRecording;
    const stop = $("#stop"); if (stop) stop.onclick = () => recorder.mr.stop();
    const rm = $("#rm"); if (rm) rm.onclick = () => { clearPending(); draw(); };
    const an = $("#an"); if (an) an.onclick = analyze;
  }

  async function startRecording() {
    if (!navigator.mediaDevices?.getUserMedia || !window.MediaRecorder) return showErr("Recording is not supported in this browser. Please upload a file instead.");
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const mr = new MediaRecorder(stream), chunks = [], t0 = Date.now();
      recorder = { mr, timer: setInterval(() => { const el = $("#rt"); if (el) el.textContent = `Recording… ${Math.floor((Date.now() - t0) / 1000)}s`; }, 500) };
      mr.ondataavailable = (e) => e.data.size && chunks.push(e.data);
      mr.onstop = () => {
        clearInterval(recorder.timer); stream.getTracks().forEach((t) => t.stop()); recorder = null;
        const type = mr.mimeType || "audio/webm", ext = type.includes("mp4") ? "m4a" : type.includes("ogg") ? "ogg" : "webm";
        const file = new File(chunks, `recording-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.${ext}`, { type });
        const err = validateFile(file, true);
        if (err) { draw(); return showErr(err); }
        setPending(file, true); draw();
      };
      mr.start(); draw();
      setTimeout(() => recorder && recorder.mr.state === "recording" && recorder.mr.stop(), CONFIG.MAX_SECONDS * 2 * 1000);
    } catch (e) {
      showErr(e.name === "NotAllowedError" ? "Microphone permission was denied. Allow access in your browser settings." : "Could not access the microphone: " + e.message);
    }
  }

  async function analyze() {
    const btn = $("#an"), prog = $("#prog"); btn.disabled = true;
    const step = (t, pct) => (prog.innerHTML = `<div class="row mt"><span class="spin"></span><span>${esc(t)}</span></div><div class="bar"><i style="width:${pct}%"></i></div>`);
    try {
      step("Decoding audio…", 5);
      const { data, dur } = await decodeAudio(pending.file);
      step("Loading detection model (first run downloads it, then it is cached)…", 10);
      const clf = await getClassifier((p) => { if (p.status === "progress" && p.progress != null) step(`Downloading model… ${Math.round(p.progress)}%`, 10 + p.progress * 0.6); });
      step("Analysing voice patterns…", 80);
      const out = await clf(data, { top_k: null });
      const verdict = interpret(out, dur);
      step("Saving report…", 95);
      const { data: row, error } = await sb.from("scans").insert({
        file_name: pending.file.name, duration: +dur.toFixed(2), label: verdict.label, risk: verdict.risk,
        fake_score: verdict.fake, scores: out, model: CONFIG.MODEL_ID,
      }).select().single();
      if (error) throw new Error("Analysis finished but saving failed: " + error.message);
      clearPending(); go("#/result/" + row.id);
    } catch (e) {
      console.error(e);
      prog.innerHTML = `<div class="err"><strong>Detection unavailable.</strong> ${esc(e.message)}</div>`;
      btn.disabled = false;
    }
  }
  draw();
}

/* ------------------------- audio + model logic ----------------------- */
async function decodeAudio(file) {
  const buf = await file.arrayBuffer();
  const AC = window.AudioContext || window.webkitAudioContext;
  const ctx = new AC(); let ab;
  try { ab = await ctx.decodeAudioData(buf); }
  catch { throw new Error("This audio could not be decoded. The file may be corrupted or in an unsupported encoding."); }
  finally { ctx.close(); }
  if (ab.duration < CONFIG.MIN_SECONDS) throw new Error(`Audio is too short (${ab.duration.toFixed(1)}s). At least ${CONFIG.MIN_SECONDS}s of speech is needed.`);
  const sr = 16000, frames = Math.ceil(Math.min(ab.duration, CONFIG.MAX_SECONDS) * sr);
  const off = new OfflineAudioContext(1, frames, sr), src = off.createBufferSource();
  src.buffer = ab; src.connect(off.destination); src.start(0);
  const data = (await off.startRendering()).getChannelData(0);
  let sum = 0; for (let i = 0; i < data.length; i++) sum += data[i] * data[i];
  if (Math.sqrt(sum / data.length) < 0.003) throw new Error("The recording is almost silent. Please provide audio that contains clear speech.");
  return { data, dur: ab.duration };
}

async function getClassifier(onProgress) {
  if (classifier) return classifier;
  try {
    const { pipeline, env } = await import(CONFIG.TRANSFORMERS_URL);
    env.allowLocalModels = false;
    classifier = await pipeline("audio-classification", CONFIG.MODEL_ID, { progress_callback: onProgress });
    return classifier;
  } catch (e) {
    console.error(e);
    throw new Error(`The model "${CONFIG.MODEL_ID}" could not be loaded in the browser (${e.message || "network or format error"}). It needs ONNX weights compatible with Transformers.js – see README/setup notes. No result was generated.`);
  }
}

const FAKE_RE = /(fake|spoof|synth|deepfake|cloned|generated|artificial|^ai$|^ai[\s_-])/i;
const REAL_RE = /(real|bona|genuine|human|authentic|natural)/i;
function interpret(out, dur) {
  let fake = 0, real = 0, recognised = 0;
  for (const o of out) {
    if (FAKE_RE.test(o.label)) { fake += o.score; recognised++; }
    else if (REAL_RE.test(o.label)) { real += o.score; recognised++; }
  }
  if (!recognised) throw new Error(`The model returned labels (${out.map((o) => o.label).join(", ")}) that could not be mapped to real/fake, so no verdict was produced.`);
  const p = fake + real > 0 ? fake / (fake + real) : 0;
  let label = "inconclusive", risk = "Medium";
  if (p >= CONFIG.AI_THRESHOLD) { label = "ai"; risk = "High"; }
  else if (p <= CONFIG.GENUINE_THRESHOLD) { label = "genuine"; risk = "Low"; }
  return { label, risk, fake: +p.toFixed(4) };
}

/* ----------------------------- result page --------------------------- */
const RECS = {
  genuine: ["No strong AI-voice indicators were found, but this is not a guarantee.", "If the request is unusual or involves money, still verify by calling the person back on a number you already know.", "Be cautious with urgent requests regardless of how real the voice sounds."],
  ai: ["Do not send money, share codes or passwords based on this audio.", "Hang up and call the person back using a number you saved yourself.", "Ask a question only the real person would know, or agree on a family 'safe word'.", "Report suspected fraud to your bank and local cybercrime authority, and keep the recording."],
  inconclusive: ["The model could not decide with enough confidence – treat the audio with caution.", "Try a longer, cleaner recording with minimal background noise.", "Verify the speaker through another trusted channel before acting on any request."],
};
const EXPLAIN = {
  genuine: "The model found patterns consistent with natural human speech and assigned a low probability of synthesis.",
  ai: "The model found patterns commonly associated with synthetic or cloned speech and assigned a high probability of synthesis.",
  inconclusive: "The model's probability fell between the genuine and AI-generated thresholds, so no reliable call can be made.",
};
function gauge(p, risk) {
  const col = risk === "High" ? "#ef4444" : risk === "Medium" ? "#f59e0b" : "#22c55e";
  return `<div class="gauge"><svg viewBox="0 0 110 62"><path d="M10 55 A45 45 0 0 1 100 55" fill="none" stroke="#0a1030" stroke-width="10" stroke-linecap="round"/>
  <path d="M10 55 A45 45 0 0 1 100 55" fill="none" stroke="${col}" stroke-width="10" stroke-linecap="round" stroke-dasharray="${(p * 141.4).toFixed(1)} 200"/></svg>
  <div class="pct" style="color:${col}">${Math.round(p * 100)}%</div><div class="muted small">AI-generated probability</div></div>`;
}
async function resultPage(id) {
  app.innerHTML = `<div class="empty"><span class="spin"></span></div>`;
  const { data: s, error } = await sb.from("scans").select("*").eq("id", id).maybeSingle();
  if (error || !s) return app.innerHTML = `<div class="card empty">Report not found. <a href="#/history">Back to history</a></div>`;
  const p = Number(s.fake_score ?? 0);
  const top = Array.isArray(s.scores) ? [...s.scores].sort((a, b) => b.score - a.score)[0] : null;
  app.innerHTML = `
  <div class="page-head row between"><div><h1>Detection Report</h1><p class="muted">${esc(s.file_name)}</p></div>
    <div class="row"><a class="btn" href="#/scan">Scan another</a><a class="btn ghost" href="#/history">History</a></div></div>
  <div class="card result-top">
    ${gauge(p, s.risk)}
    <div>
      <div class="row">${badge(s.risk)}</div>
      <h2 class="mt">${esc(LABEL_TEXT[s.label])}</h2>
      <p class="muted">${esc(EXPLAIN[s.label])}</p>
      <div class="meter"><i style="left:${Math.max(2, Math.min(98, p * 100))}%"></i></div>
      <div class="row between muted small"><span>Genuine</span><span>Inconclusive</span><span>AI-generated</span></div>
    </div>
  </div>
  <div class="grid g2 mt">
    <div class="card"><h3>Details</h3><dl class="kv mt">
      <dt>File</dt><dd>${esc(s.file_name)}</dd>
      <dt>Analysed on</dt><dd>${fmtDate(s.created_at)}</dd>
      <dt>Duration</dt><dd>${s.duration ? Number(s.duration).toFixed(1) + " s" : "—"}</dd>
      <dt>Model</dt><dd>${esc(s.model || "—")}</dd>
      <dt>Model confidence</dt><dd>${top ? `${Math.round(top.score * 100)}% (raw top label: ${esc(top.label)})` : "—"}</dd>
      <dt>AI probability</dt><dd>${(p * 100).toFixed(1)}%</dd></dl></div>
    <div class="card"><h3>Safety recommendations</h3><ul class="recs mt">${RECS[s.label].map((r) => `<li>${esc(r)}</li>`).join("")}</ul></div>
  </div>
  <div class="warn mt"><strong>Please note:</strong> automated detection is not perfect and can be wrong, especially with noisy, compressed or very short audio. This result does not independently prove the identity of a speaker or the existence of fraud.</div>`;
}

/* ------------------------------ history ------------------------------ */
async function historyPage() {
  app.innerHTML = `<div class="empty"><span class="spin"></span></div>`;
  let scans; try { scans = await fetchScans(); } catch (e) { return app.innerHTML = `<div class="err">${esc(e.message)}</div>`; }
  app.innerHTML = `<div class="page-head row between"><div><h1>Detection History</h1><p class="muted">${scans.length} saved report${scans.length === 1 ? "" : "s"}</p></div>
    ${scans.length ? `<button class="btn danger" id="clr">Delete all history</button>` : ""}</div>
    <div class="card">${scans.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Date</th><th>File</th><th>Result</th><th>Risk</th><th></th></tr></thead><tbody>
    ${scans.map((s) => `<tr><td>${fmtDate(s.created_at)}</td><td>${esc(s.file_name)}</td><td>${esc(LABEL_TEXT[s.label])}</td><td>${badge(s.risk)}</td>
      <td class="row" style="flex-wrap:nowrap"><a class="btn ghost sm" href="#/result/${s.id}">View</a><button class="btn danger sm" data-del="${s.id}">Delete</button></td></tr>`).join("")}
    </tbody></table></div>` : `<div class="empty">No history yet. <a href="#/scan">Run your first scan</a>.</div>`}</div>`;
  app.querySelectorAll("[data-del]").forEach((b) => (b.onclick = async () => {
    const { error } = await sb.from("scans").delete().eq("id", b.dataset.del);
    if (error) return toast(error.message, "err"); toast("Report deleted.", "ok"); historyPage();
  }));
  const clr = $("#clr");
  if (clr) clr.onclick = async () => {
    if (!confirm("Delete ALL your detection history? This cannot be undone.")) return;
    const { error } = await sb.from("scans").delete().eq("user_id", user.id);
    if (error) return toast(error.message, "err"); toast("History deleted.", "ok"); historyPage();
  };
}

/* ------------------------------- profile ----------------------------- */
function profilePage() {
  app.innerHTML = `<div class="page-head"><h1>Your Profile</h1><p class="muted">Manage your account.</p></div>
  <div class="grid g2">
    <form class="card" id="pf" novalidate><h3>Account information</h3>
      <label>Email</label><input type="email" value="${esc(user.email)}" disabled />
      <label for="pn">Full name</label><input id="pn" type="text" value="${esc(user.user_metadata?.full_name || "")}" />
      <label>Member since</label><input type="text" value="${esc(fmtDate(user.created_at))}" disabled />
      <div id="pm"></div><button class="btn mt">Save changes</button></form>
    <form class="card" id="pw" novalidate><h3>Change password</h3>
      <label for="np">New password</label><input id="np" type="password" autocomplete="new-password" />
      <label for="np2">Confirm new password</label><input id="np2" type="password" autocomplete="new-password" />
      <div id="wm"></div><button class="btn mt">Update password</button></form>
  </div>
  <div class="card mt row between"><div><h3>Sign out</h3><p class="muted small">End your session on this device.</p></div><button class="btn ghost" id="lo2">Logout</button></div>`;
  $("#pf").onsubmit = async (e) => {
    e.preventDefault(); const name = $("#pn").value.trim();
    if (!name) return ($("#pm").innerHTML = `<div class="err">Name cannot be empty.</div>`);
    const { data, error } = await sb.auth.updateUser({ data: { full_name: name } });
    if (error) return ($("#pm").innerHTML = `<div class="err">${esc(error.message)}</div>`);
    user = data.user; $("#pm").innerHTML = `<div class="ok">Profile updated.</div>`;
  };
  $("#pw").onsubmit = async (e) => {
    e.preventDefault(); const p = $("#np").value, w = $("#wm");
    const pe = validatePassword(p); if (pe) return (w.innerHTML = `<div class="err">${pe}</div>`);
    if (p !== $("#np2").value) return (w.innerHTML = `<div class="err">Passwords do not match.</div>`);
    const { error } = await sb.auth.updateUser({ password: p });
    if (error) return (w.innerHTML = `<div class="err">${esc(error.message)}</div>`);
    w.innerHTML = `<div class="ok">Password updated.</div>`; $("#pw").reset();
  };
  $("#lo2").onclick = logout;
}

/* ------------------------------- router ------------------------------ */
const PROTECTED = ["dashboard", "scan", "result", "history", "profile"];
async function route() {
  const [, page = "", arg] = (location.hash.slice(1) || "/").split("/");
  if (page !== "scan" && recorder) { try { recorder.mr.stop(); } catch {} }
  if (PROTECTED.includes(page) && !user) { if (!configured()) { renderNav(""); return needConfig(); } return go("#/login"); }
  if ((page === "login" || page === "signup") && user) return go("#/dashboard");
  renderNav(page); window.scrollTo(0, 0);
  try {
    switch (page) {
      case "": return homePage();
      case "login": return authPage("login");
      case "signup": return authPage("signup");
      case "dashboard": return await dashboardPage();
      case "scan": return scanPage();
      case "result": return await resultPage(arg);
      case "history": return await historyPage();
      case "profile": return profilePage();
      default: return go("#/");
    }
  } catch (e) { console.error(e); app.innerHTML = `<div class="err">Something went wrong: ${esc(e.message)}</div>`; }
}

/* -------------------------------- init ------------------------------- */
(async function init() {
  $("#year").textContent = new Date().getFullYear();
  if (configured()) {
    sb = window.supabase.createClient(CONFIG.SUPABASE_URL, CONFIG.SUPABASE_ANON_KEY);
    const { data } = await sb.auth.getSession(); user = data.session?.user || null;
    sb.auth.onAuthStateChange((ev, session) => {
      const was = user?.id; user = session?.user || null;
      if (ev === "SIGNED_OUT" || (user?.id !== was && ev !== "TOKEN_REFRESHED" && ev !== "USER_UPDATED" && ev !== "INITIAL_SESSION")) route();
    });
  }
  window.addEventListener("hashchange", route);
  route();
})();
