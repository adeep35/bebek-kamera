'use strict';
/* Bebek Kamerası
   - "cam" rolü: bebek odasındaki Android telefon (kamera + mikrofon + hoparlör)
   - "parent" rolü: izleyen telefon (iPhone)
   Bağlantı: PeerJS (WebRTC). Görüntü/ses doğrudan telefonlar arasında, şifreli akar.
   GİZLİLİK: Eşleştirme kodu (gizli anahtar) hiçbir sunucuya gitmez. Sunucu yalnızca kodun özetini (hash) görür.
   Görüntü göndermeden önce iki taraf, bağlantının şifre parmak izlerini gizli anahtarla imzalayıp karşılıklı doğrular;
   böylece aradaki sunucu bile araya girip izleyemez. TURN (aktarma sunucusu) kullanılmaz; görüntü doğrudan telefonlar arasında akar. */
(() => {
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const PREFIX = 'bebekkam-v2-';
// STUN: telefonların birbirinin adresini bulmasına yardım eder. Görüntü/ses buradan GEÇMEZ; sadece IP adresini görür.
// Cloudflare seçildi: PeerJS sunucusu zaten Cloudflare arkasında, yani yeni bir taraf eklenmiyor (Google yok).
const PEER_OPTS = { debug: 1, config: { iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }] } };
const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : JSON.parse(v); } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} },
  del(k) { localStorage.removeItem(k); },
};
const QB = 'audio/';
const AY = 'audio/';
const CATALOG = [
  { id: 'brahms', cat: 'ninni', name: 'Brahms Ninnisi', sub: 'Yumuşak müzik kutusu', kind: 'synth' },
  { id: 'dahadun', cat: 'ninni', name: 'Daha Dün Annemizin', sub: 'Yumuşak müzik kutusu', kind: 'synth' },
  { id: 'fatiha', cat: 'kuran', name: 'Fâtiha Suresi', sub: 'Mişari Raşid el-Afasi', urls: [QB + '001.mp3'] },
  { id: 'ayetelkursi', cat: 'kuran', name: 'Âyetü\'l-Kürsî', sub: 'Bakara 255', urls: [AY + '002255.mp3'] },
  { id: 'amenerrasulu', cat: 'kuran', name: 'Âmenerrasûlü', sub: 'Bakara 285–286', urls: [AY + '002285.mp3', AY + '002286.mp3'] },
  { id: 'ucihlas', cat: 'kuran', name: 'İhlâs, Felak, Nâs', sub: 'Üç sure arka arkaya', urls: [QB + '112.mp3', QB + '113.mp3', QB + '114.mp3'] },
  { id: 'ihlas', cat: 'kuran', name: 'İhlâs Suresi', sub: 'Kısa', urls: [QB + '112.mp3'] },
  { id: 'felak', cat: 'kuran', name: 'Felak Suresi', sub: 'Kısa', urls: [QB + '113.mp3'] },
  { id: 'nas', cat: 'kuran', name: 'Nâs Suresi', sub: 'Kısa', urls: [QB + '114.mp3'] },
  { id: 'yasin', cat: 'kuran', name: 'Yâsîn Suresi', sub: 'Yaklaşık 13 dakika', urls: [QB + '036.mp3'] },
  { id: 'mulk', cat: 'kuran', name: 'Mülk Suresi', sub: 'Yaklaşık 6 dakika', urls: [QB + '067.mp3'] },
  { id: 'rahman', cat: 'kuran', name: 'Rahmân Suresi', sub: 'Yaklaşık 12 dakika', urls: [QB + '055.mp3'] },
  { id: 'rahim', cat: 'sakin', name: 'Anne karnı sesi', sub: 'Kalp atışı ve hafif uğultu', kind: 'synth' },
  { id: 'sss', cat: 'sakin', name: 'Şşşş sesi', sub: 'Dalga gibi yumuşak hışırtı', kind: 'synth' },
  { id: 'yagmur', cat: 'sakin', name: 'Hafif yağmur', sub: 'Sürekli, sakin', kind: 'synth' },
];

function show(id) { $$('.screen').forEach(s => { s.hidden = s.id !== id; }); }
let toastT;
function toast(msg, ms = 3000) { const t = $('#toast'); t.textContent = msg; t.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => { t.hidden = true; }, ms); }
function makeCode() { const a = 'abcdefghjkmnpqrstuvwxyz23456789'; let s = ''; for (const b of crypto.getRandomValues(new Uint8Array(16))) s += a[b % a.length]; return s; }
function cleanCode(s) { return String(s || '').toLowerCase().replace(/[^a-z0-9]/g, ''); }
function prettyCode(c) { return c.replace(/(.{4})(?=.)/g, '$1-'); }
const sleep = ms => new Promise(r => setTimeout(r, ms));

/* ---------- Güvenlik: gizli anahtar, özet ve imza ---------- */
const enc = new TextEncoder();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
async function peerIdFor(code) { return PREFIX + hex(await crypto.subtle.digest('SHA-256', enc.encode('bebekkam-id|' + code))).slice(0, 32); }
async function sign(code, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode('bebekkam-key|' + code), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
function sdpFp(sdp) { const m = /a=fingerprint:\S+ ([0-9A-Fa-f:]+)/.exec(sdp || ''); return m ? m[1].toUpperCase() : ''; }
// Bir bağlantının [benim parmak izim, karşının parmak izi]
async function fingerprints(pc) {
  for (let i = 0; i < 150; i++) {
    if (pc && pc.localDescription && pc.remoteDescription) { const l = sdpFp(pc.localDescription.sdp), r = sdpFp(pc.remoteDescription.sdp); if (l && r) return [l, r]; }
    await sleep(100);
  }
  throw new Error('parmak izi alınamadı');
}

/* ---------- Ekran açık kalsın ---------- */
let wantAwake = false, wakeLock = null;
async function keepAwake() {
  wantAwake = true;
  try { if ('wakeLock' in navigator && document.visibilityState === 'visible') { wakeLock = await navigator.wakeLock.request('screen'); } } catch (e) {}
}
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && wantAwake) keepAwake(); });

/* =====================================================================
   SES MOTORU (bebek odası telefonunda çalışır)
   ===================================================================== */
const NOTE = { C: 0, D: 2, E: 4, F: 5, G: 7, A: 9, B: 11 };
function freq(n) { const m = /^([A-G])(#?)(\d)$/.exec(n); const semi = NOTE[m[1]] + (m[2] ? 1 : 0) + (Number(m[3]) + 1) * 12; return 440 * Math.pow(2, (semi - 69) / 12); }
function parseTune(s) { return s.trim().split(/\s+/).map(t => { const [n, d] = t.split(':'); return [n, Number(d || 1)]; }); }
const TUNES = {
  brahms: { beat: 0.72, notes: parseTune(`E5:.5 E5:.5 G5:1.5 E5:.5 E5:1 G5:2 E5:.5 G5:.5 C6:1 B5:1.5 A5:.5 A5:1 G5:1 D5:.5 E5:.5 F5:1 D5:1 D5:.5 E5:.5 F5:2 D5:.5 F5:.5 B5:.5 A5:.5 G5:1 B5:1 C6:2 C5:.5 C5:.5 C6:2 A5:.5 F5:.5 G5:2 E5:.5 C5:.5 F5:1 G5:1 A5:1 G5:2 C5:.5 C5:.5 C6:2 A5:.5 F5:.5 G5:2 E5:.5 C5:.5 F5:1 E5:1 D5:1 C5:3 R:3`) },
  dahadun: { beat: 0.62, notes: parseTune(`C5 C5 G5 G5 A5 A5 G5:2 F5 F5 E5 E5 D5 D5 C5:2 G5 G5 F5 F5 E5 E5 D5:2 G5 G5 F5 F5 E5 E5 D5:2 C5 C5 G5 G5 A5 A5 G5:2 F5 F5 E5 E5 D5 D5 C5:2 R:3`) },
};

function noiseBuffer(ctx, type, secs = 8) {
  const len = Math.floor(ctx.sampleRate * secs), buf = ctx.createBuffer(1, len, ctx.sampleRate), d = buf.getChannelData(0);
  let b0 = 0, b1 = 0, b2 = 0, b3 = 0, b4 = 0, b5 = 0, b6 = 0, last = 0;
  for (let i = 0; i < len; i++) {
    const w = Math.random() * 2 - 1;
    if (type === 'white') d[i] = w * 0.5;
    else if (type === 'pink') {
      b0 = 0.99886 * b0 + w * 0.0555179; b1 = 0.99332 * b1 + w * 0.0750759; b2 = 0.969 * b2 + w * 0.153852;
      b3 = 0.8665 * b3 + w * 0.3104856; b4 = 0.55 * b4 + w * 0.5329522; b5 = -0.7616 * b5 - w * 0.016898;
      d[i] = (b0 + b1 + b2 + b3 + b4 + b5 + b6 + w * 0.5362) * 0.11; b6 = w * 0.115926;
    } else { last = (last + 0.02 * w) / 1.02; d[i] = last * 3.5; }
  }
  // Döngü dikişi duyulmasın: baş ve sonu yumuşat
  const f = Math.floor(ctx.sampleRate * 0.05);
  for (let i = 0; i < f; i++) { const k = i / f; d[i] *= k; d[len - 1 - i] *= k; }
  return buf;
}
function loopNoise(ctx, type) { const s = ctx.createBufferSource(); s.buffer = noiseBuffer(ctx, type); s.loop = true; return s; }

// Her sentez bir "ses kaynağı" döndürür: { stop() }
const SYNTHS = {
  tune(ctx, out, tune) {
    const bus = ctx.createGain(); bus.gain.value = 1;
    const delay = ctx.createDelay(1); delay.delayTime.value = 0.33;
    const fb = ctx.createGain(); fb.gain.value = 0.28;
    const lp = ctx.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 2200;
    bus.connect(out); bus.connect(delay); delay.connect(lp); lp.connect(fb); fb.connect(delay); lp.connect(out);
    const nodes = [];
    let i = 0, t = ctx.currentTime + 0.2, stopped = false;
    function note(f, at, dur) {
      const g = ctx.createGain(); g.connect(bus);
      [[1, 0.5], [2, 0.12], [3, 0.04]].forEach(([h, a]) => {
        const o = ctx.createOscillator(); o.type = 'sine'; o.frequency.value = f * h;
        const og = ctx.createGain(); og.gain.value = a; o.connect(og); og.connect(g);
        o.start(at); o.stop(at + dur + 2.2); nodes.push(o);
        o.onended = () => { og.disconnect(); };
      });
      g.gain.setValueAtTime(0.0001, at);
      g.gain.exponentialRampToValueAtTime(0.5, at + 0.015);
      g.gain.exponentialRampToValueAtTime(0.0001, at + Math.max(1.4, dur * 1.6));
    }
    const timer = setInterval(() => {
      if (stopped) return;
      while (t < ctx.currentTime + 1.5) {
        const [n, d] = tune.notes[i];
        const dur = d * tune.beat;
        if (n !== 'R') note(freq(n), t, dur);
        t += dur; i = (i + 1) % tune.notes.length;
      }
      while (nodes.length > 60) nodes.shift();
    }, 250);
    return { stop() { stopped = true; clearInterval(timer); nodes.forEach(o => { try { o.stop(); } catch (e) {} }); setTimeout(() => { try { bus.disconnect(); lp.disconnect(); } catch (e) {} }, 100); } };
  },
  brahms(ctx, out) { return SYNTHS.tune(ctx, out, TUNES.brahms); },
  dahadun(ctx, out) { return SYNTHS.tune(ctx, out, TUNES.dahadun); },
  rahim(ctx, out) {
    const n = loopNoise(ctx, 'brown'); const lp = ctx.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 380;
    const ng = ctx.createGain(); ng.gain.value = 0.55; n.connect(lp); lp.connect(ng); ng.connect(out); n.start();
    const beatGap = 60 / 72; let t = ctx.currentTime + 0.3, stopped = false;
    function thump(at, amp) {
      const o = ctx.createOscillator(); o.type = 'sine'; o.frequency.setValueAtTime(70, at); o.frequency.exponentialRampToValueAtTime(42, at + 0.18);
      const g = ctx.createGain(); g.gain.setValueAtTime(0.0001, at); g.gain.exponentialRampToValueAtTime(amp, at + 0.02); g.gain.exponentialRampToValueAtTime(0.0001, at + 0.25);
      o.connect(g); g.connect(out); o.start(at); o.stop(at + 0.3); o.onended = () => g.disconnect();
    }
    const timer = setInterval(() => { if (stopped) return; while (t < ctx.currentTime + 1.5) { thump(t, 0.9); thump(t + 0.28, 0.55); t += beatGap; } }, 250);
    return { stop() { stopped = true; clearInterval(timer); try { n.stop(); } catch (e) {} setTimeout(() => ng.disconnect(), 100); } };
  },
  sss(ctx, out) {
    const n = loopNoise(ctx, 'white'); const bp = ctx.createBiquadFilter(); bp.type = 'bandpass'; bp.frequency.value = 2600; bp.Q.value = 0.6;
    const lp = ctx.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 6000;
    const g = ctx.createGain(); g.gain.value = 0.45;
    const lfo = ctx.createOscillator(); lfo.frequency.value = 0.16; const lg = ctx.createGain(); lg.gain.value = 0.25;
    lfo.connect(lg); lg.connect(g.gain);
    n.connect(bp); bp.connect(lp); lp.connect(g); g.connect(out); n.start(); lfo.start();
    return { stop() { try { n.stop(); lfo.stop(); } catch (e) {} setTimeout(() => g.disconnect(), 100); } };
  },
  yagmur(ctx, out) {
    const n = loopNoise(ctx, 'pink'); const hp = ctx.createBiquadFilter(); hp.type = 'highpass'; hp.frequency.value = 350;
    const lp = ctx.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 7000;
    const g = ctx.createGain(); g.gain.value = 0.9;
    n.connect(hp); hp.connect(lp); lp.connect(g); g.connect(out); n.start();
    return { stop() { try { n.stop(); } catch (e) {} setTimeout(() => g.disconnect(), 100); } };
  },
};

/* ---------- Kendi sesleri (IndexedDB) ---------- */
const DB = {
  db: null,
  open() {
    if (this.db) return Promise.resolve(this.db);
    return new Promise((res, rej) => {
      const r = indexedDB.open('bebekkam', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('sounds', { keyPath: 'id' });
      r.onsuccess = () => { this.db = r.result; res(this.db); };
      r.onerror = () => rej(r.error);
    });
  },
  async run(mode, fn) {
    const db = await this.open();
    return new Promise((res, rej) => {
      const tx = db.transaction('sounds', mode); const req = fn(tx.objectStore('sounds'));
      tx.oncomplete = () => res(req && req.result); tx.onerror = () => rej(tx.error); tx.onabort = () => rej(tx.error);
    });
  },
  put(o) { return this.run('readwrite', s => s.put(o)); },
  del(id) { return this.run('readwrite', s => s.delete(id)); },
  all() { return this.run('readonly', s => s.getAll()); },
  get(id) { return this.run('readonly', s => s.get(id)); },
};

const Player = {
  ctx: null, master: null, audio: null, synth: null, cur: null, list: null, idx: 0,
  vol: store.get('vol', 0.25), repeat: false, timerEnd: 0, timerId: null, gen: 0, blocked: false, objUrl: null, fadeId: null,
  init() {
    if (!this.ctx) {
      const AC = window.AudioContext || window.webkitAudioContext;
      this.ctx = new AC();
      this.master = this.ctx.createGain(); this.master.gain.value = 0; this.master.connect(this.ctx.destination);
    }
    if (this.ctx.state !== 'running') this.ctx.resume().catch(() => {});
    if (!this.audio) {
      this.audio = new Audio(); this.audio.preload = 'auto';
      this.audio.addEventListener('ended', () => this.next());
      this.audio.addEventListener('error', () => { if (this.cur && !this.cur.kind) { Cam.broadcast({ t: 'msg', text: 'Ses dosyası açılamadı. İnternet bağlantısını kontrol edin.' }); this.stop(0); } });
    }
  },
  unlock() {
    this.init();
    // Kullanıcı dokunuşu sırasında boş bir çalma: sonraki uzaktan komutlarda tarayıcı engel çıkarmasın
    if (!this.cur) { const a = this.audio; a.src = 'data:audio/wav;base64,UklGRiQAAABXQVZFZm10IBAAAAABAAEAQB8AAEAfAAABAAgAZGF0YQAAAAA='; a.play().then(() => a.pause()).catch(() => {}); }
    if (this.blocked) { this.blocked = false; Cam.updateSoundWarn(); Cam.broadcastState(); }
  },
  synthGain() { return this.vol * 0.8; },
  fadeAudio(to, secs, done) {
    clearInterval(this.fadeId); const a = this.audio; const from = a.volume; const steps = Math.max(1, Math.round(secs * 20)); let k = 0;
    this.fadeId = setInterval(() => { k++; a.volume = Math.min(1, Math.max(0, from + (to - from) * (k / steps))); if (k >= steps) { clearInterval(this.fadeId); done && done(); } }, 50);
  },
  async play(id, opts = {}) {
    this.init();
    let item = CATALOG.find(c => c.id === id);
    if (!item) { const own = await DB.get(id).catch(() => null); if (own) item = { id: own.id, cat: 'own', name: own.name, own: true }; }
    if (!item) return;
    this.stopNow();
    const gen = ++this.gen;
    this.cur = item; this.repeat = !!opts.repeat;
    if (item.kind === 'synth') {
      try { await this.ctx.resume(); } catch (e) {}
      if (this.ctx.state !== 'running') return this.markBlocked();
      if (gen !== this.gen) return;
      this.synth = SYNTHS[item.id](this.ctx, this.master);
      const g = this.master.gain, now = this.ctx.currentTime;
      g.cancelScheduledValues(now); g.setValueAtTime(0.0001, now); g.linearRampToValueAtTime(this.synthGain(), now + 4);
    } else {
      if (item.own) {
        const rec = await DB.get(item.id); if (!rec) return;
        if (this.objUrl) URL.revokeObjectURL(this.objUrl);
        this.objUrl = URL.createObjectURL(rec.blob); this.list = [this.objUrl];
      } else this.list = item.urls;
      this.idx = 0;
      if (!(await this.playIdx(gen, true))) return;
    }
    if (opts.timer !== undefined) this.setTimer(opts.timer);
    Cam.broadcastState();
  },
  // Uygulamayla gelen ses dosyaları ilk çalışta telefona kaydedilir, sonra internetsiz çalar
  async localUrl(url) {
    if (url.startsWith('blob:') || !('caches' in window)) return url;
    try {
      const c = await caches.open('bebekkam-ses-v1');
      let r = await c.match(url);
      if (!r) { r = await fetch(url); if (!r.ok) return url; await c.put(url, r.clone()); }
      if (this.cacheUrl) URL.revokeObjectURL(this.cacheUrl);
      this.cacheUrl = URL.createObjectURL(await r.blob()); return this.cacheUrl;
    } catch (e) { return url; }
  },
  async playIdx(gen, fadeIn) {
    const src = await this.localUrl(this.list[this.idx]);
    if (gen !== this.gen) return false;
    const a = this.audio; a.src = src; a.volume = fadeIn ? 0 : this.vol;
    try { await a.play(); } catch (e) { if (gen === this.gen) { if (e.name === 'NotAllowedError') this.markBlocked(); else { Cam.broadcast({ t: 'msg', text: 'Ses çalınamadı.' }); this.stop(0); } } return false; }
    if (gen !== this.gen) return false;
    if (fadeIn) this.fadeAudio(this.vol, 3);
    return true;
  },
  markBlocked() { this.cur = null; this.blocked = true; Cam.updateSoundWarn(); Cam.broadcastState(); },
  next() {
    if (!this.cur || this.cur.kind === 'synth') return;
    this.idx++;
    if (this.idx >= this.list.length) { if (this.repeat) this.idx = 0; else { this.stop(0); return; } }
    this.playIdx(this.gen, false);
  },
  setVol(v) {
    this.vol = Math.max(0, Math.min(1, v)); store.set('vol', this.vol);
    if (this.cur && this.cur.kind === 'synth') { const g = this.master.gain, now = this.ctx.currentTime; g.cancelScheduledValues(now); g.setValueAtTime(g.value, now); g.linearRampToValueAtTime(this.synthGain(), now + 0.3); }
    else if (this.cur) { clearInterval(this.fadeId); this.audio.volume = this.vol; }
    Cam.broadcastState();
  },
  setTimer(min) {
    clearTimeout(this.timerId); this.timerEnd = 0;
    if (min > 0) { this.timerEnd = Date.now() + min * 60000; this.timerId = setTimeout(() => this.stop(12), min * 60000); }
    Cam.broadcastState();
  },
  stopNow() {
    clearInterval(this.fadeId);
    if (this.synth) { this.synth.stop(); this.synth = null; }
    if (this.master) { const now = this.ctx.currentTime; this.master.gain.cancelScheduledValues(now); this.master.gain.setValueAtTime(0, now); }
    if (this.audio) { this.audio.pause(); this.audio.removeAttribute('src'); this.audio.load(); }
  },
  // Yavaşça kısarak durdur
  stop(fadeSecs = 1.5) {
    const gen = ++this.gen; const cur = this.cur;
    clearTimeout(this.timerId); this.timerEnd = 0; this.cur = null;
    Cam.broadcastState();
    if (!cur) { this.stopNow(); return; }
    if (fadeSecs <= 0) { this.stopNow(); return; }
    if (cur.kind === 'synth') {
      const g = this.master.gain, now = this.ctx.currentTime; g.cancelScheduledValues(now); g.setValueAtTime(g.value, now); g.linearRampToValueAtTime(0, now + fadeSecs);
      const s = this.synth; this.synth = null;
      setTimeout(() => { if (s) s.stop(); }, fadeSecs * 1000 + 100);
    } else this.fadeAudio(0, fadeSecs, () => { if (gen === this.gen) this.stopNow(); });
  },
};

/* =====================================================================
   AĞLAMA ALGILAYICI
   Konuşmayı ağlamadan ayırmak için iki özelliğe bakar:
   1) Sesin inceliği (temel frekans): yetişkin konuşması ~85–255 Hz, bebek ağlaması ~300–700 Hz
   2) Süreklilik: ağlama saniyelerce süren uzun, ince seslerdir; konuşma kısa hecelerden oluşur
   ===================================================================== */
class CryDetector {
  constructor(sampleRate) {
    this.sr = sampleRate; this.base = -60; this.hist = []; this.lastAlert = -1e9;
    this.ds = new Float32Array(1024);
  }
  // Sesin inceliğini (Hz) ve ne kadar "net bir ton" olduğunu (0–1) ölçer
  pitch(buf) {
    const step = Math.max(1, Math.round(this.sr / 24000)); // ~24 kHz'e indir
    const sr = this.sr / step, n = Math.min(this.ds.length, Math.floor(buf.length / step)), x = this.ds;
    let mean = 0; for (let i = 0; i < n; i++) { x[i] = buf[i * step]; mean += x[i]; } mean /= n;
    for (let i = 0; i < n; i++) x[i] -= mean;
    const minLag = Math.floor(sr / 900), maxLag = Math.min(Math.floor(sr / 150), n >> 1);
    const W = n - maxLag; const corr = new Float32Array(maxLag + 1);
    let e0 = 0; for (let i = 0; i < W; i++) e0 += x[i] * x[i];
    if (e0 <= 1e-10) return { f0: 0, clarity: 0 };
    let best = 0;
    for (let lag = minLag; lag <= maxLag; lag++) {
      let c = 0, e1 = 0;
      for (let i = 0; i < W; i++) { const y = x[i + lag]; c += x[i] * y; e1 += y * y; }
      corr[lag] = e1 > 0 ? c / Math.sqrt(e0 * e1) : 0;
      if (corr[lag] > best) best = corr[lag];
    }
    if (best < 0.3) return { f0: 0, clarity: best };
    // Oktav hatasını önle: en iyiye yakın olan İLK tepeyi al
    for (let lag = minLag + 1; lag < maxLag; lag++) {
      if (corr[lag] >= 0.9 * best && corr[lag] >= corr[lag - 1] && corr[lag] >= corr[lag + 1]) return { f0: sr / lag, clarity: corr[lag] };
    }
    return { f0: 0, clarity: best };
  }
  // Her 100 ms'de bir çağrılır
  push(buf, sens, playing, now) {
    let s = 0; for (let i = 0; i < buf.length; i++) s += buf[i] * buf[i];
    const db = 20 * Math.log10(Math.sqrt(s / buf.length) + 1e-9);
    const cfg = { cok: { m: 8, need: 12 }, orta: { m: 12, need: 16 }, az: { m: 16, need: 22 } }[sens] || { m: 12, need: 16 };
    const margin = cfg.m + (playing ? 8 : 0);
    const loud = db > this.base + margin && db > -62;
    this.base += (db - this.base) * (loud ? 0.002 : 0.03);
    if (this.base < -85) this.base = -85;
    let cryish = false, f0 = 0;
    if (loud) { const p = this.pitch(buf); f0 = p.f0; cryish = p.clarity > 0.5 && f0 >= 290 && f0 <= 900; }
    this.hist.push(cryish ? 1 : 0); if (this.hist.length > 50) this.hist.shift(); // son 5 saniye
    const cnt = this.hist.reduce((a, b) => a + b, 0);
    let alert = false;
    if (sens !== 'off' && cnt >= cfg.need && now - this.lastAlert > 25000) { alert = true; this.lastAlert = now; this.hist = []; }
    return { db, f0, cryish, cnt, alert };
  }
}

/* =====================================================================
   BEBEK ODASI (Android)
   ===================================================================== */
const Cam = {
  peer: null, stream: null, parents: new Map(), code: null, facing: store.get('facing', 'environment'),
  sens: store.get('sens2', 'cok'), own: [], started: false, netOk: false, dimT: null,
  async enter() {
    show('cam');
    this.code = store.get('camCode2', null);
    if (!this.code) { this.code = makeCode(); store.set('camCode2', this.code); }
    $('#camCode').textContent = prettyCode(this.code);
    this.renderQR();
    await this.loadOwn();
    $('#camStartBtn').onclick = () => { Player.unlock(); this.start(); };
    $('#camFlip').onclick = () => this.flip();
    $('#camDim').onclick = () => this.dim(true);
    $('#dimmer').onclick = () => { Player.unlock(); this.dim(false); };
    $('#camNewCode').onclick = () => { if (confirm('Yeni kod oluşturulsun mu? Bağlı tüm telefonlar çıkarılır.')) this.newCode(); };
    $('#camReset').onclick = () => { if (confirm('Bu telefonun görevini değiştirmek istiyor musunuz?')) { store.del('role'); store.del('camAuto'); location.href = location.pathname; } };
    $('#camFile').onchange = async e => { const f = e.target.files[0]; e.target.value = ''; if (f) { await this.addOwn(f.name.replace(/\.[^.]+$/, ''), f.type, f); toast('Ses eklendi'); } };
    document.addEventListener('pointerdown', () => { Player.unlock(); this.armDim(); }, true);
    // Daha önce başlatıldıysa otomatik başlat (izin verilmişse dokunmadan açılır)
    if (store.get('camAuto', false)) this.start();
  },
  newCode() {
    this.code = makeCode(); store.set('camCode2', this.code); store.del('paired');
    $('#camCode').textContent = prettyCode(this.code); this.renderQR();
    for (const e of [...this.parents.values()]) this.drop(e.conn);
    if (this.started) this.connectPeer();
    this.updateStatus(); toast('Yeni kod oluşturuldu. iPhone ile yeniden okutun.', 5000);
  },
  renderQR() {
    // Kod adresin # kısmında: bu kısım tarayıcı tarafından hiçbir sunucuya gönderilmez
    const url = location.origin + location.pathname + '#' + this.code;
    try { const q = qrcode(0, 'M'); q.addData(url); q.make(); $('#qr').innerHTML = q.createSvgTag({ cellSize: 5, margin: 2, scalable: true }); } catch (e) { $('#qr').textContent = url; }
  },
  setStatus(text, cls) { $('#camStatus').textContent = text; $('#camDot').className = 'dot ' + (cls || ''); $('#dimDot').className = 'dot ' + (cls || ''); },
  async start() {
    if (this.started) return;
    $('#camStartBtn').disabled = true; this.setStatus('Kamera açılıyor…');
    try { await this.openMedia(); } catch (e) {
      console.warn(e); $('#camStartBtn').disabled = false; $('#camStartBox').hidden = false; $('#camMain').hidden = true;
      this.setStatus('Kamera veya mikrofon açılamadı. İzin verin ve tekrar deneyin.', 'bad'); return;
    }
    this.started = true; store.set('camAuto', true);
    $('#camStartBox').hidden = true; $('#camMain').hidden = false;
    Player.init(); this.placeholder = this.makePlaceholder(); this.startDetector(); this.connectPeer(); keepAwake(); this.armDim();
    this.updateSoundWarn();
    setInterval(() => this.checkParents(), 5000);
    setInterval(() => this.broadcastState(), 5000);
  },
  async openMedia() {
    const s = await navigator.mediaDevices.getUserMedia({
      video: this.videoC(),
      audio: { echoCancellation: true, noiseSuppression: false, autoGainControl: false },
    });
    this.stream = s; $('#camPreview').srcObject = s;
    s.getTracks().forEach(t => t.addEventListener('ended', () => this.setStatus('Kamera kapandı. Sayfayı yenileyin.', 'bad')));
  },
  // Doğrulama bitene kadar gönderilen boş (siyah, sessiz) yayın
  makePlaceholder() {
    const c = document.createElement('canvas'); c.width = 160; c.height = 120; const g = c.getContext('2d');
    const paint = () => { g.fillStyle = '#000'; g.fillRect(0, 0, 160, 120); };
    paint(); setInterval(paint, 500);
    const v = c.captureStream(2).getVideoTracks()[0];
    const au = Player.ctx.createMediaStreamDestination().stream.getAudioTracks()[0];
    return new MediaStream([v, au]);
  },
  async applyTracks(entry) {
    const pc = entry.call && entry.call.peerConnection; if (!pc) return;
    for (const s of pc.getSenders()) {
      if (!s.track) continue;
      const real = s.track.kind === 'video' ? this.stream.getVideoTracks()[0] : this.stream.getAudioTracks()[0];
      if (real && s.track !== real) await s.replaceTrack(real);
    }
  },
  videoC() { return { facingMode: { ideal: this.facing }, width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 15, max: 20 } }; },
  async flip() {
    if (!this.stream) return;
    this.facing = this.facing === 'environment' ? 'user' : 'environment'; store.set('facing', this.facing);
    const old = this.stream.getVideoTracks()[0];
    if (old) { old.stop(); this.stream.removeTrack(old); }
    try {
      const vs = await navigator.mediaDevices.getUserMedia({ video: this.videoC() });
      const nt = vs.getVideoTracks()[0]; this.stream.addTrack(nt);
      $('#camPreview').srcObject = this.stream;
      for (const p of this.parents.values()) if (p.live) await this.applyTracks(p);
      this.broadcast({ t: 'msg', text: 'Kamera çevrildi' });
    } catch (e) { this.broadcast({ t: 'msg', text: 'Kamera çevrilemedi' }); }
  },
  async connectPeer() {
    if (this.peer) { try { this.peer.destroy(); } catch (e) {} this.peer = null; }
    const myCode = this.code; const id = await peerIdFor(myCode);
    if (myCode !== this.code) return;
    const p = new Peer(id, PEER_OPTS); this.peer = p;
    this.setStatus('Bağlantı kuruluyor…');
    p.on('open', () => { this.netOk = true; this.updateStatus(); });
    p.on('connection', conn => this.onConn(conn));
    p.on('call', call => call.close());
    p.on('disconnected', () => {
      this.netOk = false; this.updateStatus();
      setTimeout(() => { if (p === this.peer && !p.destroyed && p.disconnected) { try { p.reconnect(); } catch (e) { this.connectPeer(); } } }, 3000);
    });
    p.on('error', err => {
      console.warn('peer hata', err.type);
      if (['unavailable-id', 'network', 'server-error', 'socket-error', 'socket-closed', 'browser-incompatible', 'ssl-unavailable'].includes(err.type)) {
        this.netOk = false; this.updateStatus();
        setTimeout(() => { if (p === this.peer && (!p.open || p.destroyed)) this.connectPeer(); }, err.type === 'unavailable-id' ? 5000 : 4000);
      }
    });
  },
  updateStatus() {
    const n = this.parents.size;
    if (!this.netOk && n === 0) this.setStatus('İnternete bağlanılıyor…', '');
    else if (n === 0) this.setStatus('Hazır – izleyen telefon bekleniyor', '');
    else this.setStatus(n === 1 ? 'İzleniyor (1 telefon bağlı)' : `İzleniyor (${n} telefon bağlı)`, 'ok');
    $('#pairCard').hidden = n > 0 && store.get('paired', false);
    this.broadcastState();
  },
  // Yeni bağlanan telefon önce gizli anahtarı bildiğini kanıtlamalı; kanıtlamazsa hiçbir şey gönderilmez
  onConn(conn) {
    const entry = { conn, call: null, last: Date.now(), authed: false, live: false };
    conn.on('open', () => { entry.authT = setTimeout(() => { if (!entry.authed) { try { conn.close(); } catch (e) {} } }, 15000); });
    conn.on('data', d => this.onCmd(d, conn, entry));
    conn.on('close', () => this.drop(conn));
    conn.on('error', () => this.drop(conn));
  },
  drop(conn) {
    const e = this.parents.get(conn.peer);
    if (e && e.conn === conn) { this.parents.delete(conn.peer); try { e.call && e.call.close(); } catch (x) {} try { conn.close(); } catch (x) {} this.updateStatus(); }
  },
  checkParents() { const now = Date.now(); for (const e of [...this.parents.values()]) if (now - e.last > 20000) this.drop(e.conn); },
  broadcast(msg) { for (const e of this.parents.values()) if (e.conn.open) { try { e.conn.send(msg); } catch (x) {} } },
  stateMsg() {
    const c = Player.cur;
    return { t: 'state', playing: c ? { id: c.id, name: c.name } : null, vol: Player.vol, repeat: Player.repeat,
      timerLeft: Player.timerEnd ? Math.max(0, Player.timerEnd - Date.now()) : 0, own: this.own, sens: this.sens, blocked: Player.blocked, facing: this.facing, viewers: this.parents.size };
  },
  sendState(conn) { try { conn.send(this.stateMsg()); } catch (e) {} },
  broadcastState() { if (this.parents) this.broadcast(this.stateMsg()); },
  async onCmd(d, conn, entry) {
    if (!d || typeof d !== 'object') return;
    if (!entry.authed) {
      if (d.t !== 'hello' || typeof d.mac !== 'string' || entry.checking) return;
      entry.checking = true;
      let ok = false;
      try {
        const [l, r] = await fingerprints(conn.peerConnection);
        ok = d.mac === await sign(this.code, 'par-data|' + r + '|' + l);
        if (ok) conn.send({ t: 'auth', mac: await sign(this.code, 'cam-data|' + l + '|' + r) });
      } catch (e) { ok = false; }
      if (!ok) { console.warn('Doğrulama başarısız: bağlantı reddedildi'); try { conn.close(); } catch (e) {} return; }
      entry.authed = true; clearTimeout(entry.authT);
      const old = this.parents.get(conn.peer); if (old && old.conn !== conn) this.drop(old.conn);
      this.parents.set(conn.peer, entry); store.set('paired', true);
      entry.call = this.peer.call(conn.peer, this.placeholder);
      this.sendState(conn); this.updateStatus();
      return;
    }
    entry.last = Date.now();
    switch (d.t) {
      case 'ping': conn.send({ t: 'pong' }); break;
      case 'mauth': await this.goLive(entry, d.mac); break;
      case 'play': await Player.play(d.id, { repeat: d.repeat, timer: d.timer }); break;
      case 'stop': Player.stop(1.5); break;
      case 'vol': Player.setVol(Number(d.v)); break;
      case 'repeat': Player.repeat = !!d.v; this.broadcastState(); break;
      case 'timer': Player.setTimer(Number(d.min) || 0); break;
      case 'sens': this.sens = d.v; store.set('sens2', d.v); this.broadcastState(); break;
      case 'flip': await this.flip(); this.broadcastState(); break;
      case 'addfile': {
        try { await this.addOwn(String(d.name || 'Ses').slice(0, 60), d.mime || 'audio/mp4', new Blob([d.data], { type: d.mime || 'audio/mp4' })); conn.send({ t: 'msg', text: 'Ses bebek odasına kaydedildi ✓' }); }
        catch (x) { conn.send({ t: 'msg', text: 'Ses kaydedilemedi' }); }
        break;
      }
      case 'delfile': await this.delOwn(d.id); break;
    }
  },
  // Görüntü bağlantısının da aynı telefona ait olduğunu doğrula, sonra gerçek kamera/mikrofonu aç
  async goLive(entry, mac) {
    if (entry.live || !entry.call) return;
    try {
      const [l, r] = await fingerprints(entry.call.peerConnection);
      if (mac !== await sign(this.code, 'par-media|' + r + '|' + l)) { this.drop(entry.conn); return; }
      entry.live = true; await this.applyTracks(entry);
    } catch (e) { this.drop(entry.conn); }
  },
  async loadOwn() {
    try { const all = await DB.all(); this.own = all.sort((a, b) => a.at - b.at).map(x => ({ id: x.id, name: x.name })); } catch (e) { this.own = []; }
    this.renderOwn();
  },
  async addOwn(name, mime, blob) {
    const id = 'own-' + Date.now().toString(36);
    await DB.put({ id, name: name || 'Ses', mime, blob, at: Date.now() });
    await this.loadOwn(); this.broadcastState();
  },
  async delOwn(id) {
    if (Player.cur && Player.cur.id === id) Player.stop(0);
    await DB.del(id); await this.loadOwn(); this.broadcastState();
  },
  renderOwn() {
    const ul = $('#camOwnList'); ul.innerHTML = '';
    if (!this.own.length) { ul.innerHTML = '<li class="muted small">Henüz ses yok</li>'; return; }
    for (const o of this.own) {
      const li = document.createElement('li'); const s = document.createElement('span'); s.textContent = o.name;
      const b = document.createElement('button'); b.textContent = 'Sil'; b.onclick = () => { if (confirm(`"${o.name}" silinsin mi?`)) this.delOwn(o.id); };
      li.append(s, b); ul.append(li);
    }
  },
  updateSoundWarn() { const blocked = Player.blocked || (Player.ctx && Player.ctx.state !== 'running'); $('#camSoundWarn').hidden = !blocked || !this.started; },
  // Ekran karartma: 60 sn dokunulmazsa otomatik
  armDim() { clearTimeout(this.dimT); if (this.started) this.dimT = setTimeout(() => this.dim(true), 60000); },
  dim(on) { $('#dimmer').hidden = !on; if (!on) this.armDim(); else clearTimeout(this.dimT); },

  /* ---- Ağlama algılama ---- */
  startDetector() {
    const ctx = Player.ctx;
    const src = ctx.createMediaStreamSource(new MediaStream(this.stream.getAudioTracks()));
    const an = ctx.createAnalyser(); an.fftSize = 2048; src.connect(an);
    const buf = new Float32Array(an.fftSize);
    const det = new CryDetector(ctx.sampleRate); this.detector = det;
    let tick = 0, wasRunning = false;
    ctx.onstatechange = () => this.updateSoundWarn();
    setInterval(() => {
      const running = ctx.state === 'running';
      if (running !== wasRunning) { wasRunning = running; this.updateSoundWarn(); }
      if (!running) return;
      an.getFloatTimeDomainData(buf);
      const r = det.push(buf, this.sens, !!Player.cur, Date.now());
      if (r.alert) this.broadcast({ t: 'cry', at: Date.now() });
      if (++tick % 3 === 0) { const v = Math.max(0, Math.min(1, (r.db + 75) / 50)); this.broadcast({ t: 'lvl', v: Math.round(v * 100) / 100 }); }
    }, 100);
  },
};

/* =====================================================================
   EBEVEYN (iPhone)
   ===================================================================== */
const Par = {
  peer: null, conn: null, call: null, code: null, last: 0, reT: null, state: null, cat: 'ninni', actx: null,
  sound: false, started: false, gotVideo: false,
  enter(code) {
    this.code = code; show('parent');
    $('#pStartModal').hidden = false;
    $('#pStartBtn').onclick = () => this.begin();
    this.bindUI();
    this.renderList();
    this.connect();
    setInterval(() => this.watch(), 3000);
  },
  begin() {
    $('#pStartModal').hidden = true; this.started = true;
    const AC = window.AudioContext || window.webkitAudioContext;
    // iPhone: sessiz modu (yan düğme) açık olsa bile bebek sesi ve uyarı duyulsun
    try { if (navigator.audioSession) navigator.audioSession.type = 'playback'; } catch (e) {}
    try {
      const c = this.actx = new AC();
      const o = c.createOscillator(), g = c.createGain(); g.gain.value = 0.0001; o.connect(g); g.connect(c.destination); o.start(); o.stop(c.currentTime + 0.05);
      // Odadaki ses: kaynak → yükseltme → sınırlayıcı (cızırtı/patlama olmasın) → açma/kapama → hoparlör
      this.boost = c.createGain(); this.boost.gain.value = store.get('boost', 3);
      const comp = c.createDynamicsCompressor(); comp.threshold.value = -12; comp.knee.value = 6; comp.ratio.value = 12; comp.attack.value = 0.003; comp.release.value = 0.25;
      this.out = c.createGain(); this.out.gain.value = 0;
      this.probe = c.createAnalyser(); this.probe.fftSize = 1024;
      this.boost.connect(comp); comp.connect(this.out); this.out.connect(c.destination);
      c.onstatechange = () => this.renderMute();
    } catch (e) { this.actx = null; this.out = null; }
    this.useWA = !!this.out;
    const v = $('#pVideo'); if (v.srcObject) this.attachAudio(v.srcObject);
    this.setSound(true);
    // Uygulamaya geri dönünce ya da herhangi bir dokunuşta ses yeniden açılsın
    document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') this.wake(); });
    document.addEventListener('pointerdown', () => this.wake(), true);
    setInterval(() => this.checkAudio(), 1000);
    keepAwake();
  },
  bindUI() {
    $('#pMute').onclick = () => this.setSound(!this.soundOn());
    this.markBoost(store.get('boost', 3));
    $$('#boostChips .chip').forEach(c => { c.onclick = () => { const k = Number(c.dataset.k); store.set('boost', k); if (this.boost) this.boost.gain.value = k; this.markBoost(k); this.setSound(true); }; });
    $('#pFull').onclick = () => this.setFull(true);
    $('#pFullExit').onclick = () => this.setFull(false);
    document.addEventListener('fullscreenchange', () => { if (!document.fullscreenElement && this.full) this.setFull(false); });
    $('#pStop').onclick = () => this.send({ t: 'stop' });
    const vol = $('#pVol'); let vt;
    vol.oninput = () => { this.showVol(vol.value); clearTimeout(vt); vt = setTimeout(() => this.send({ t: 'vol', v: vol.value / 100 }), 120); this.volTouch = Date.now(); };
    $$('#pTimerChips .chip').forEach(c => { c.onclick = () => { this.timerMin = Number(c.dataset.min); this.markTimer(this.timerMin); if (this.state && this.state.playing) this.send({ t: 'timer', min: this.timerMin }); }; });
    $('#pRepeat').onchange = e => this.send({ t: 'repeat', v: e.target.checked });
    $$('#pTabs .tab').forEach(t => { t.onclick = () => { this.cat = t.dataset.cat; $$('#pTabs .tab').forEach(x => x.classList.toggle('active', x === t)); this.renderList(); }; });
    $('#pSettingsBtn').onclick = () => { $('#setModal').hidden = false; };
    $('#sClose').onclick = () => { $('#setModal').hidden = true; };
    $$('#sensChips .chip').forEach(c => { c.onclick = () => { this.send({ t: 'sens', v: c.dataset.s }); this.markSens(c.dataset.s); }; });
    const br = $('#sBright'); br.value = store.get('bright', 100); this.applyBright(br.value);
    br.oninput = () => { this.applyBright(br.value); store.set('bright', Number(br.value)); };
    $('#sFlip').onclick = () => { this.send({ t: 'flip' }); toast('Kamera çevriliyor…'); };
    $('#sTestAlert').onclick = () => this.beep();
    $('#sReset').onclick = () => { if (confirm('Eşleştirme silinsin mi? Yeniden kod okutmanız gerekecek.')) { store.del('parentCode'); store.del('role'); location.href = location.pathname; } };
    $('#cryOk').onclick = () => { $('#cryAlert').hidden = true; clearInterval(this.beepT); };
    $('#pRecBtn').onclick = () => Rec.start();
    $('#pFile').onchange = async e => { const f = e.target.files[0]; e.target.value = ''; if (f) Rec.showDone(f, f.name.replace(/\.[^.]+$/, '')); };
    this.timerMin = 0; this.markTimer(0);
    this.showVol(25);
  },
  // Tam ekran: görüntü tüm ekranı kaplar (yan çevirince daha büyük). iPhone'da tarayıcı tam ekranı olmadığı için ekranı kendimiz kaplıyoruz.
  setFull(on) {
    this.full = on; document.body.classList.toggle('full', on);
    const de = document.documentElement;
    try {
      if (on && de.requestFullscreen && !document.fullscreenElement) de.requestFullscreen().catch(() => {});
      if (!on && document.fullscreenElement) document.exitFullscreen().catch(() => {});
    } catch (e) {}
  },
  applyBright(v) { const k = v / 100; $('#pVideo').style.filter = k > 1 ? `brightness(${k}) contrast(${1 + (k - 1) * 0.15})` : ''; },
  showVol(v) { $('#pVolVal').textContent = v; $('#pVol').value = v; $('#pVolWarn').hidden = v <= 60; },
  markTimer(min) { $$('#pTimerChips .chip').forEach(c => c.classList.toggle('active', Number(c.dataset.min) === min)); },
  markSens(s) { $$('#sensChips .chip').forEach(c => c.classList.toggle('active', c.dataset.s === s)); },
  /* ---- Odadaki sesi iPhone'da çalma ----
     Ses, görüntüden ayrı olarak telefonun ses motorundan çalınır: böylece yeniden bağlanınca da kendiliğinden devam eder,
     sessiz modda da duyulur ve uzaktaki bebek sesi yükseltilebilir. Bu yol çalışmazsa eski yönteme (video sesi) geçilir. */
  attachAudio(stream) {
    if (!this.useWA || !stream.getAudioTracks().length) return;
    try { this.src && this.src.disconnect(); } catch (e) {}
    try { this.src = this.actx.createMediaStreamSource(stream); this.src.connect(this.boost); this.src.connect(this.probe); this.silentFor = 0; }
    catch (e) { this.fallback(); }
  },
  // Ses motoru ses alamıyorsa (bazı telefonlarda olur): videonun kendi sesine geç
  fallback() {
    if (!this.useWA) return;
    this.useWA = false; try { this.src && this.src.disconnect(); } catch (e) {} this.src = null;
    if (this.out) this.out.gain.value = 0;
    this.setSound(this.sound);
  },
  checkAudio() {
    if (!this.useWA || !this.src || !this.gotVideo || !this.actx || this.actx.state !== 'running') return;
    const buf = new Float32Array(this.probe.fftSize); this.probe.getFloatTimeDomainData(buf);
    let peak = 0; for (const x of buf) peak = Math.max(peak, Math.abs(x));
    // Odadaki telefon ses duyduğunu söylüyor ama buraya hiç ses gelmiyorsa
    if (peak === 0 && (this.roomLvl || 0) > 0.15) { if (++this.silentFor >= 6) this.fallback(); } else this.silentFor = 0;
  },
  wake() {
    if (this.actx && this.actx.state !== 'running') this.actx.resume().then(() => this.renderMute()).catch(() => {});
    if (!this.useWA && this.sound) { const v = $('#pVideo'); if (v.paused || v.muted) { v.muted = false; v.play().catch(() => {}); } }
  },
  setSound(on) {
    this.sound = on; const v = $('#pVideo');
    if (this.useWA) {
      v.muted = true; this.out.gain.setTargetAtTime(on ? 1 : 0, this.actx.currentTime, 0.05);
      if (on) this.actx.resume().then(() => this.renderMute()).catch(() => {});
    } else {
      v.muted = !on;
      v.play().catch(() => { v.muted = true; this.sound = false; v.play().catch(() => {}); this.renderMute(); });
    }
    this.renderMute();
  },
  soundOn() { return this.sound && (!this.useWA || (this.actx && this.actx.state === 'running')); },
  renderMute() { const b = $('#pMute'); const on = this.soundOn(); b.textContent = on ? '🔊 Ses açık' : '🔇 Sesi aç'; b.classList.toggle('on', on); },
  markBoost(k) { $$('#boostChips .chip').forEach(c => c.classList.toggle('active', Number(c.dataset.k) === k)); },
  setStatus(text, cls) { $('#pStatusText').textContent = text; $('#pDot').className = 'dot ' + (cls || ''); },
  // Görüntü gelmeden önce hangi adımda olduğumuzu göster (sorun olursa nerede takıldığı anlaşılsın)
  step(text) { if (!this.gotVideo) $('#pWaitText').textContent = text; },
  send(m) { if (this.authed && this.conn && this.conn.open) { try { this.conn.send(m); return true; } catch (e) {} } toast('Bebek odasına bağlı değil'); return false; },
  cleanup() {
    try { this.call && this.call.close(); } catch (e) {} try { this.conn && this.conn.close(); } catch (e) {} try { this.peer && this.peer.destroy(); } catch (e) {}
    this.call = this.conn = this.peer = null; this.authed = false;
  },
  reconnect(delay = 3000) { if (this.reT) return; this.reT = setTimeout(() => { this.reT = null; this.connect(); }, delay); },
  async connect() {
    this.cleanup(); this.last = Date.now();
    if (!this.gotVideo) { this.setStatus('Bağlanıyor…'); this.step('Odadaki telefon aranıyor…'); }
    if (!this.target) this.target = await peerIdFor(this.code);
    const p = new Peer(PEER_OPTS); this.peer = p;
    p.on('open', () => {
      if (p !== this.peer) return;
      const c = p.connect(this.target, { reliable: true }); this.conn = c;
      this.step('Odadaki telefon bulundu, bağlantı kuruluyor…');
      const cpc = c.peerConnection;
      if (cpc) cpc.addEventListener('iceconnectionstatechange', () => { if (cpc.iceConnectionState === 'failed' && c === this.conn) this.noRoute(); });
      setTimeout(() => { if (c === this.conn && !c.open) this.noRoute(); }, 12000);
      // Gizli anahtarı bildiğimizi kanıtla (anahtarın kendisi gönderilmez)
      c.on('open', async () => {
        this.last = Date.now(); this.step('Bağlandı, güvenlik doğrulanıyor…');
        try { const [l, r] = await fingerprints(c.peerConnection); c.send({ t: 'hello', mac: await sign(this.code, 'par-data|' + l + '|' + r) }); } catch (e) { this.reconnect(); }
      });
      c.on('data', d => this.onData(d));
      c.on('close', () => { if (c === this.conn) { this.lost(); this.reconnect(); } });
      c.on('error', () => { if (c === this.conn) this.reconnect(); });
    });
    p.on('call', call => {
      if (call.peer !== this.target) { call.close(); return; }
      if (this.call) { try { this.call.close(); } catch (e) {} }
      this.call = call; call.answer();
      this.proveMedia(call);
      call.on('stream', s => {
        const v = $('#pVideo'); v.srcObject = s; this.gotVideo = true;
        if (this.useWA) { v.muted = true; v.play().catch(() => {}); this.attachAudio(s); }
        else v.play().catch(() => { v.muted = true; this.sound = false; this.renderMute(); v.play().catch(() => {}); });
        $('#pWait').hidden = true; this.setStatus('Bağlı', 'ok');
      });
      const pc = call.peerConnection;
      if (pc) pc.addEventListener('iceconnectionstatechange', () => { if (pc.iceConnectionState === 'failed' && call === this.call) { this.lost(); this.reconnect(500); } });
    });
    p.on('error', err => {
      if (p !== this.peer) return;
      if (err.type === 'peer-unavailable') { this.setStatus('Odadaki telefon bulunamadı', 'bad'); this.step(`Odadaki telefon bulunamadı. Android'de uygulama açık mı ve üstte "Hazır" yazıyor mu?`); }
      else this.setStatus('Bağlantı sorunu, tekrar deneniyor…', 'bad');
      this.lost(); this.reconnect(4000);
    });
  },
  // Görüntü bağlantısının bize ait olduğunu kanıtla; odadaki telefon ancak bundan sonra gerçek görüntüyü açar
  async proveMedia(call) {
    for (let i = 0; i < 100 && !this.authed; i++) await sleep(100);
    if (!this.authed || call !== this.call) return;
    try { const [l, r] = await fingerprints(call.peerConnection); this.conn.send({ t: 'mauth', mac: await sign(this.code, 'par-media|' + l + '|' + r) }); } catch (e) { this.reconnect(); }
  },
  noRoute() {
    this.setStatus('Telefonlar birbirine ulaşamıyor', 'bad');
    this.step(`Telefonlar birbirine ulaşamıyor. İkisi de aynı ev Wi-Fi'ına bağlı mı? (iPhone'da mobil veri değil Wi-Fi açık olmalı)`);
  },
  lost() { this.gotVideo = false; $('#pWait').hidden = false; $('#pMeter').style.width = '0'; },
  watch() {
    if (this.authed && this.conn && this.conn.open) { try { this.conn.send({ t: 'ping' }); } catch (e) {} }
    if (Date.now() - this.last > 14000) { this.setStatus('Bağlantı koptu, tekrar deneniyor…', 'bad'); this.lost(); this.reconnect(0); }
    if (this.state && this.state.playing && this.state.timerLeft) { this.state.timerLeft = Math.max(0, this.state.timerLeft - 3000); this.renderTimer(); }
  },
  async onData(d) {
    this.last = Date.now();
    if (!d || typeof d !== 'object') return;
    if (!this.authed) {
      // Karşıdaki telefon da anahtarı bildiğini kanıtlamalı
      if (d.t !== 'auth') return;
      const c = this.conn; let ok = false;
      try { const [l, r] = await fingerprints(c.peerConnection); ok = d.mac === await sign(this.code, 'cam-data|' + r + '|' + l); } catch (e) {}
      if (c !== this.conn) return;
      if (ok) { this.authed = true; this.step('Görüntü açılıyor…'); return; }
      this.setStatus('Güvenlik doğrulaması başarısız', 'bad'); this.cleanup(); this.reconnect(10000); return;
    }
    if (d.t === 'lvl') { this.roomLvl = d.v; const w = Math.round(d.v * 100) + '%'; $('#pMeter').style.width = w; $('#pMeter2').style.width = w; }
    else if (d.t === 'state') this.renderState(d);
    else if (d.t === 'cry') this.cry(d.at);
    else if (d.t === 'msg') toast(d.text);
  },
  renderState(s) {
    this.state = s;
    if (this.gotVideo) {
      const n = s.viewers || 1;
      if (n > 1) this.setStatus(`Bağlı · ${n} telefon izliyor`, 'bad'); else this.setStatus('Bağlı', 'ok');
      if (n > (this.lastViewers || 1)) toast(`Dikkat: şu an ${n} telefon izliyor. Tanımadığınız biri ise odadaki telefonda "Yeni kod oluştur"a dokunun.`, 8000);
      this.lastViewers = n;
    }
    const p = s.playing;
    $('#pNowName').textContent = p ? p.name : 'Hiçbir şey çalmıyor';
    $('#pStop').hidden = !p; $('#pNow').classList.toggle('playing', !!p);
    if (!this.volTouch || Date.now() - this.volTouch > 1500) this.showVol(Math.round(s.vol * 100));
    $('#pRepeat').checked = !!s.repeat;
    this.markSens(s.sens);
    this.renderTimer();
    if (s.blocked) toast('Odadaki telefonun ekranına bir kez dokunun, sonra tekrar deneyin.', 5000);
    this.renderList();
  },
  renderTimer() {
    const s = this.state; const el = $('#pNowTimer');
    if (s && s.playing && s.timerLeft > 0) { el.textContent = `${Math.ceil(s.timerLeft / 60000)} dk sonra yavaşça kapanacak`; }
    else el.textContent = '';
    if (s && s.playing) this.markTimer(s.timerLeft > 0 ? this.timerMin : 0);
  },
  renderList() {
    const ul = $('#pList'); ul.innerHTML = '';
    $('#pOwnTools').hidden = this.cat !== 'own';
    let items = this.cat === 'own' ? ((this.state && this.state.own) || []).map(o => ({ ...o, sub: 'Sizin kaydınız', own: true })) : CATALOG.filter(c => c.cat === this.cat);
    const playing = this.state && this.state.playing ? this.state.playing.id : null;
    if (!items.length) { ul.innerHTML = '<li class="empty">Henüz kendi sesiniz yok. Aşağıdan ekleyebilirsiniz.</li>'; return; }
    for (const it of items) {
      const li = document.createElement('li'); if (it.id === playing) li.classList.add('cur');
      const pl = document.createElement('div'); pl.className = 'play'; pl.textContent = it.id === playing ? '■' : '▶';
      const info = document.createElement('div'); info.className = 'info';
      const b = document.createElement('b'); b.textContent = it.name; const sm = document.createElement('small'); sm.textContent = it.sub || '';
      info.append(b, sm); li.append(pl, info);
      if (it.own) {
        const del = document.createElement('button'); del.className = 'del'; del.textContent = '🗑';
        del.onclick = ev => { ev.stopPropagation(); if (confirm(`"${it.name}" silinsin mi?`)) this.send({ t: 'delfile', id: it.id }); };
        li.append(del);
      }
      li.onclick = () => {
        if (it.id === playing) this.send({ t: 'stop' });
        else this.send({ t: 'play', id: it.id, repeat: $('#pRepeat').checked || it.cat === 'ninni' || it.cat === 'sakin', timer: this.timerMin });
      };
      ul.append(li);
    }
  },
  cry(at) {
    if (!this.started) return;
    const d = new Date(at || Date.now());
    $('#cryTime').textContent = 'Saat ' + d.toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' });
    $('#cryAlert').hidden = false;
    clearInterval(this.beepT); let n = 0; this.beep();
    this.beepT = setInterval(() => { if (++n >= 4 || $('#cryAlert').hidden) clearInterval(this.beepT); else this.beep(); }, 2500);
    if (navigator.vibrate) navigator.vibrate([300, 200, 300]);
  },
  beep() {
    const c = this.actx; if (!c) return; c.resume().catch(() => {});
    const t = c.currentTime;
    [[880, 0], [660, 0.35], [880, 0.7]].forEach(([f, dt]) => {
      const o = c.createOscillator(), g = c.createGain(); o.type = 'sine'; o.frequency.value = f;
      g.gain.setValueAtTime(0.0001, t + dt); g.gain.exponentialRampToValueAtTime(0.6, t + dt + 0.03); g.gain.exponentialRampToValueAtTime(0.0001, t + dt + 0.3);
      o.connect(g); g.connect(c.destination); o.start(t + dt); o.stop(t + dt + 0.35);
    });
  },
};

/* ---------- Ses kaydı (iPhone) ---------- */
const Rec = {
  rec: null, chunks: [], stream: null, blob: null, t0: 0, tick: null,
  async start() {
    if (!(Par.conn && Par.conn.open)) { toast('Önce bebek odasına bağlanılmalı'); return; }
    $('#recMsg').textContent = '';
    try { this.stream = await navigator.mediaDevices.getUserMedia({ audio: true }); } catch (e) { toast('Mikrofon izni verilmedi'); return; }
    const types = ['audio/mp4', 'audio/webm;codecs=opus', 'audio/webm'];
    const mime = window.MediaRecorder && MediaRecorder.isTypeSupported ? types.find(m => MediaRecorder.isTypeSupported(m)) : '';
    try { this.rec = new MediaRecorder(this.stream, mime ? { mimeType: mime } : undefined); } catch (e) { toast('Bu telefonda kayıt yapılamıyor'); this.release(); return; }
    this.chunks = [];
    this.rec.ondataavailable = e => { if (e.data && e.data.size) this.chunks.push(e.data); };
    this.rec.onstop = () => { const b = new Blob(this.chunks, { type: this.rec.mimeType || mime || 'audio/mp4' }); this.release(); this.showDone(b, ''); };
    this.rec.start(500); this.t0 = Date.now();
    $('#recTitle').textContent = 'Kaydediliyor'; $('#recLive').hidden = false; $('#recDone').hidden = true; $('#recModal').hidden = false;
    $('#recTime').textContent = '0:00';
    this.tick = setInterval(() => { const s = Math.floor((Date.now() - this.t0) / 1000); $('#recTime').textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; if (s >= 600) this.stop(); }, 500);
    $('#recStop').onclick = () => this.stop();
  },
  stop() { clearInterval(this.tick); if (this.rec && this.rec.state !== 'inactive') this.rec.stop(); },
  release() { if (this.stream) this.stream.getTracks().forEach(t => t.stop()); this.stream = null; },
  showDone(blob, name) {
    this.blob = blob;
    $('#recTitle').textContent = 'Sesi gönder'; $('#recLive').hidden = true; $('#recDone').hidden = false; $('#recModal').hidden = false;
    const a = $('#recPreview'); if (a.src) URL.revokeObjectURL(a.src); a.src = URL.createObjectURL(blob);
    $('#recName').value = name || ''; $('#recMsg').textContent = '';
    $('#recSend').disabled = false;
    $('#recSend').onclick = () => this.send();
    $('#recCancel').onclick = () => { $('#recModal').hidden = true; a.pause(); };
  },
  async send() {
    if (!this.blob) return;
    if (this.blob.size > 25 * 1024 * 1024) { $('#recMsg').textContent = 'Dosya çok büyük (en fazla 25 MB).'; return; }
    const name = $('#recName').value.trim() || 'Benim sesim';
    $('#recSend').disabled = true; $('#recMsg').textContent = 'Gönderiliyor…';
    const data = await this.blob.arrayBuffer();
    if (Par.send({ t: 'addfile', name, mime: this.blob.type || 'audio/mp4', data })) {
      $('#recPreview').pause(); setTimeout(() => { $('#recModal').hidden = true; }, 600);
      Par.cat = 'own'; $$('#pTabs .tab').forEach(x => x.classList.toggle('active', x.dataset.cat === 'own')); Par.renderList();
    } else { $('#recSend').disabled = false; $('#recMsg').textContent = 'Gönderilemedi, bağlantıyı kontrol edin.'; }
  },
};

/* =====================================================================
   BAŞLANGIÇ
   ===================================================================== */
function boot() {
  // Kod adresin # kısmında gelir (sunuculara hiç gitmez)
  const qCode = cleanCode(decodeURIComponent(location.hash.slice(1)));
  if (qCode.length >= 12) { store.set('role', 'parent'); store.set('parentCode', qCode); }
  const role = store.get('role', null);
  if (role === 'cam') return Cam.enter();
  if (role === 'parent') {
    const code = store.get('parentCode', null);
    if (code) return Par.enter(code);
    return showPair();
  }
  show('home');
  $('#roleCam').onclick = () => { store.set('role', 'cam'); Cam.enter(); };
  $('#roleParent').onclick = () => { store.set('role', 'parent'); showPair(); };
}
function showPair() {
  show('pair');
  $('#pairBtn').onclick = () => {
    const c = cleanCode($('#pairInput').value);
    if (c.length !== 16) { toast('Kod 16 harf/rakam olmalı, kontrol edin'); return; }
    store.set('parentCode', c);
    history.replaceState(null, '', location.pathname + '#' + c); // ana ekrana eklenince kod adreste kalsın
    Par.enter(c);
  };
  $('#pairBack').onclick = () => { store.del('role'); location.href = location.pathname; };
}
window.__bebek = { Cam, Par, Player, CryDetector }; // test için
boot();
})();
