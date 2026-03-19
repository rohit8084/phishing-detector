/**
 * PhishGuard AI — Website JavaScript
 * Handles: live scanning, animations, scroll reveals, sample injection
 */

// API base URL — overridden by api_config.js when deployed
const API_BASE = (typeof window.PHISHGUARD_API !== 'undefined')
  ? window.PHISHGUARD_API
  : 'http://localhost:8000';

// ─── Sample Emails ────────────────────────────────────────────────────────────
const SAMPLES = {
  sbi: {
    label: '🔴 SBI Phishing',
    sender: 'alert@sbi-secure-login.xyz',
    subject: 'URGENT: SBI Account KYC Verification Required',
    body: `Dear Valued Customer,

URGENT NOTICE: Your State Bank of India (SBI) account has been SUSPENDED due to incomplete KYC verification.

Your account will be permanently closed within 24 hours if you fail to verify your credentials immediately.

Click here immediately: http://sbi-kyc-update.xyz/verify?token=abc123

You must provide:
- Your Aadhaar number
- PAN card details
- Account password and OTP

WARNING: Failure to comply will result in permanent account suspension.

State Bank of India Security Team`
  },
  upi: {
    label: '🔴 UPI Fraud (Hindi)',
    sender: 'noreply@upi-secure.ml',
    subject: 'आपका UPI खाता ब्लॉक किया गया है',
    body: `प्रिय ग्राहक,

आपका UPI खाता संदिग्ध गतिविधि के कारण ब्लॉक कर दिया गया है।

अपना खाता तुरंत सक्रिय करें: http://upi-secure-verify.ml/activate

OTP और पासवर्ड दर्ज करें। 24 घंटे में सत्यापन आवश्यक है।

यह अंतिम चेतावनी है।`
  },
  itax: {
    label: '🔴 IT Refund Scam',
    sender: 'refund@incometax-portal.top',
    subject: 'Income Tax Refund Rs.45,000 - Action Required',
    body: `Dear Taxpayer,

The Income Tax Department has processed your refund of Rs.45,000 for FY 2024-25.

Verify your Aadhaar and bank details at: http://incometax-refund-verify.xyz/claim

Required: Aadhaar, PAN, bank account, NetBanking password.
Refund forfeited if not claimed within 72 hours.

Ministry of Finance, Government of India`
  },
  safe: {
    label: '✅ Safe HR Email',
    sender: 'hr@mycompany.in',
    subject: 'Q1 Performance Review Schedule',
    body: `Hi Team,

This is a reminder about our Q1 Performance Review scheduled for April 1-15.

Please complete your self-assessment on the HR portal:
https://hr.mycompany.in/review

Best regards,
The HR Team`
  }
};

const URL_SAMPLES = {
  phishing: 'http://sbi-kyc-update.xyz/verify?token=abc123&redirect=banking',
  safe: 'https://www.hdfcbank.com/personal/banking',
  phishing2: 'http://192.168.10.15/login?redirect=banking'
};

// ─── DOM Ready ────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  initNavbar();
  initTabs();
  initSamples();
  initScrollReveal();
  initAnimatedCounters();
});

// ─── Navbar ───────────────────────────────────────────────────────────────────
function initNavbar() {
  const navbar = document.querySelector('.navbar');
  window.addEventListener('scroll', () => {
    navbar.classList.toggle('scrolled', window.scrollY > 40);
  });
}

// ─── Scanner Tabs ─────────────────────────────────────────────────────────────
function initTabs() {
  const tabs = document.querySelectorAll('.scanner-tab');
  const forms = document.querySelectorAll('.scanner-form');

  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      const target = tab.dataset.tab;
      tabs.forEach(t => t.classList.remove('active'));
      forms.forEach(f => f.classList.remove('active'));
      tab.classList.add('active');
      document.getElementById(`form-${target}`).classList.add('active');
      hideResults();
    });
  });
}

// ─── Sample Buttons ───────────────────────────────────────────────────────────
function initSamples() {
  document.querySelectorAll('.scan-sample-btn[data-sample]').forEach(btn => {
    btn.addEventListener('click', () => {
      const key = btn.dataset.sample;
      const data = SAMPLES[key];
      if (!data) return;
      setValue('sender', data.sender);
      setValue('subject', data.subject);
      setValue('body', data.body);
      hideResults();
    });
  });

  document.querySelectorAll('.url-sample-btn[data-url]').forEach(btn => {
    btn.addEventListener('click', () => {
      setValue('url-input', btn.dataset.url);
      hideResults();
    });
  });
}

function setValue(id, val) {
  const el = document.getElementById(id);
  if (el) el.value = val;
}

// ─── Scan Email ───────────────────────────────────────────────────────────────
async function scanEmail() {
  const sender = document.getElementById('sender').value.trim();
  const subject = document.getElementById('subject').value.trim();
  const body = document.getElementById('body').value.trim();

  if (!body) { shakeBtn('scan-email-btn'); return; }

  setScanning(true, 'scan-email-btn');
  hideResults();
  hideOfflineNotice();

  try {
    const res = await fetch(`${API_BASE}/scan/email`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ subject, sender, body })
    });

    if (!res.ok) throw new Error('Server error');
    const data = await res.json();
    renderEmailResults(data);
  } catch (e) {
    // Simulate results when API is offline
    showOfflineNotice();
    renderEmailResults(simulateEmailResult(body, sender));
  } finally {
    setScanning(false, 'scan-email-btn');
  }
}

// ─── Scan URL ─────────────────────────────────────────────────────────────────
async function scanUrl() {
  const url = document.getElementById('url-input').value.trim();
  if (!url) { shakeBtn('scan-url-btn'); return; }

  setScanning(true, 'scan-url-btn');
  hideResults();
  hideOfflineNotice();

  try {
    const res = await fetch(`${API_BASE}/scan/url`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });

    if (!res.ok) throw new Error('Server error');
    const data = await res.json();
    renderUrlResults(data, url);
  } catch (e) {
    showOfflineNotice();
    renderUrlResults(simulateUrlResult(url), url);
  } finally {
    setScanning(false, 'scan-url-btn');
  }
}

// ─── Render Email Results ─────────────────────────────────────────────────────
function renderEmailResults(data) {
  const panel = document.getElementById('results-panel');
  const risk = data.risk_score || {};
  const emailCls = data.email_classification || {};
  const sender = data.sender_analysis || {};
  const alert = data.alert || {};

  const riskLevel = (risk.risk_level || 'Low').toLowerCase();
  const riskScore = (risk.risk_score || 0);
  const emailScore = (risk.email_score || emailCls.email_score || 0);
  const urlScore = (risk.url_score || 0);
  const sndrScore = (risk.sender_score || 0);

  const icons = { low: '✅', medium: '⚠️', high: '🚨', critical: '🔥' };
  const msgs = {
    low: 'This email appears safe. No significant threats detected.',
    medium: 'Potential phishing indicators found. Review with caution.',
    high: 'High-confidence phishing attempt detected. Do not click any links.',
    critical: 'Critical threat! This is almost certainly a phishing attack.'
  };

  let html = `
    <div class="risk-banner ${riskLevel}">
      <div class="risk-banner-icon">${icons[riskLevel] || '⚠️'}</div>
      <div class="risk-banner-text">
        <h3>${(risk.risk_level || 'Low').toUpperCase()} RISK — ${emailCls.label || 'Unknown'}</h3>
        <p>${alert.message || msgs[riskLevel]}</p>
      </div>
    </div>
    <div class="results-scores">
      <div class="score-card">
        <div class="score-card-label">Overall Risk</div>
        <div class="score-card-value" style="color:${scoreColor(riskScore)}">${(riskScore * 100).toFixed(0)}%</div>
        <div class="score-card-sub">${risk.risk_level || 'Low'}</div>
      </div>
      <div class="score-card">
        <div class="score-card-label">Email NLP</div>
        <div class="score-card-value" style="color:${scoreColor(emailScore)}">${(emailScore * 100).toFixed(0)}%</div>
        <div class="score-card-sub">Confidence</div>
      </div>
      <div class="score-card">
        <div class="score-card-label">URL Risk</div>
        <div class="score-card-value" style="color:${scoreColor(urlScore)}">${(urlScore * 100).toFixed(0)}%</div>
        <div class="score-card-sub">Score</div>
      </div>
      <div class="score-card">
        <div class="score-card-label">Sender Risk</div>
        <div class="score-card-value" style="color:${scoreColor(sndrScore)}">${(sndrScore * 100).toFixed(0)}%</div>
        <div class="score-card-sub">${sender.is_spoofed ? '⚠️ Spoofed' : 'Score'}</div>
      </div>
    </div>`;

  // Suspicious words
  const words = emailCls.suspicious_words || [];
  if (words.length > 0) {
    html += `<div style="margin-bottom:20px">
      <p style="font-size:0.8rem;color:var(--text-muted);margin-bottom:8px;font-weight:600;text-transform:uppercase;letter-spacing:0.5px">⚠️ Suspicious Keywords (${words.length})</p>
      <div class="suspicious-words">${words.map(w => `<span class="word-chip">${w}</span>`).join('')}</div>
    </div>`;
  }

  // URL results
  const urls = data.url_analysis || [];
  if (urls.length > 0) {
    html += `<div>
      <p style="font-size:0.8rem;color:var(--text-muted);margin-bottom:8px;font-weight:600;text-transform:uppercase;letter-spacing:0.5px">🔗 URLs Detected (${urls.length})</p>
      ${urls.map(u => urlResultCard(u)).join('')}
    </div>`;
  }

  panel.innerHTML = html;
  showResults();
}

// ─── Render URL Results ───────────────────────────────────────────────────────
function renderUrlResults(data, inputUrl) {
  const urlData = Array.isArray(data.url_analysis) ? data.url_analysis[0] : data;
  const label = urlData?.label || 'Unknown';
  const score = urlData?.risk_score || 0;
  const reasons = urlData?.reasons || [];
  const riskLevel = score > 0.8 ? 'critical' : score > 0.6 ? 'high' : score > 0.35 ? 'medium' : 'low';

  const icons = { low: '✅', medium: '⚠️', high: '🚨', critical: '🔥' };

  const html = `
    <div class="risk-banner ${riskLevel}">
      <div class="risk-banner-icon">${icons[riskLevel]}</div>
      <div class="risk-banner-text">
        <h3>${label} URL — Risk Score: ${(score * 100).toFixed(1)}%</h3>
        <p style="word-break:break-all;font-family:'JetBrains Mono',monospace;font-size:0.82rem">${inputUrl}</p>
      </div>
    </div>
    <div class="results-scores" style="grid-template-columns: repeat(2,1fr)">
      <div class="score-card">
        <div class="score-card-label">Risk Score</div>
        <div class="score-card-value" style="color:${scoreColor(score)}">${(score * 100).toFixed(1)}%</div>
      </div>
      <div class="score-card">
        <div class="score-card-label">Classification</div>
        <div class="score-card-value" style="font-size:1.1rem;color:${scoreColor(score)}">${label}</div>
      </div>
    </div>
    ${reasons.length > 0 ? `
    <div>
      <p style="font-size:0.8rem;color:var(--text-muted);margin-bottom:10px;font-weight:600;text-transform:uppercase;letter-spacing:0.5px">⚠️ Risk Reasons</p>
      ${reasons.map(r => `<div style="padding:8px 12px;margin-bottom:6px;background:rgba(239,68,68,0.06);border:1px solid rgba(239,68,68,0.15);border-radius:6px;font-size:0.85rem;color:var(--text-secondary)">• ${r}</div>`).join('')}
    </div>` : ''}
  `;

  document.getElementById('results-panel').innerHTML = html;
  showResults();
}

// ─── URL Result Card ──────────────────────────────────────────────────────────
function urlResultCard(u) {
  const label = u.label || 'Unknown';
  const labelClass = label === 'Malicious' ? 'url-label-malicious' : label === 'Suspicious' ? 'url-label-suspicious' : 'url-label-safe';
  const icon = label === 'Malicious' ? '🔴' : label === 'Suspicious' ? '🟡' : '🟢';
  const url = u.url || '';
  const display = url.length > 60 ? url.slice(0, 60) + '…' : url;
  return `<div class="url-result-card">
    <span class="url-result-icon">${icon}</span>
    <span class="url-result-url">${display}</span>
    <span class="url-result-label ${labelClass}">${label}</span>
  </div>`;
}

// ─── Simulation (offline fallback) ────────────────────────────────────────────
function simulateEmailResult(body, sender) {
  const phishKeywords = ['urgent', 'suspended', 'kyc', 'verify', 'click here', 'immediately', 'aadhaar', 'otp', 'password', 'account blocked', 'refund'];
  const bodyLower = body.toLowerCase();
  const matches = phishKeywords.filter(k => bodyLower.includes(k));
  const isPhish = matches.length >= 2;
  const emailScore = isPhish ? Math.min(0.95, 0.5 + matches.length * 0.08) : 0.12;
  const hasSuspUrl = /http:\/\/(?!www\.(hdfc|sbi|irctc|paytm|phonepe)\.)/i.test(body);
  const urlScore = hasSuspUrl ? 0.78 : 0.05;
  const senderBad = /@(?!.*\.(in|com)\b)/.test(sender) || /secure|alert|kyc|verify/.test(sender);
  const sndrScore = senderBad ? 0.55 : 0.08;
  const risk = 0.5 * emailScore + 0.3 * urlScore + 0.2 * sndrScore;

  let level = 'Low';
  if (risk > 0.8) level = 'Critical';
  else if (risk > 0.6) level = 'High';
  else if (risk > 0.35) level = 'Medium';

  return {
    risk_score: { risk_level: level, risk_score: risk, email_score: emailScore, url_score: urlScore, sender_score: sndrScore },
    email_classification: { label: isPhish ? 'Phishing' : 'Safe', confidence: emailScore, suspicious_words: matches },
    sender_analysis: { is_spoofed: senderBad },
    url_analysis: hasSuspUrl ? [{ url: (body.match(/https?:\/\/\S+/) || [''])[0], label: 'Malicious', risk_score: 0.78, reasons: ['Suspicious domain', 'Detected phishing keywords in path'] }] : [],
    alert: { message: isPhish ? `Phishing indicators found: ${matches.slice(0, 3).join(', ')}` : 'No significant phishing patterns detected.', recommended_action: isPhish ? 'Do not click any links. Report and delete.' : 'Email appears safe.' }
  };
}

function simulateUrlResult(url) {
  const suspicious = /\.(xyz|tk|ml|ga|cf|top|pw|info)\b|[0-9]{1,3}\.[0-9]{1,3}|kyc|secure|verify|refund|login|otp|account/i.test(url);
  const score = suspicious ? 0.82 : 0.08;
  return {
    url_analysis: [{ url, label: suspicious ? 'Malicious' : 'Safe', risk_score: score, reasons: suspicious ? ['Suspicious TLD or keywords detected', 'Pattern matches known phishing templates'] : ['Legitimate-looking domain', 'HTTPS/valid structure'] }]
  };
}

// ─── Helpers ──────────────────────────────────────────────────────────────────
function scoreColor(score) {
  if (score >= 0.8) return 'var(--magenta)';
  if (score >= 0.6) return 'var(--red)';
  if (score >= 0.35) return 'var(--yellow)';
  return 'var(--green)';
}

function setScanning(state, btnId) {
  const btn = document.getElementById(btnId);
  if (!btn) return;
  const spinner = btn.querySelector('.spinner');
  const text = btn.querySelector('.btn-text');
  if (state) {
    btn.disabled = true;
    if (spinner) spinner.style.display = 'block';
    if (text) text.textContent = 'Analyzing…';
  } else {
    btn.disabled = false;
    if (spinner) spinner.style.display = 'none';
    if (text) text.textContent = btnId === 'scan-email-btn' ? 'Scan Email' : 'Scan URL';
  }
}

function showResults() {
  const panel = document.getElementById('results-panel');
  panel.style.display = 'block';
  requestAnimationFrame(() => panel.classList.add('visible'));
  panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function hideResults() {
  const panel = document.getElementById('results-panel');
  panel.classList.remove('visible');
  panel.style.display = 'none';
  panel.innerHTML = '';
}

function shakeBtn(id) {
  const btn = document.getElementById(id);
  if (!btn) return;
  btn.style.animation = 'none';
  btn.offsetHeight; // reflow
  btn.style.animation = 'shake 0.4s ease';
  setTimeout(() => btn.style.animation = '', 400);
}

function showOfflineNotice() {
  document.querySelectorAll('.api-offline-notice').forEach(n => n.classList.add('visible'));
}

function hideOfflineNotice() {
  document.querySelectorAll('.api-offline-notice').forEach(n => n.classList.remove('visible'));
}

// ─── Scroll Reveal ────────────────────────────────────────────────────────────
function initScrollReveal() {
  const observer = new IntersectionObserver((entries) => {
    entries.forEach(e => {
      if (e.isIntersecting) {
        e.target.classList.add('visible');
        observer.unobserve(e.target);
      }
    });
  }, { threshold: 0.12 });

  document.querySelectorAll('.reveal').forEach(el => observer.observe(el));
}

// ─── Animated Counters ────────────────────────────────────────────────────────
function initAnimatedCounters() {
  const counters = document.querySelectorAll('[data-count]');
  if (!counters.length) return;

  const observer = new IntersectionObserver((entries) => {
    entries.forEach(e => {
      if (e.isIntersecting) {
        animateCounter(e.target);
        observer.unobserve(e.target);
      }
    });
  }, { threshold: 0.5 });

  counters.forEach(c => observer.observe(c));
}

function animateCounter(el) {
  const target = parseFloat(el.dataset.count);
  const suffix = el.dataset.suffix || '';
  const duration = 1800;
  const start = performance.now();
  const isFloat = target % 1 !== 0;

  function update(now) {
    const progress = Math.min((now - start) / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3); // ease out cubic
    const value = target * eased;
    el.textContent = (isFloat ? value.toFixed(1) : Math.round(value)) + suffix;
    if (progress < 1) requestAnimationFrame(update);
  }

  requestAnimationFrame(update);
}

// Add shake keyframe dynamically
const style = document.createElement('style');
style.textContent = `@keyframes shake {
  0%,100% { transform: translateX(0); }
  20%,60%  { transform: translateX(-6px); }
  40%,80%  { transform: translateX(6px); }
}`;
document.head.appendChild(style);
