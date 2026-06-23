/* =============================================================
   checker.js — Password Strength Logic & Scoring
   SecureCheck | Password Strength Checker
   ============================================================= */

'use strict';

/* ─────────────────────────────────────────────
   1. CONSTANTS
───────────────────────────────────────────── */

const RULES = {
  length8:  { test: pwd => pwd.length >= 8,                    points: 20 },
  length12: { test: pwd => pwd.length >= 12,                   points: 10 },
  upper:    { test: pwd => /[A-Z]/.test(pwd),                  points: 20 },
  lower:    { test: pwd => /[a-z]/.test(pwd),                  points: 15 },
  number:   { test: pwd => /[0-9]/.test(pwd),                  points: 15 },
  symbol:   { test: pwd => /[^A-Za-z0-9]/.test(pwd),          points: 20 },
};

const LEVELS = [
  { min: 0,  max: 19,  key: 'weak',        label: 'Weak',        barWidth: 10  },
  { min: 20, max: 44,  key: 'fair',        label: 'Fair',        barWidth: 30  },
  { min: 45, max: 64,  key: 'medium',      label: 'Medium',      barWidth: 55  },
  { min: 65, max: 84,  key: 'strong',      label: 'Strong',      barWidth: 78  },
  { min: 85, max: 100, key: 'very-strong', label: 'Very Strong', barWidth: 100 },
];

// Charset sizes used for entropy calculation
const CHARSETS = [
  { pattern: /[a-z]/, size: 26  },
  { pattern: /[A-Z]/, size: 26  },
  { pattern: /[0-9]/, size: 10  },
  { pattern: /[ !"#$%&'()*+,\-./:;<=>?@[\\\]^_`{|}~]/, size: 33 },
  { pattern: /[^\x00-\x7F]/, size: 128 }, // unicode bonus
];

// Estimated crack times based on entropy (bits) at 10 billion guesses/sec
const CRACK_THRESHOLDS = [
  { bits: 28,  label: 'Instant'       },
  { bits: 36,  label: '< 1 second'    },
  { bits: 40,  label: 'A few seconds' },
  { bits: 50,  label: 'Minutes'       },
  { bits: 60,  label: 'Hours'         },
  { bits: 70,  label: 'Days'          },
  { bits: 80,  label: 'Months'        },
  { bits: 90,  label: 'Years'         },
  { bits: 100, label: 'Decades'       },
  { bits: Infinity, label: 'Centuries+' },
];

// Improvement suggestions keyed to failing rules
const SUGGESTIONS = {
  length8:  'Use at least 8 characters — longer is safer.',
  length12: 'Aim for 12+ characters for much stronger security.',
  upper:    'Add at least one uppercase letter (A–Z).',
  lower:    'Add at least one lowercase letter (a–z).',
  number:   'Include at least one number (0–9).',
  symbol:   'Add a symbol such as  ! @ # $ % & * _ - = +',
};

// Extra pattern-based deductions
const PENALTIES = [
  { test: pwd => /^(.)\1+$/.test(pwd),           msg: 'Avoid repeating the same character.' },
  { test: pwd => /^(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)/i.test(pwd), msg: 'Avoid simple sequential patterns (abc, 123…).' },
  { test: pwd => ['password','passw0rd','qwerty','111111','123456','letmein','iloveyou','admin','welcome','monkey'].includes(pwd.toLowerCase()), msg: 'This is a commonly used password — please choose something unique.' },
];


/* ─────────────────────────────────────────────
   2. CORE ANALYSIS ENGINE
───────────────────────────────────────────── */

/**
 * Run all rule checks against a password.
 * @param {string} pwd
 * @returns {{ checks: Object<string,boolean>, score: number, penalties: string[] }}
 */
function analyze(pwd) {
  const checks = {};
  let score = 0;

  for (const [key, rule] of Object.entries(RULES)) {
    const passed = rule.test(pwd);
    checks[key] = passed;
    if (passed) score += rule.points;
  }

  // Collect active penalty messages
  const penaltyMsgs = PENALTIES
    .filter(p => p.test(pwd))
    .map(p => p.msg);

  // Deduct up to 20 pts for penalties
  score = Math.max(0, score - penaltyMsgs.length * 10);

  return { checks, score: Math.min(100, score), penalties: penaltyMsgs };
}

/**
 * Map a numeric score to a level descriptor.
 * @param {number} score
 * @returns {Object}
 */
function getLevel(score) {
  return LEVELS.find(l => score >= l.min && score <= l.max) || LEVELS[0];
}

/**
 * Build the list of suggestions for rules that failed + any penalty tips.
 * @param {Object<string,boolean>} checks
 * @param {string[]} penalties
 * @returns {string[]}
 */
function getSuggestions(checks, penalties) {
  const tips = Object.entries(checks)
    .filter(([, passed]) => !passed)
    .map(([key]) => SUGGESTIONS[key]);
  return [...tips, ...penalties];
}


/* ─────────────────────────────────────────────
   3. ENTROPY & STATS
───────────────────────────────────────────── */

/**
 * Calculate the character pool size used in the password.
 * @param {string} pwd
 * @returns {number}
 */
function charsetSize(pwd) {
  return CHARSETS.reduce((total, c) => total + (c.pattern.test(pwd) ? c.size : 0), 0);
}

/**
 * Shannon-style entropy: log2(charsetSize ^ length).
 * @param {string} pwd
 * @returns {number}
 */
function entropy(pwd) {
  if (!pwd.length) return 0;
  const pool = charsetSize(pwd);
  return Math.round(pwd.length * Math.log2(pool));
}

/**
 * Human-readable crack-time estimate.
 * @param {number} bits
 * @returns {string}
 */
function crackTime(bits) {
  return (CRACK_THRESHOLDS.find(t => bits < t.bits) || CRACK_THRESHOLDS.at(-1)).label;
}


/* ─────────────────────────────────────────────
   4. DOM HELPERS
───────────────────────────────────────────── */

function $(id) { return document.getElementById(id); }

function showEl(el)  { el.hidden = false; }
function hideEl(el)  { el.hidden = true; }

/**
 * Update a DOM element's text content.
 */
function setText(id, text) {
  const el = $(id);
  if (el) el.textContent = text;
}


/* ─────────────────────────────────────────────
   5. UI UPDATERS
───────────────────────────────────────────── */

/**
 * Reset all UI to the empty/initial state.
 */
function resetUI() {
  // Bar
  const fill = $('barFill');
  fill.style.width = '0%';
  fill.className = 'bar-fill';

  // Label
  const lbl = $('strengthLabel');
  lbl.textContent = '—';
  lbl.className = 'strength-label';

  setText('scoreText', '');

  // Rules — remove pass class from all
  Object.keys(RULES).forEach(key => {
    $('r-' + key)?.classList.remove('pass');
  });

  // Suggestions — show empty state
  showEl($('suggEmpty'));
  hideEl($('suggTips'));
  hideEl($('suggSuccess'));

  // Stats
  setText('ecLength',  '0');
  setText('ecEntropy', '0');
  setText('ecCharset', '0');
  setText('ecCrack',   '—');
}

/**
 * Apply the full analysis result to every UI element.
 * @param {string} pwd
 */
function updateUI(pwd) {
  if (!pwd) { resetUI(); return; }

  const { checks, score, penalties } = analyze(pwd);
  const level   = getLevel(score);
  const tips    = getSuggestions(checks, penalties);
  const ent     = entropy(pwd);
  const pool    = charsetSize(pwd);
  const crack   = crackTime(ent);

  // ── Strength bar ──
  const fill = $('barFill');
  fill.style.width = level.barWidth + '%';
  fill.className   = 'bar-fill ' + level.key;

  // ── Label & score ──
  const lbl = $('strengthLabel');
  lbl.textContent = level.label;
  lbl.className   = 'strength-label ' + level.key;
  setText('scoreText', score + ' / 100');

  // ── ARIA for progress bar ──
  const track = $('barTrack');
  track?.setAttribute('aria-valuenow', score);

  // ── Rule checkmarks ──
  Object.entries(checks).forEach(([key, passed]) => {
    $('r-' + key)?.classList.toggle('pass', passed);
  });

  // ── Suggestions ──
  const suggEmpty   = $('suggEmpty');
  const suggTips    = $('suggTips');
  const suggSuccess = $('suggSuccess');
  const suggList    = $('suggList');

  if (tips.length === 0) {
    hideEl(suggEmpty);
    hideEl(suggTips);
    showEl(suggSuccess);
  } else {
    hideEl(suggEmpty);
    showEl(suggTips);
    hideEl(suggSuccess);
    // Rebuild list items
    suggList.innerHTML = tips
      .map(t => `<li>${escapeHTML(t)}</li>`)
      .join('');
  }

  // ── Stats panel ──
  setText('ecLength',  pwd.length);
  setText('ecCharset', pool);

  // Entropy cell includes a <small> tag so we set innerHTML safely
  const ecEl = $('ecEntropy');
  if (ecEl) ecEl.innerHTML = ent + ' <small>bits</small>';

  setText('ecCrack', crack);
}

/**
 * Minimal HTML escaper to safely insert user-derived strings.
 */
function escapeHTML(str) {
  return str.replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}


/* ─────────────────────────────────────────────
   6. SHOW / HIDE TOGGLE  (called from HTML)
───────────────────────────────────────────── */

/**
 * Toggle password visibility.
 * The onclick attribute in index.html calls this global function.
 */
function toggleShow() {
  const input   = $('pwd');
  const btn     = $('showBtn');
  const icon    = $('eyeIcon');
  const isHidden = input.type === 'password';

  input.type = isHidden ? 'text' : 'password';
  btn.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');

  // Swap SVG path between eye / eye-off
  icon.innerHTML = isHidden
    ? /* eye-off */
      `<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/>
       <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/>
       <line x1="1" y1="1" x2="23" y2="23"/>`
    : /* eye */
      `<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
       <circle cx="12" cy="12" r="3"/>`;
}


/* ─────────────────────────────────────────────
   7. EVENT WIRING
───────────────────────────────────────────── */

document.addEventListener('DOMContentLoaded', () => {
  const input = $('pwd');
  if (!input) return;

  // Debounce for performance — update 80 ms after the user stops typing
  let timer;
  input.addEventListener('input', () => {
    clearTimeout(timer);
    timer = setTimeout(() => updateUI(input.value), 80);
  });

  // Initial state
  resetUI();
});
