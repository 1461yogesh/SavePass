/**
 * SavePass — Hardened UI & Security Utilities
 */

export function escapeHtml(str = '') {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatDate(isoString) {
  if (!isoString) return '—';
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

export function formatUrlDisplay(url) {
  const safe = normalizeUrl(url);
  if (!safe) return '';
  try {
    return new URL(safe).hostname.replace(/^www\./, '');
  } catch {
    return '';
  }
}

/**
 * Strictly allows only http: and https: URLs. Blocks javascript:, data:, vbscript:, file:, etc.
 */
export function normalizeUrl(url) {
  if (!url || typeof url !== 'string') return '';
  const trimmed = url.trim();
  if (!trimmed) return '';

  // Reject explicit dangerous schemes before prefixing
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !/^https?:\/\//i.test(trimmed)) {
    return '';
  }

  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return '';
    }
    return parsed.href;
  } catch {
    return '';
  }
}

/**
 * Safe button loading toggle using textContent (no raw innerHTML restoration).
 */
export function setButtonLoading(button, isLoading, loadingText = 'Working...') {
  if (!button) return;
  if (isLoading) {
    if (!button.dataset.originalLabel) {
      button.dataset.originalLabel = button.textContent || '';
    }
    button.disabled = true;
    button.classList.add('loading');
    button.textContent = '';
    const spinner = document.createElement('span');
    spinner.className = 'spinner';
    spinner.setAttribute('aria-hidden', 'true');
    const label = document.createElement('span');
    label.textContent = loadingText;
    button.append(spinner, label);
  } else {
    button.disabled = false;
    button.classList.remove('loading');
    if (button.dataset.originalLabel !== undefined) {
      button.textContent = button.dataset.originalLabel;
      delete button.dataset.originalLabel;
    }
  }
}

// ─── TOAST NOTIFICATIONS ──────────────────────────────────────────────────────

let toastContainer = null;

export function showToast(message, type = 'info', durationMs = 3500) {
  if (!toastContainer) {
    toastContainer = document.createElement('div');
    toastContainer.className = 'toast-container';
    document.body.appendChild(toastContainer);
  }

  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  toast.textContent = String(message);
  toastContainer.appendChild(toast);

  requestAnimationFrame(() => toast.classList.add('show'));

  setTimeout(() => {
    toast.classList.remove('show');
    setTimeout(() => toast.remove(), 250);
  }, durationMs);
}

// ─── CLIPBOARD WITH AUTO-CLEAR ────────────────────────────────────────────────

let clipboardTimer = null;

export async function copySensitive(text, label = 'Value', clearDelayMs = 15_000) {
  if (!text) return false;
  try {
    await navigator.clipboard.writeText(text);
    const secs = Math.round(clearDelayMs / 1000);
    showToast(
      clearDelayMs > 0 ? `${label} copied (clears in ${secs}s)` : `${label} copied`,
      'success'
    );

    if (clipboardTimer) clearTimeout(clipboardTimer);
    if (clearDelayMs > 0) {
      clipboardTimer = setTimeout(async () => {
        try {
          const current = await navigator.clipboard.readText();
          if (current === text) {
            await navigator.clipboard.writeText('');
          }
        } catch {
          // Clipboard read permission may be denied when tab is unfocused
        }
      }, clearDelayMs);
    }
    return true;
  } catch {
    showToast('Unable to access clipboard', 'error');
    return false;
  }
}

// ─── INACTIVITY AUTO-LOCK ─────────────────────────────────────────────────────

export function createAutoLockController(onLock, timeoutMs = 5 * 60 * 1000) {
  let timer = null;
  let currentTimeout = timeoutMs;
  let active = false;

  const reset = () => {
    if (!active) return;
    if (timer) clearTimeout(timer);
    if (currentTimeout > 0) {
      timer = setTimeout(() => {
        stop();
        onLock();
      }, currentTimeout);
    }
  };

  const events = ['mousedown', 'keydown', 'scroll', 'touchstart', 'mousemove'];

  function start(ms = currentTimeout) {
    currentTimeout = ms;
    if (!active) {
      active = true;
      events.forEach((ev) => document.addEventListener(ev, reset, { passive: true }));
    }
    reset();
  }

  function stop() {
    active = false;
    if (timer) clearTimeout(timer);
    timer = null;
    events.forEach((ev) => document.removeEventListener(ev, reset));
  }

  return { start, stop, reset };
}

// ─── PROGRESSIVE FAILED-ATTEMPT COOLDOWN ──────────────────────────────────────

export function createRateLimiter(freeAttempts = 3) {
  let failures = 0;
  let lockedUntil = 0;

  return {
    remainingMs() {
      return Math.max(0, lockedUntil - Date.now());
    },
    recordFailure() {
      failures += 1;
      if (failures >= freeAttempts) {
        const exponent = Math.min(failures - freeAttempts, 4); // 5s, 10s, 20s, 40s, 80s
        const waitMs = 5000 * Math.pow(2, exponent);
        lockedUntil = Date.now() + waitMs;
        return waitMs;
      }
      return 0;
    },
    reset() {
      failures = 0;
      lockedUntil = 0;
    },
  };
}

/**
 * Safely read a numeric millisecond preference from localStorage (supports 0 = Disabled).
 */
export function readAllowedNumber(key, allowedValues, fallback) {
  const raw = localStorage.getItem(key);
  if (raw === null) return fallback;
  const num = Number(raw);
  return allowedValues.includes(num) ? num : fallback;
}
