/**
 * SavePass v4.0 — Unified Vault Shell Controller
 * Includes: Key Wrapping, Emergency Kit, Security Questions, TOTP 2FA, Biometrics (WebAuthn PRF),
 * Vault Health Score, Encrypted Offline Read-Only Mode, PWA, Ctrl+K Command Palette,
 * Ctrl+L Instant Lock, Themes (Dark/Light/Cyber), and Duress Decoy Vault Mode.
 */
import { supabaseConfigured } from './supabase.js';
import { SECURITY_CONFIG, APP_VERSION } from './config.js';
import {
  requireAuth,
  getOrCreateProfile,
  saveVaultSetup,
  updateProfileFields,
  resetUserVault,
  signOutUser,
} from './auth.js';
import {
  generateRawVaultKey,
  importVaultKeyNonExtractable,
  wrapVaultKeyWithSecret,
  unwrapVaultKeyWithSecret,
  wipeBytes,
  generateRecoveryKey,
  normalizeRecoveryKey,
  normalizeSecurityAnswers,
  setMasterKey,
  clearMasterKey,
  isVaultUnlocked,
  createVaultVerifier,
  verifyVaultKey,
  analyzePasswordStrength,
  generatePassword,
  encryptVaultExport,
  decryptVaultExport,
  sha1Hex,
} from './encryption.js';
import {
  CATEGORIES,
  getCategoryMeta,
  getCredentials,
  loadEncryptedOfflineCache,
  clearEncryptedOfflineCache,
  createCredential,
  updateCredential,
  toggleFavorite,
  deleteCredential,
  decryptCredential,
  filterCredentials,
  computeVaultHealth,
  checkPasswordBreach,
  buildPortableExportData,
  importPortableCredentials,
  logActivity,
} from './vault.js';
import { generateTOTP } from './totp.js';
import {
  isBiometricSupported,
  hasLocalBiometric,
  enableBiometricUnlock,
  unlockWithBiometric,
  removeLocalBiometric,
} from './biometrics.js';
import {
  escapeHtml,
  formatDate,
  formatUrlDisplay,
  normalizeUrl,
  setButtonLoading,
  showToast,
  copySensitive,
  createAutoLockController,
  createRateLimiter,
  readAllowedNumber,
} from './utils.js';

// ─── STATE ────────────────────────────────────────────────────────────────────

const state = {
  user: null,
  profile: null,
  credentials: [],
  activeCategory: 'All',
  searchQuery: '',
  activeView: 'vault', // 'vault' | 'health' | 'settings'
  selectedCred: null,
  editingCredId: null,
  pendingRecoveryKey: null,
  detailRequestId: 0,
  totpInterval: null,
  currentTotpCode: '',
  offlineMode: false,
  duressMode: false,
  deferredInstallPrompt: null,
  theme: localStorage.getItem('savepass_theme') || 'dark',
  autoLockMs: readAllowedNumber('savepass_autolock_ms', [60000, 300000, 900000, 1800000], SECURITY_CONFIG.defaultAutoLockMs),
  clipboardClearMs: readAllowedNumber('savepass_clipboard_ms', [0, 10000, 15000, 30000], SECURITY_CONFIG.defaultClipboardClearMs),
};

const autoLock = createAutoLockController(() => lockVault(true), state.autoLockMs);
const unlockLimiter = createRateLimiter(3);
const recoveryLimiter = createRateLimiter(3);
const $ = (id) => document.getElementById(id);

// ─── THEME & PWA ──────────────────────────────────────────────────────────────

function applyTheme(theme) {
  const valid = ['dark', 'light', 'cyber'].includes(theme) ? theme : 'dark';
  state.theme = valid;
  document.documentElement.setAttribute('data-theme', valid);
  localStorage.setItem('savepass_theme', valid);
  document.querySelectorAll('[data-theme-choice]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.themeChoice === valid);
  });
}

function registerPwa() {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('../sw.js').catch(() => {});
  }
  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    state.deferredInstallPrompt = e;
    $('pwa-install-btn')?.classList.remove('hidden');
  });
}

// ─── BOOTSTRAP ────────────────────────────────────────────────────────────────

applyTheme(state.theme);
registerPwa();

async function init() {
  if (!supabaseConfigured) {
    $('config-warning')?.classList.remove('hidden');
    document.body.classList.remove('auth-pending');
    return;
  }

  const session = await requireAuth();
  if (!session) return;

  state.user = session.user;

  try {
    state.profile = await getOrCreateProfile(state.user);
  } catch (err) {
    showToast('Failed to load profile: ' + err.message, 'error');
    return;
  }

  bindGlobalEvents();
  renderUserMetadata();
  initSettingsControls();
  await refreshBiometricUI();

  const hasVault = Boolean(
    state.profile?.has_vault &&
    state.profile?.vault_salt &&
    state.profile?.wrapped_key_passphrase &&
    state.profile?.vault_verifier
  );

  showGate(hasVault ? 'unlock' : 'setup');
}

// ─── BIOMETRICS UI ────────────────────────────────────────────────────────────

async function refreshBiometricUI() {
  const supported = await isBiometricSupported();
  const enrolled = hasLocalBiometric(state.user?.id);

  $('bio-unlock-btn')?.classList.toggle('hidden', !(supported && enrolled));
  $('bio-disable-btn')?.classList.toggle('hidden', !enrolled);

  const statusEl = $('bio-status-text');
  if (!statusEl) return;
  if (!supported) {
    statusEl.textContent = 'Biometric authenticator is not available on this browser/device.';
    $('bio-enable-btn').disabled = true;
  } else if (enrolled) {
    statusEl.textContent = 'Biometric quick-unlock is active on this device ✓';
  } else {
    statusEl.textContent = 'Uses hardware-bound WebAuthn PRF (Fingerprint / Face ID / Windows Hello) on this device only.';
  }
}

// ─── DURESS MODE HELPER (DEVICE-LOCAL HASH) ───────────────────────────────────

async function hashDuress(userId, pass) {
  return sha1Hex(`SAVEPASS_DURESS_V1::${userId}::${pass}`);
}

// ─── VIEW & GATE SWITCHING ────────────────────────────────────────────────────

function showGate(mode) {
  autoLock.stop();
  stopTotpTimer();
  $('vault-shell').classList.add('hidden');
  $('gate-shell').classList.remove('hidden');

  ['setup-view', 'kit-view', 'unlock-view', 'recovery-view'].forEach((id) => {
    $(id).classList.toggle('hidden', id !== `${mode}-view`);
  });

  if (mode === 'setup') {
    $('setup-passphrase')?.focus();
  } else if (mode === 'unlock') {
    const hintEl = $('unlock-hint-box');
    if (state.profile?.master_passphrase_hint) {
      hintEl.textContent = `Hint: ${state.profile.master_passphrase_hint}`;
      hintEl.classList.remove('hidden');
    } else {
      hintEl.classList.add('hidden');
    }
    $('unlock-passphrase').value = '';
    clearInlineError($('unlock-error'));
    refreshBiometricUI();
    $('unlock-passphrase')?.focus();
  } else if (mode === 'recovery') {
    clearInlineError($('recovery-error'));
    renderRecoverySecurityQuestions();
    switchRecoveryTab('key');
  } else if (mode === 'kit') {
    $('kit-key-display').textContent = state.pendingRecoveryKey || '';
    $('kit-confirm-check').checked = false;
    $('kit-continue-btn').disabled = true;
  }
}

function switchRecoveryTab(tab) {
  document.querySelectorAll('[data-rec-tab]').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.recTab === tab);
  });
  $('rec-key-form').classList.toggle('hidden', tab !== 'key');
  $('rec-sq-form').classList.toggle('hidden', tab !== 'questions');
  $('rec-reset-form').classList.toggle('hidden', tab !== 'reset');
  clearInlineError($('recovery-error'));
}

async function enterVaultShell({ duress = false } = {}) {
  state.duressMode = duress;
  state.pendingRecoveryKey = null;
  $('gate-shell').classList.add('hidden');
  $('vault-shell').classList.remove('hidden');
  renderUserMetadata();
  switchMainView('vault');
  autoLock.start(state.autoLockMs);

  if (duress) {
    state.credentials = [];
    state.offlineMode = false;
    $('offline-banner').classList.add('hidden');
    renderCategorySidebar();
    renderStats();
    renderCredentialsList();
    return;
  }

  await loadAndRenderCredentials();
}

function switchMainView(view) {
  state.activeView = view;
  $('view-vault').classList.toggle('hidden', view !== 'vault');
  $('view-health').classList.toggle('hidden', view !== 'health');
  $('view-settings').classList.toggle('hidden', view !== 'settings');
  $('nav-vault-btn').classList.toggle('active', view === 'vault');
  $('nav-health-btn').classList.toggle('active', view === 'health');
  $('nav-settings-btn').classList.toggle('active', view === 'settings');
  if (view !== 'vault') closeDetailDrawer();
  if (view === 'health') runVaultHealthScan();
}

function lockVault(dueToInactivity = false) {
  clearMasterKey();
  stopTotpTimer();
  closeCommandPalette();
  closeDetailDrawer();
  closeCredentialModal();
  state.credentials = [];
  state.selectedCred = null;
  state.editingCredId = null;
  state.pendingRecoveryKey = null;
  state.duressMode = false;
  $('credentials-list').innerHTML = '';
  showGate('unlock');
  showToast(dueToInactivity ? 'Vault auto-locked after inactivity' : 'Vault locked', 'info');
}

// ─── USER METADATA ────────────────────────────────────────────────────────────

function renderUserMetadata() {
  const email = state.user?.email || '';
  document.querySelectorAll('[data-user-email]').forEach((el) => {
    el.textContent = email;
  });
  if ($('settings-created')) $('settings-created').textContent = formatDate(state.user?.created_at);
  if ($('settings-version')) $('settings-version').textContent = `v${APP_VERSION}`;
  if ($('settings-has-recovery')) {
    $('settings-has-recovery').textContent = state.profile?.wrapped_key_recovery ? 'Enabled ✓' : 'Not set';
  }
  if ($('settings-has-sq')) {
    const count = Array.isArray(state.profile?.security_questions) ? state.profile.security_questions.length : 0;
    $('settings-has-sq').textContent = count > 0 ? `Enabled (${count} questions) ✓` : 'Not set';
  }
}

// ─── EMERGENCY KIT DOWNLOAD ───────────────────────────────────────────────────

function downloadEmergencyKit(recoveryKey) {
  const content = [
    '========================================',
    '   SAVEPASS — EMERGENCY RECOVERY KIT',
    '========================================',
    '',
    `Account Email : ${state.user?.email || 'N/A'}`,
    `Generated On  : ${new Date().toISOString()}`,
    '',
    'RECOVERY KEY (Keep offline & private):',
    `  ${recoveryKey}`,
    '',
    'HOW TO USE:',
    '1. Sign in to SavePass.',
    '2. On the Unlock Vault screen, click "Forgot Master Passphrase?".',
    '3. Select "Recovery Key", paste the key above, and set a new passphrase.',
    '========================================',
  ].join('\n');

  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `SavePass-Emergency-Kit-${new Date().toISOString().slice(0, 10)}.txt`;
  a.click();
  URL.revokeObjectURL(url);
}

// ─── SECURITY QUESTIONS RENDERING ─────────────────────────────────────────────

function renderRecoverySecurityQuestions() {
  const questions = Array.isArray(state.profile?.security_questions)
    ? state.profile.security_questions
    : [];
  const emptyEl = $('rec-sq-empty');
  const fieldsEl = $('rec-sq-fields');
  const wrapEl = $('rec-sq-newpass-wrap');

  if (questions.length === 0 || !state.profile?.wrapped_key_security) {
    emptyEl.classList.remove('hidden');
    fieldsEl.innerHTML = '';
    wrapEl.classList.add('hidden');
    return;
  }

  emptyEl.classList.add('hidden');
  wrapEl.classList.remove('hidden');
  fieldsEl.innerHTML = questions
    .map(
      (item, idx) => `
      <div class="form-group">
        <label for="rec-sq-ans-${idx}">${escapeHtml(item.question)}</label>
        <input type="text" id="rec-sq-ans-${idx}" data-sq-answer placeholder="Your answer" required autocomplete="off" />
      </div>`
    )
    .join('');
}

// ─── GATE & RECOVERY HANDLERS ─────────────────────────────────────────────────

function bindGateEvents() {
  $('setup-passphrase')?.addEventListener('input', (e) => {
    updateStrengthMeter(e.target.value, 'setup-strength-bar', 'setup-strength-label');
  });

  $('setup-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const pass = $('setup-passphrase').value;
    const confirm = $('setup-confirm').value;
    const hint = $('setup-hint').value;
    const errBox = $('setup-error');

    if (pass.length < 12) return showInlineError(errBox, 'Master passphrase must be at least 12 characters.');
    if (pass !== confirm) return showInlineError(errBox, 'Passphrases do not match.');

    const sqPairs = [1, 2, 3]
      .map((n) => ({
        question: $(`setup-q${n}`).value.trim(),
        answer: $(`setup-a${n}`).value.trim(),
      }))
      .filter((p) => p.question || p.answer);

    if (sqPairs.length > 0) {
      if (sqPairs.some((p) => !p.question || !p.answer)) {
        return showInlineError(errBox, 'Each selected security question needs both a question and an answer.');
      }
      if (sqPairs.length < 2) {
        return showInlineError(errBox, 'Please fill at least 2 security questions (or leave all blank).');
      }
    }

    clearInlineError(errBox);
    const btn = $('setup-submit-btn');
    setButtonLoading(btn, true, 'Generating Keys...');
    const rawVaultKey = generateRawVaultKey();

    try {
      const recoveryKey = generateRecoveryKey();
      const passWrap = await wrapVaultKeyWithSecret(rawVaultKey, pass);
      const recWrap = await wrapVaultKeyWithSecret(rawVaultKey, normalizeRecoveryKey(recoveryKey));

      let securityQuestions = null;
      let securitySalt = null;
      let wrappedKeySecurity = null;

      if (sqPairs.length >= 2) {
        const sqWrap = await wrapVaultKeyWithSecret(
          rawVaultKey,
          normalizeSecurityAnswers(sqPairs.map((p) => p.answer))
        );
        securityQuestions = sqPairs.map((p) => ({ question: p.question }));
        securitySalt = sqWrap.saltB64;
        wrappedKeySecurity = sqWrap.wrappedB64;
      }

      const vaultCryptoKey = await importVaultKeyNonExtractable(rawVaultKey);
      const vaultVerifier = await createVaultVerifier(vaultCryptoKey, state.user.id);

      state.profile = await saveVaultSetup(state.user.id, {
        vaultSalt: passWrap.saltB64,
        wrappedKeyPassphrase: passWrap.wrappedB64,
        recoverySalt: recWrap.saltB64,
        wrappedKeyRecovery: recWrap.wrappedB64,
        securityQuestions,
        securitySalt,
        wrappedKeySecurity,
        vaultVerifier,
        hint,
      });

      setMasterKey(vaultCryptoKey);
      state.pendingRecoveryKey = recoveryKey;
      logActivity(state.user.id, 'vault_setup');
      showGate('kit');
    } catch (err) {
      showInlineError(errBox, err.message || 'Could not initialize vault.');
    } finally {
      wipeBytes(rawVaultKey);
      setButtonLoading(btn, false);
    }
  });

  // Emergency Kit
  $('kit-copy-btn')?.addEventListener('click', () => {
    if (state.pendingRecoveryKey) copySensitive(state.pendingRecoveryKey, 'Recovery Key', 0);
  });
  $('kit-download-btn')?.addEventListener('click', () => {
    if (state.pendingRecoveryKey) {
      downloadEmergencyKit(state.pendingRecoveryKey);
      showToast('Emergency Kit downloaded', 'success');
    }
  });
  $('kit-confirm-check')?.addEventListener('change', (e) => {
    $('kit-continue-btn').disabled = !e.target.checked;
  });
  $('kit-continue-btn')?.addEventListener('click', async () => {
    await enterVaultShell();
    showToast('Vault ready!', 'success');
  });

  // Unlock Vault (supports Master Passphrase AND Duress decoy passphrase)
  $('unlock-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const pass = $('unlock-passphrase').value;
    const errBox = $('unlock-error');
    const waitMs = unlockLimiter.remainingMs();
    if (waitMs > 0) return showInlineError(errBox, `Too many failed attempts. Wait ${Math.ceil(waitMs / 1000)}s.`);
    if (!pass) return showInlineError(errBox, 'Enter your master passphrase.');
    clearInlineError(errBox);

    // Check Duress Passphrase silently
    const storedDuress = localStorage.getItem(`savepass_duress_${state.user.id}`);
    if (storedDuress) {
      const candidateHash = await hashDuress(state.user.id, pass);
      if (candidateHash === storedDuress) {
        unlockLimiter.reset();
        await enterVaultShell({ duress: true });
        showToast('Vault unlocked', 'success');
        return;
      }
    }

    const btn = $('unlock-submit-btn');
    setButtonLoading(btn, true, 'Unlocking...');
    let rawVaultKey = null;

    try {
      rawVaultKey = await unwrapVaultKeyWithSecret(
        state.profile.wrapped_key_passphrase,
        state.profile.vault_salt,
        pass
      );
      const vaultCryptoKey = await importVaultKeyNonExtractable(rawVaultKey);
      const valid = await verifyVaultKey(vaultCryptoKey, state.profile.vault_verifier, state.user.id);
      if (!valid) throw new Error('Invalid passphrase');

      unlockLimiter.reset();
      setMasterKey(vaultCryptoKey);
      logActivity(state.user.id, 'vault_unlock');
      showToast('Vault unlocked', 'success');
      await enterVaultShell();
    } catch {
      clearMasterKey();
      const coolMs = unlockLimiter.recordFailure();
      const suffix = coolMs > 0 ? ` Cooldown: ${Math.ceil(coolMs / 1000)}s.` : '';
      showInlineError(errBox, `Incorrect master passphrase.${suffix}`);
    } finally {
      wipeBytes(rawVaultKey);
      setButtonLoading(btn, false);
    }
  });

  // Biometric Quick Unlock
  $('bio-unlock-btn')?.addEventListener('click', async () => {
    const btn = $('bio-unlock-btn');
    setButtonLoading(btn, true, 'Verifying Biometrics...');
    let rawVaultKey = null;
    try {
      rawVaultKey = await unlockWithBiometric(state.user.id);
      const vaultCryptoKey = await importVaultKeyNonExtractable(rawVaultKey);
      const valid = await verifyVaultKey(vaultCryptoKey, state.profile.vault_verifier, state.user.id);
      if (!valid) throw new Error('Vault key mismatch.');
      setMasterKey(vaultCryptoKey);
      showToast('Unlocked with biometrics', 'success');
      await enterVaultShell();
    } catch (err) {
      showInlineError($('unlock-error'), err.message || 'Biometric unlock failed.');
    } finally {
      wipeBytes(rawVaultKey);
      setButtonLoading(btn, false);
    }
  });

  // Recovery Navigation
  $('open-recovery-btn')?.addEventListener('click', () => showGate('recovery'));
  $('back-to-unlock-btn')?.addEventListener('click', () => showGate('unlock'));
  document.querySelectorAll('[data-rec-tab]').forEach((btn) => {
    btn.addEventListener('click', () => switchRecoveryTab(btn.dataset.recTab));
  });

  // Recover via Recovery Key
  $('rec-key-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const errBox = $('recovery-error');
    const recWait = recoveryLimiter.remainingMs();
    if (recWait > 0) return showInlineError(errBox, `Too many failed attempts. Wait ${Math.ceil(recWait / 1000)}s.`);
    const recKey = normalizeRecoveryKey($('rec-key-input').value);
    const newPass = $('rec-key-newpass').value;
    const confirm = $('rec-key-confirmpass').value;
    const hint = $('rec-key-hint').value;

    if (!recKey) return showInlineError(errBox, 'Enter your Recovery Key.');
    if (newPass.length < 12) return showInlineError(errBox, 'New passphrase must be at least 12 characters.');
    if (newPass !== confirm) return showInlineError(errBox, 'New passphrases do not match.');
    clearInlineError(errBox);

    const btn = $('rec-key-submit-btn');
    setButtonLoading(btn, true, 'Recovering...');
    let rawVaultKey = null;

    try {
      rawVaultKey = await unwrapVaultKeyWithSecret(
        state.profile.wrapped_key_recovery,
        state.profile.recovery_salt,
        recKey
      );
      const vaultCryptoKey = await importVaultKeyNonExtractable(rawVaultKey);
      const valid = await verifyVaultKey(vaultCryptoKey, state.profile.vault_verifier, state.user.id);
      if (!valid) throw new Error('Invalid recovery key');

      const newPassWrap = await wrapVaultKeyWithSecret(rawVaultKey, newPass);
      state.profile = await updateProfileFields(state.user.id, {
        vault_salt: newPassWrap.saltB64,
        wrapped_key_passphrase: newPassWrap.wrappedB64,
        master_passphrase_hint: hint.trim() || state.profile.master_passphrase_hint,
      });

      recoveryLimiter.reset();
      setMasterKey(vaultCryptoKey);
      $('rec-key-form').reset();
      logActivity(state.user.id, 'vault_recovered_via_key');
      showToast('Vault recovered! New passphrase set.', 'success');
      await enterVaultShell();
    } catch {
      clearMasterKey();
      const coolMs = recoveryLimiter.recordFailure();
      showInlineError(errBox, `Invalid Recovery Key.${coolMs > 0 ? ` Cooldown: ${Math.ceil(coolMs / 1000)}s.` : ''}`);
    } finally {
      wipeBytes(rawVaultKey);
      setButtonLoading(btn, false);
    }
  });

  // Recover via Security Questions
  $('rec-sq-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const errBox = $('recovery-error');
    const sqWait = recoveryLimiter.remainingMs();
    if (sqWait > 0) return showInlineError(errBox, `Too many failed attempts. Wait ${Math.ceil(sqWait / 1000)}s.`);
    const answers = Array.from(document.querySelectorAll('[data-sq-answer]')).map((el) => el.value);
    const newPass = $('rec-sq-newpass').value;
    const confirm = $('rec-sq-confirmpass').value;
    const hint = $('rec-sq-hint').value;

    if (answers.some((a) => !a.trim())) return showInlineError(errBox, 'Answer all security questions.');
    if (newPass.length < 12) return showInlineError(errBox, 'New passphrase must be at least 12 characters.');
    if (newPass !== confirm) return showInlineError(errBox, 'New passphrases do not match.');
    clearInlineError(errBox);

    const btn = $('rec-sq-submit-btn');
    setButtonLoading(btn, true, 'Verifying...');
    let rawVaultKey = null;

    try {
      rawVaultKey = await unwrapVaultKeyWithSecret(
        state.profile.wrapped_key_security,
        state.profile.security_salt,
        normalizeSecurityAnswers(answers)
      );
      const vaultCryptoKey = await importVaultKeyNonExtractable(rawVaultKey);
      const valid = await verifyVaultKey(vaultCryptoKey, state.profile.vault_verifier, state.user.id);
      if (!valid) throw new Error('Wrong answers');

      const newPassWrap = await wrapVaultKeyWithSecret(rawVaultKey, newPass);
      state.profile = await updateProfileFields(state.user.id, {
        vault_salt: newPassWrap.saltB64,
        wrapped_key_passphrase: newPassWrap.wrappedB64,
        master_passphrase_hint: hint.trim() || state.profile.master_passphrase_hint,
      });

      recoveryLimiter.reset();
      setMasterKey(vaultCryptoKey);
      $('rec-sq-form').reset();
      logActivity(state.user.id, 'vault_recovered_via_sq');
      showToast('Vault recovered! New passphrase set.', 'success');
      await enterVaultShell();
    } catch {
      clearMasterKey();
      const coolMs = recoveryLimiter.recordFailure();
      showInlineError(errBox, `One or more answers did not match.${coolMs > 0 ? ` Cooldown: ${Math.ceil(coolMs / 1000)}s.` : ''}`);
    } finally {
      wipeBytes(rawVaultKey);
      setButtonLoading(btn, false);
    }
  });

  // Reset Vault from Recovery Screen
  $('rec-reset-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if ($('rec-reset-confirm').value.trim() !== 'RESET') {
      return showInlineError($('recovery-error'), 'Type RESET in capital letters to confirm.');
    }
    await handleVaultReset($('rec-reset-submit-btn'), $('rec-reset-form'));
  });

  document.querySelectorAll('[data-signout]').forEach((btn) => {
    btn.addEventListener('click', () => signOutUser());
  });
}

async function handleVaultReset(button, formEl) {
  setButtonLoading(button, true, 'Resetting Vault...');
  try {
    state.profile = await resetUserVault(state.user.id);
    removeLocalBiometric(state.user.id);
    clearEncryptedOfflineCache(state.user.id);
    localStorage.removeItem(`savepass_duress_${state.user.id}`);
    clearMasterKey();
    state.credentials = [];
    state.selectedCred = null;
    formEl?.reset();
    showGate('setup');
    showToast('Vault wiped. Create a new master passphrase to start fresh.', 'info');
  } catch (err) {
    showToast('Reset failed: ' + err.message, 'error');
  } finally {
    setButtonLoading(button, false);
  }
}

// ─── VAULT DATA (WITH OFFLINE ENCRYPTED FALLBACK) ─────────────────────────────

async function loadAndRenderCredentials() {
  if (!isVaultUnlocked() || state.duressMode) return;
  try {
    state.credentials = await getCredentials(state.user.id);
    state.offlineMode = false;
    $('offline-banner').classList.add('hidden');
  } catch (err) {
    const cached = loadEncryptedOfflineCache(state.user.id);
    if (cached?.rows) {
      state.credentials = cached.rows;
      state.offlineMode = true;
      $('offline-banner').classList.remove('hidden');
      showToast('Loaded encrypted offline cache (read-only)', 'info');
    } else {
      showToast('Failed to load credentials: ' + err.message, 'error');
    }
  }
  renderCategorySidebar();
  renderStats();
  renderCredentialsList();
}

function renderStats() {
  $('stat-total').textContent = state.credentials.length;
  $('stat-favorites').textContent = state.credentials.filter((c) => c.favorite).length;
  $('stat-2fa').textContent = state.credentials.filter((c) => Boolean(c.encrypted_totp_secret)).length;
}

function renderCategorySidebar() {
  const container = $('category-nav');
  if (!container) return;

  const counts = {
    All: state.credentials.length,
    Favorites: state.credentials.filter((c) => c.favorite).length,
  };
  for (const c of state.credentials) {
    counts[c.category] = (counts[c.category] || 0) + 1;
  }

  const items = [
    { id: 'All', icon: '🔐', label: 'All Items' },
    { id: 'Favorites', icon: '⭐', label: 'Favorites' },
    ...CATEGORIES,
  ];

  container.innerHTML = items
    .map(
      (cat) => `
      <button type="button" class="cat-btn ${state.activeCategory === cat.id ? 'active' : ''}" data-category="${escapeHtml(cat.id)}">
        <span><span class="cat-icon">${cat.icon}</span>${escapeHtml(cat.label)}</span>
        <span class="cat-count">${counts[cat.id] || 0}</span>
      </button>`
    )
    .join('');

  container.querySelectorAll('.cat-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activeCategory = btn.dataset.category;
      switchMainView('vault');
      renderCategorySidebar();
      renderCredentialsList();
    });
  });
}

function renderCredentialsList() {
  const listEl = $('credentials-list');
  const filtered = filterCredentials(state.credentials, {
    category: state.activeCategory,
    query: state.searchQuery,
  });

  if (filtered.length === 0) {
    listEl.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">🛡️</div>
        <h3>${state.searchQuery ? 'No matching credentials' : 'Your vault is empty'}</h3>
        <p>${state.searchQuery ? 'Try another search term or switch categories.' : 'Add your first login, Wi-Fi key, 2FA secret, or secure note.'}</p>
        ${state.searchQuery ? '' : '<button type="button" class="btn btn-primary" id="empty-add-btn">+ Add Credential</button>'}
      </div>`;
    $('empty-add-btn')?.addEventListener('click', () => openCredentialModal());
    return;
  }

  listEl.innerHTML = filtered
    .map((cred) => {
      const cat = getCategoryMeta(cred.category);
      const host = formatUrlDisplay(cred.url);
      const badge2fa = cred.encrypted_totp_secret ? '<span class="badge">2FA</span>' : '';
      return `
      <article class="cred-card ${state.selectedCred?.id === cred.id ? 'selected' : ''}" data-id="${escapeHtml(cred.id)}">
        <div class="cred-card-main">
          <div class="cred-avatar">${cat.icon}</div>
          <div class="cred-info">
            <div class="cred-title-row">
              <h4 class="cred-title">${escapeHtml(cred.title)}</h4>
              <span class="badge">${escapeHtml(cat.label)}</span>
              ${badge2fa}
            </div>
            <p class="cred-sub">${escapeHtml(cred.username || host || 'No username')}</p>
          </div>
        </div>
        <div class="cred-actions">
          <button type="button" class="icon-btn ${cred.favorite ? 'fav-active' : ''}" data-action="fav" title="Toggle Favorite">${cred.favorite ? '★' : '☆'}</button>
          <button type="button" class="icon-btn" data-action="copy" title="Copy Password">📋</button>
        </div>
      </article>`;
    })
    .join('');

  listEl.querySelectorAll('.cred-card').forEach((card) => {
    const id = card.dataset.id;
    const cred = state.credentials.find((c) => c.id === id);
    if (!cred) return;

    card.addEventListener('click', (e) => {
      if (e.target.closest('[data-action]')) return;
      openDetailDrawer(cred);
    });

    card.querySelector('[data-action="fav"]')?.addEventListener('click', async (e) => {
      e.stopPropagation();
      if (state.offlineMode) return showToast('Offline mode is read-only', 'info');
      try {
        const updated = await toggleFavorite(cred.id, state.user.id, !cred.favorite);
        const idx = state.credentials.findIndex((c) => c.id === cred.id);
        if (idx !== -1) state.credentials[idx] = updated;
        renderCategorySidebar();
        renderStats();
        renderCredentialsList();
      } catch (err) {
        showToast('Could not update favorite: ' + err.message, 'error');
      }
    });

    card.querySelector('[data-action="copy"]')?.addEventListener('click', async (e) => {
      e.stopPropagation();
      const dec = await decryptCredential(cred);
      if (dec.decrypt_error || !dec.password) return showToast('No password stored', 'info');
      await copySensitive(dec.password, 'Password', state.clipboardClearMs);
    });
  });
}

// ─── DETAIL DRAWER + LIVE TOTP 2FA ────────────────────────────────────────────

function stopTotpTimer() {
  if (state.totpInterval) {
    clearInterval(state.totpInterval);
    state.totpInterval = null;
  }
  state.currentTotpCode = '';
}

async function startTotpDisplay(secret) {
  stopTotpTimer();
  const wrap = $('detail-totp-wrap');
  if (!secret) {
    wrap.classList.add('hidden');
    return;
  }
  wrap.classList.remove('hidden');

  const tick = async () => {
    try {
      const { code, remaining, period } = await generateTOTP(secret);
      state.currentTotpCode = code;
      $('detail-totp-code').textContent = `${code.slice(0, 3)} ${code.slice(3)}`;
      $('detail-totp-timer').textContent = `${remaining}s`;
      $('detail-totp-bar').style.width = `${(remaining / period) * 100}%`;
    } catch {
      $('detail-totp-code').textContent = 'INVALID';
      $('detail-totp-timer').textContent = '';
      stopTotpTimer();
    }
  };

  await tick();
  state.totpInterval = setInterval(tick, 1000);
}

async function openDetailDrawer(cred) {
  const reqId = ++state.detailRequestId;
  const dec = await decryptCredential(cred);
  if (reqId !== state.detailRequestId) return;

  state.selectedCred = dec;
  renderCredentialsList();
  if (dec.decrypt_error) {
    showToast('Could not decrypt one or more fields.', 'error');
  }

  const cat = getCategoryMeta(dec.category);
  $('detail-title').textContent = dec.title;
  $('detail-category').textContent = `${cat.icon} ${cat.label}`;
  $('detail-username').textContent = dec.username || '—';

  const safeHref = normalizeUrl(dec.url);
  const urlEl = $('detail-url');
  if (safeHref) {
    urlEl.href = safeHref;
    urlEl.textContent = formatUrlDisplay(safeHref);
    urlEl.classList.remove('hidden');
    $('detail-url-empty').classList.add('hidden');
  } else {
    urlEl.classList.add('hidden');
    $('detail-url-empty').classList.remove('hidden');
  }

  const passInput = $('detail-password');
  passInput.value = dec.password || '';
  passInput.type = 'password';
  $('detail-toggle-pass').textContent = 'Show';

  await startTotpDisplay(dec.totp_secret);

  $('detail-notes').textContent = dec.decrypted_notes || 'No notes';
  $('detail-updated').textContent = `Updated ${formatDate(dec.updated_at)}`;
  $('detail-breach-result').textContent = '';
  $('detail-breach-result').className = 'breach-result';

  $('detail-drawer').classList.remove('hidden');
}

function closeDetailDrawer() {
  stopTotpTimer();
  state.selectedCred = null;
  if ($('detail-password')) $('detail-password').value = '';
  $('detail-drawer')?.classList.add('hidden');
  renderCredentialsList();
}

// ─── VAULT HEALTH SCANNER ─────────────────────────────────────────────────────

async function runVaultHealthScan() {
  if (!isVaultUnlocked()) return;
  const health = await computeVaultHealth(state.credentials);

  const ring = $('health-score-ring');
  ring.textContent = `${health.score}`;
  ring.className = 'health-ring';
  if (health.score < 50) ring.classList.add('bad');
  else if (health.score < 80) ring.classList.add('warn');

  $('health-score-title').textContent =
    health.total === 0
      ? 'Add credentials to compute your Security Score'
      : health.score >= 85
      ? 'Strong Vault Security'
      : health.score >= 60
      ? 'Room to Improve'
      : 'Action Needed — Weak or Reused Passwords Found';

  $('health-score-sub').textContent = `Scanned ${health.total} credentials · ${health.twoFactorCount} protected with 2FA TOTP.`;

  renderHealthList('health-weak-list', 'health-weak-count', health.weak, (i) => i.label);
  renderHealthList('health-reused-list', 'health-reused-count', health.reused, (i) => `Used ${i.count}x`);
  renderHealthList('health-old-list', 'health-old-count', health.old, (i) => `${i.ageDays}d old`);
}

function renderHealthList(listId, countId, items, badgeFn) {
  $(countId).textContent = items.length;
  const el = $(listId);
  if (items.length === 0) {
    el.innerHTML = `<div style="color:var(--text-muted);font-size:0.84rem;">All clear ✓</div>`;
    return;
  }
  el.innerHTML = items
    .map(
      (item) => `
      <div class="health-item" data-open-id="${escapeHtml(item.id)}">
        <span><strong>${escapeHtml(item.title)}</strong> <small style="color:var(--text-muted);">${escapeHtml(item.username)}</small></span>
        <span class="badge">${escapeHtml(badgeFn(item))}</span>
      </div>`
    )
    .join('');

  el.querySelectorAll('[data-open-id]').forEach((row) => {
    row.addEventListener('click', () => {
      const cred = state.credentials.find((c) => c.id === row.dataset.openId);
      if (cred) {
        switchMainView('vault');
        openDetailDrawer(cred);
      }
    });
  });
}

async function runBatchBreachAudit() {
  const btn = $('health-breach-btn');
  const status = $('health-breach-status');
  status.className = 'alert alert-info visible';
  status.textContent = 'Running k-Anonymity breach audit (only 5-char SHA-1 prefixes leave your browser)...';
  setButtonLoading(btn, true, 'Auditing...');

  const breached = [];
  for (const cred of state.credentials) {
    if (!cred.encrypted_password) continue;
    const dec = await decryptCredential(cred);
    if (!dec.password) continue;
    const res = await checkPasswordBreach(dec.password);
    if (res.breached) {
      breached.push({ id: cred.id, title: cred.title, username: cred.username || '', count: res.count });
    }
  }

  renderHealthList('health-breach-list', 'health-breach-count', breached, (i) => `${i.count.toLocaleString()} leaks`);
  status.className = breached.length > 0 ? 'alert alert-error visible' : 'alert alert-success visible';
  status.textContent =
    breached.length > 0
      ? `Found ${breached.length} credential(s) in public data breaches. Change them immediately.`
      : 'No passwords found in known public breaches ✓';
  setButtonLoading(btn, false);
}

// ─── COMMAND PALETTE (CTRL+K) ──────────────────────────────────────────────────

function openCommandPalette() {
  if (!isVaultUnlocked()) return;
  $('cmd-modal').classList.remove('hidden');
  const input = $('cmd-input');
  input.value = '';
  renderCommandResults('');
  input.focus();
}

function closeCommandPalette() {
  $('cmd-modal')?.classList.add('hidden');
}

function renderCommandResults(query) {
  const q = query.trim().toLowerCase();
  const actions = [
    { label: '➕ New Credential', run: () => openCredentialModal() },
    { label: '🩺 Open Security Health', run: () => switchMainView('health') },
    { label: '⚙️ Open Settings', run: () => switchMainView('settings') },
    { label: '🌙 Theme: Dark', run: () => applyTheme('dark') },
    { label: '☀️ Theme: Light', run: () => applyTheme('light') },
    { label: '⚡ Theme: Cyber', run: () => applyTheme('cyber') },
    { label: '🔒 Lock Vault Now', run: () => lockVault(false) },
  ];

  const credMatches = state.credentials
    .filter(
      (c) =>
        !q ||
        c.title?.toLowerCase().includes(q) ||
        c.username?.toLowerCase().includes(q)
    )
    .slice(0, 8)
    .map((c) => ({
      label: `${getCategoryMeta(c.category).icon} ${c.title}${c.username ? ` — ${c.username}` : ''}`,
      run: () => {
        switchMainView('vault');
        openDetailDrawer(c);
      },
    }));

  const actionMatches = actions.filter((a) => !q || a.label.toLowerCase().includes(q));
  const combined = [...credMatches, ...actionMatches];

  const el = $('cmd-results');
  if (combined.length === 0) {
    el.innerHTML = `<div style="padding:14px;color:var(--text-muted);font-size:0.88rem;">No matching commands or credentials.</div>`;
    return;
  }

  el.innerHTML = combined
    .map((item, i) => `<button type="button" class="cmd-item" data-cmd-idx="${i}"><span>${escapeHtml(item.label)}</span></button>`)
    .join('');

  el.querySelectorAll('[data-cmd-idx]').forEach((btn) => {
    btn.addEventListener('click', () => {
      closeCommandPalette();
      combined[Number(btn.dataset.cmdIdx)]?.run();
    });
  });
}

// ─── ADD / EDIT MODAL ─────────────────────────────────────────────────────────

function openCredentialModal(cred = null) {
  if (state.offlineMode) return showToast('Offline mode is read-only', 'info');
  state.editingCredId = cred?.id || null;
  $('modal-title').textContent = cred ? 'Edit Credential' : 'New Credential';
  $('cred-title-input').value = cred?.title || '';
  $('cred-category-input').value = cred?.category || 'Login';
  $('cred-username-input').value = cred?.username || '';
  $('cred-password-input').value = cred?.password || '';
  $('cred-password-input').type = 'password';
  $('cred-totp-input').value = cred?.totp_secret || '';
  $('cred-url-input').value = cred?.url || '';
  $('cred-notes-input').value = cred?.decrypted_notes || '';
  $('cred-favorite-input').checked = Boolean(cred?.favorite);

  updateStrengthMeter(cred?.password || '', 'modal-strength-bar', 'modal-strength-label');
  $('cred-modal').classList.remove('hidden');
  $('cred-title-input').focus();
}

function closeCredentialModal() {
  state.editingCredId = null;
  $('cred-form')?.reset();
  $('cred-modal')?.classList.add('hidden');
}

// ─── SETTINGS CONTROLS ────────────────────────────────────────────────────────

function initSettingsControls() {
  const autoLockSelect = $('setting-autolock');
  const clipSelect = $('setting-clipboard');

  if (autoLockSelect) {
    autoLockSelect.value = String(state.autoLockMs);
    autoLockSelect.addEventListener('change', (e) => {
      state.autoLockMs = Number(e.target.value);
      localStorage.setItem('savepass_autolock_ms', String(state.autoLockMs));
      autoLock.start(state.autoLockMs);
      showToast('Auto-lock timeout updated', 'success');
    });
  }

  if (clipSelect) {
    clipSelect.value = String(state.clipboardClearMs);
    clipSelect.addEventListener('change', (e) => {
      state.clipboardClearMs = Number(e.target.value);
      localStorage.setItem('savepass_clipboard_ms', String(state.clipboardClearMs));
      showToast('Clipboard auto-clear updated', 'success');
    });
  }

  document.querySelectorAll('[data-theme-choice]').forEach((btn) => {
    btn.addEventListener('click', () => applyTheme(btn.dataset.themeChoice));
  });

  $('pwa-install-btn')?.addEventListener('click', async () => {
    if (!state.deferredInstallPrompt) return;
    state.deferredInstallPrompt.prompt();
    await state.deferredInstallPrompt.userChoice;
    state.deferredInstallPrompt = null;
    $('pwa-install-btn').classList.add('hidden');
  });
}

// ─── GLOBAL EVENT BINDINGS ────────────────────────────────────────────────────

function bindGlobalEvents() {
  bindGateEvents();

  // Keyboard shortcuts: Ctrl+K (Command Palette), Ctrl+L (Instant Lock), Esc (Close modals)
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      if (isVaultUnlocked()) {
        e.preventDefault();
        openCommandPalette();
      }
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') {
      if (isVaultUnlocked()) {
        e.preventDefault();
        lockVault(false);
      }
    } else if (e.key === 'Escape') {
      closeCommandPalette();
      closeCredentialModal();
    }
  });

  document.querySelectorAll('[data-toggle-input]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = $(btn.dataset.toggleInput);
      if (!target) return;
      const isHidden = target.type === 'password';
      target.type = isHidden ? 'text' : 'password';
      btn.textContent = isHidden ? 'Hide' : 'Show';
    });
  });

  $('nav-vault-btn')?.addEventListener('click', () => switchMainView('vault'));
  $('nav-health-btn')?.addEventListener('click', () => switchMainView('health'));
  $('nav-settings-btn')?.addEventListener('click', () => switchMainView('settings'));
  $('cmd-open-btn')?.addEventListener('click', openCommandPalette);
  $('cmd-modal')?.addEventListener('click', (e) => {
    if (e.target.id === 'cmd-modal') closeCommandPalette();
  });
  $('cmd-input')?.addEventListener('input', (e) => renderCommandResults(e.target.value));

  $('lock-vault-btn')?.addEventListener('click', () => lockVault(false));
  $('settings-lock-btn')?.addEventListener('click', () => lockVault(false));
  $('add-cred-btn')?.addEventListener('click', () => openCredentialModal());
  $('health-refresh-btn')?.addEventListener('click', runVaultHealthScan);
  $('health-breach-btn')?.addEventListener('click', runBatchBreachAudit);

  $('search-input')?.addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    renderCredentialsList();
  });

  // Detail Drawer
  $('detail-close-btn')?.addEventListener('click', closeDetailDrawer);
  $('detail-toggle-pass')?.addEventListener('click', () => {
    const input = $('detail-password');
    const isHidden = input.type === 'password';
    input.type = isHidden ? 'text' : 'password';
    $('detail-toggle-pass').textContent = isHidden ? 'Hide' : 'Show';
  });
  $('detail-copy-user')?.addEventListener('click', () => {
    if (state.selectedCred?.username) copySensitive(state.selectedCred.username, 'Username', 0);
  });
  $('detail-copy-pass')?.addEventListener('click', () => {
    if (state.selectedCred?.password) copySensitive(state.selectedCred.password, 'Password', state.clipboardClearMs);
  });
  $('detail-copy-totp')?.addEventListener('click', () => {
    if (state.currentTotpCode) copySensitive(state.currentTotpCode, '2FA code', state.clipboardClearMs);
  });
  $('detail-check-breach')?.addEventListener('click', async () => {
    const pass = state.selectedCred?.password;
    if (!pass) return showToast('No password to check', 'info');
    const out = $('detail-breach-result');
    out.textContent = 'Checking Have I Been Pwned (k-Anonymity)...';
    out.className = 'breach-result checking';
    const res = await checkPasswordBreach(pass);
    if (res.error) {
      out.textContent = 'Could not reach HIBP API.';
      out.className = 'breach-result warning';
    } else if (res.breached) {
      out.textContent = `⚠️ Found in ${res.count.toLocaleString()} breaches — change this password!`;
      out.className = 'breach-result danger';
    } else {
      out.textContent = '✓ Not found in any known public breaches.';
      out.className = 'breach-result safe';
    }
  });
  $('detail-edit-btn')?.addEventListener('click', () => {
    if (state.selectedCred) openCredentialModal(state.selectedCred);
  });
  $('detail-delete-btn')?.addEventListener('click', async () => {
    if (!state.selectedCred) return;
    if (state.offlineMode) return showToast('Offline mode is read-only', 'info');
    if (!confirm(`Delete "${state.selectedCred.title}" permanently?`)) return;
    try {
      await deleteCredential(state.selectedCred.id, state.user.id);
      closeDetailDrawer();
      await loadAndRenderCredentials();
      showToast('Credential deleted', 'success');
    } catch (err) {
      showToast('Delete failed: ' + err.message, 'error');
    }
  });

  // Add / Edit Modal
  $('modal-close-btn')?.addEventListener('click', closeCredentialModal);
  $('modal-cancel-btn')?.addEventListener('click', closeCredentialModal);
  $('cred-modal')?.addEventListener('click', (e) => {
    if (e.target.id === 'cred-modal') closeCredentialModal();
  });
  $('cred-password-input')?.addEventListener('input', (e) => {
    updateStrengthMeter(e.target.value, 'modal-strength-bar', 'modal-strength-label');
  });
  $('generate-pass-btn')?.addEventListener('click', () => {
    const generated = generatePassword({
      length: Number($('gen-length').value) || 20,
      upper: $('gen-upper').checked,
      lower: $('gen-lower').checked,
      numbers: $('gen-numbers').checked,
      symbols: $('gen-symbols').checked,
    });
    const input = $('cred-password-input');
    input.value = generated;
    input.type = 'text';
    updateStrengthMeter(generated, 'modal-strength-bar', 'modal-strength-label');
  });
  $('gen-length')?.addEventListener('input', (e) => {
    $('gen-length-val').textContent = e.target.value;
  });

  $('cred-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (state.duressMode) return showToast('Cannot save in decoy vault', 'info');
    const payload = {
      title: $('cred-title-input').value,
      category: $('cred-category-input').value,
      username: $('cred-username-input').value,
      password: $('cred-password-input').value,
      totp_secret: $('cred-totp-input').value,
      url: $('cred-url-input').value,
      notes: $('cred-notes-input').value,
      favorite: $('cred-favorite-input').checked,
    };
    if (!payload.title.trim()) return showToast('Title is required', 'error');

    const btn = $('cred-save-btn');
    setButtonLoading(btn, true, 'Encrypting...');
    try {
      const saved = state.editingCredId
        ? await updateCredential(state.editingCredId, state.user.id, payload)
        : await createCredential(state.user.id, payload);
      showToast(state.editingCredId ? 'Credential updated' : 'Credential encrypted & saved', 'success');
      closeCredentialModal();
      await loadAndRenderCredentials();
      if (saved) openDetailDrawer(saved);
    } catch (err) {
      showToast('Save failed: ' + err.message, 'error');
    } finally {
      setButtonLoading(btn, false);
    }
  });

  // Biometrics Enable / Disable
  $('bio-enable-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const pass = $('bio-confirm-pass').value;
    const btn = $('bio-enable-btn');
    setButtonLoading(btn, true, 'Registering Passkey...');
    let rawVaultKey = null;
    try {
      rawVaultKey = await unwrapVaultKeyWithSecret(
        state.profile.wrapped_key_passphrase,
        state.profile.vault_salt,
        pass
      );
      await enableBiometricUnlock(state.user, rawVaultKey);
      $('bio-enable-form').reset();
      await refreshBiometricUI();
      showToast('Biometric unlock enabled on this device!', 'success');
    } catch (err) {
      showToast(err.message || 'Could not enable biometrics', 'error');
    } finally {
      wipeBytes(rawVaultKey);
      setButtonLoading(btn, false);
    }
  });
  $('bio-disable-btn')?.addEventListener('click', async () => {
    removeLocalBiometric(state.user.id);
    await refreshBiometricUI();
    showToast('Biometric unlock disabled on this device', 'info');
  });

  // Duress Passphrase
  $('duress-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const pass = $('duress-pass-input').value;
    if (!pass) {
      localStorage.removeItem(`savepass_duress_${state.user.id}`);
      showToast('Duress passphrase cleared', 'info');
      return;
    }
    if (pass.length < 6) return showToast('Duress passphrase must be at least 6 characters', 'error');
    const hashed = await hashDuress(state.user.id, pass);
    localStorage.setItem(`savepass_duress_${state.user.id}`, hashed);
    $('duress-form').reset();
    showToast('Duress decoy passphrase saved on this device', 'success');
  });

  // Change Master Passphrase
  $('change-pass-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const current = $('chg-current').value;
    const nextPass = $('chg-new').value;
    const confirm = $('chg-confirm').value;
    const hint = $('chg-hint').value;
    if (nextPass.length < 12) return showToast('New master passphrase must be at least 12 characters', 'error');
    if (nextPass !== confirm) return showToast('New passphrases do not match', 'error');

    const btn = $('chg-submit-btn');
    setButtonLoading(btn, true, 'Re-wrapping Key...');
    let rawVaultKey = null;
    try {
      rawVaultKey = await unwrapVaultKeyWithSecret(
        state.profile.wrapped_key_passphrase,
        state.profile.vault_salt,
        current
      );
      const vaultCryptoKey = await importVaultKeyNonExtractable(rawVaultKey);
      const valid = await verifyVaultKey(vaultCryptoKey, state.profile.vault_verifier, state.user.id);
      if (!valid) throw new Error('Current passphrase is incorrect.');
      const wrapped = await wrapVaultKeyWithSecret(rawVaultKey, nextPass);
      state.profile = await updateProfileFields(state.user.id, {
        vault_salt: wrapped.saltB64,
        wrapped_key_passphrase: wrapped.wrappedB64,
        master_passphrase_hint: hint.trim() || state.profile.master_passphrase_hint,
      });
      $('change-pass-form').reset();
      logActivity(state.user.id, 'master_passphrase_changed');
      showToast('Master passphrase updated!', 'success');
    } catch {
      showToast('Current master passphrase is incorrect.', 'error');
    } finally {
      wipeBytes(rawVaultKey);
      setButtonLoading(btn, false);
    }
  });

  // Regenerate Recovery Key
  $('regen-key-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const current = $('regen-current').value;
    const btn = $('regen-key-btn');
    setButtonLoading(btn, true, 'Generating...');
    let rawVaultKey = null;
    try {
      rawVaultKey = await unwrapVaultKeyWithSecret(
        state.profile.wrapped_key_passphrase,
        state.profile.vault_salt,
        current
      );
      const vaultCryptoKey = await importVaultKeyNonExtractable(rawVaultKey);
      const valid = await verifyVaultKey(vaultCryptoKey, state.profile.vault_verifier, state.user.id);
      if (!valid) throw new Error('Wrong passphrase');
      const newRecoveryKey = generateRecoveryKey();
      const recWrap = await wrapVaultKeyWithSecret(rawVaultKey, normalizeRecoveryKey(newRecoveryKey));
      state.profile = await updateProfileFields(state.user.id, {
        recovery_salt: recWrap.saltB64,
        wrapped_key_recovery: recWrap.wrappedB64,
      });
      $('regen-key-form').reset();
      state.pendingRecoveryKey = newRecoveryKey;
      logActivity(state.user.id, 'recovery_key_regenerated');
      showGate('kit');
    } catch {
      showToast('Current master passphrase is incorrect.', 'error');
    } finally {
      wipeBytes(rawVaultKey);
      setButtonLoading(btn, false);
    }
  });

  // Settings Reset Vault
  $('settings-reset-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if ($('settings-reset-confirm').value.trim() !== 'RESET') {
      return showToast('Type RESET in capital letters to confirm.', 'error');
    }
    await handleVaultReset($('settings-reset-btn'), $('settings-reset-form'));
  });

  // Portable Export / Import
  $('export-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const pass = $('export-passphrase').value;
    if (pass.length < 8) return showToast('Backup passphrase must be at least 8 characters', 'error');
    const btn = $('export-btn');
    setButtonLoading(btn, true, 'Encrypting Backup...');
    try {
      const plainData = await buildPortableExportData(state.user.id);
      const encryptedBlob = await encryptVaultExport(plainData, pass);
      const blob = new Blob([JSON.stringify(encryptedBlob, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `savepass-backup-${new Date().toISOString().slice(0, 10)}.savepass.json`;
      a.click();
      URL.revokeObjectURL(url);
      $('export-passphrase').value = '';
      showToast(`Exported ${plainData.credentials.length} encrypted items`, 'success');
    } catch (err) {
      showToast('Export failed: ' + err.message, 'error');
    } finally {
      setButtonLoading(btn, false);
    }
  });

  $('import-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (state.offlineMode) return showToast('Offline mode is read-only', 'info');
    const file = $('import-file').files?.[0];
    const pass = $('import-passphrase').value;
    if (!file) return showToast('Select a .savepass.json backup file', 'error');
    if (!pass) return showToast('Enter the backup passphrase', 'error');
    const btn = $('import-btn');
    setButtonLoading(btn, true, 'Decrypting & Importing...');
    try {
      const raw = JSON.parse(await file.text());
      const decrypted = await decryptVaultExport(raw, pass);
      const count = await importPortableCredentials(state.user.id, decrypted.credentials || []);
      $('import-form').reset();
      await loadAndRenderCredentials();
      showToast(`Imported ${count} credentials into your vault`, 'success');
    } catch (err) {
      showToast(err.message || 'Import failed', 'error');
    } finally {
      setButtonLoading(btn, false);
    }
  });
}

// ─── HELPERS ──────────────────────────────────────────────────────────────────

function updateStrengthMeter(password, barId, labelId) {
  const bar = $(barId);
  const label = $(labelId);
  if (!bar || !label) return;
  if (!password) {
    bar.style.width = '0%';
    bar.className = 'strength-fill';
    label.textContent = '';
    return;
  }
  const res = analyzePasswordStrength(password);
  bar.style.width = `${res.score * 25}%`;
  bar.className = `strength-fill strength-${res.color}`;
  label.textContent = res.label;
}

function showInlineError(el, msg) {
  if (!el) return;
  el.textContent = msg;
  el.classList.add('visible');
}

function clearInlineError(el) {
  if (!el) return;
  el.textContent = '';
  el.classList.remove('visible');
}

window.addEventListener('beforeunload', () => {
  stopTotpTimer();
  clearMasterKey();
  state.pendingRecoveryKey = null;
  state.credentials = [];
  state.selectedCred = null;
});

init();
