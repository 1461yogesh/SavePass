/**
 * SavePass — Hardened Zero-Knowledge Encryption & Key Wrapping Module
 */
import { SECURITY_CONFIG } from './config.js';

const {
  pbkdf2Iterations: PBKDF2_ITERATIONS,
  saltLength: SALT_LENGTH,
  ivLength: IV_LENGTH,
  keyLength: KEY_LENGTH,
  verifierPrefix: VERIFIER_PREFIX,
} = SECURITY_CONFIG;

const ALGO = 'AES-GCM';
const KDF = 'PBKDF2';
const HASH = 'SHA-256';
const MIN_ITERATIONS = 100_000;
const MAX_ITERATIONS = 5_000_000;
const GCM_TAG_BYTES = 16;

// In-memory only — cleared on lock, sign-out, or tab close
let _masterKey = null;

export function setMasterKey(key) { _masterKey = key; }
export function clearMasterKey() { _masterKey = null; }
export function isVaultUnlocked() { return _masterKey !== null; }

// ─── KEY DERIVATION (KEK) ─────────────────────────────────────────────────────

export async function deriveKey(secret, saltBytes = null, iterations = PBKDF2_ITERATIONS) {
  if (typeof secret !== 'string' || secret.length === 0) {
    throw new Error('Secret must be a non-empty string.');
  }
  const safeIterations = Number(iterations);
  if (!Number.isInteger(safeIterations) || safeIterations < MIN_ITERATIONS || safeIterations > MAX_ITERATIONS) {
    throw new Error(`Invalid PBKDF2 iteration count: ${iterations}`);
  }

  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: KDF },
    false,
    ['deriveKey']
  );

  const salt = saltBytes ?? crypto.getRandomValues(new Uint8Array(SALT_LENGTH));

  const key = await crypto.subtle.deriveKey(
    { name: KDF, salt, iterations: safeIterations, hash: HASH },
    keyMaterial,
    { name: ALGO, length: KEY_LENGTH },
    false,
    ['encrypt', 'decrypt']
  );

  return { key, salt };
}

// ─── RANDOM VAULT KEY (DEK) & KEY WRAPPING ────────────────────────────────────

export function generateRawVaultKey() {
  return crypto.getRandomValues(new Uint8Array(32));
}

export async function importVaultKeyNonExtractable(rawKeyBytes) {
  if (!(rawKeyBytes instanceof Uint8Array) || rawKeyBytes.byteLength !== 32) {
    throw new Error('Invalid raw vault key.');
  }
  return crypto.subtle.importKey(
    'raw',
    rawKeyBytes,
    { name: ALGO, length: KEY_LENGTH },
    false, // non-extractable during normal session
    ['encrypt', 'decrypt']
  );
}

export async function wrapVaultKeyWithSecret(rawVaultKeyBytes, secret) {
  const { key: kek, salt } = await deriveKey(secret);
  const keyB64 = bufferToBase64(rawVaultKeyBytes);
  const wrapped = await encryptWithKey(keyB64, kek);
  return {
    saltB64: bufferToBase64(salt),
    wrappedB64: wrapped,
  };
}

export async function unwrapVaultKeyWithSecret(wrappedB64, saltB64, secret) {
  if (!wrappedB64 || !saltB64 || !secret) {
    throw new Error('Missing wrapped key material.');
  }
  const salt = base64ToBuffer(saltB64);
  if (salt.byteLength < 16) {
    throw new Error('Invalid salt length.');
  }
  const { key: kek } = await deriveKey(secret, salt);
  const keyB64 = await decryptWithKey(wrappedB64, kek);
  const rawBytes = base64ToBuffer(keyB64);
  if (rawBytes.byteLength !== 32) {
    wipeBytes(rawBytes);
    throw new Error('Invalid unwrapped vault key length.');
  }
  return rawBytes;
}

export function wipeBytes(bytes) {
  if (bytes && typeof bytes.fill === 'function') {
    bytes.fill(0);
  }
}

// ─── RECOVERY KEY & SECURITY ANSWERS NORMALIZATION ────────────────────────────

export function generateRecoveryKey() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const groups = [];
  for (let g = 0; g < 5; g++) {
    let chunk = '';
    for (let i = 0; i < 4; i++) {
      chunk += secureRandomChar(alphabet);
    }
    groups.push(chunk);
  }
  return `SP-${groups.join('-')}`;
}

export function normalizeRecoveryKey(input = '') {
  return String(input).toUpperCase().replace(/[^A-Z0-9]/g, '');
}

export function normalizeSecurityAnswers(answers = []) {
  return answers
    .map((a) => String(a || '').trim().toLowerCase().replace(/\s+/g, ' '))
    .join('||');
}

// ─── VAULT VERIFIER ───────────────────────────────────────────────────────────

export async function createVaultVerifier(vaultCryptoKey, userId) {
  return encryptWithKey(`${VERIFIER_PREFIX}${userId}`, vaultCryptoKey);
}

export async function verifyVaultKey(vaultCryptoKey, verifierCiphertext, userId) {
  try {
    const decrypted = await decryptWithKey(verifierCiphertext, vaultCryptoKey);
    return constantTimeEqual(decrypted, `${VERIFIER_PREFIX}${userId}`);
  } catch {
    return false;
  }
}

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

// ─── FIELD ENCRYPTION / DECRYPTION ────────────────────────────────────────────

export async function encryptWithKey(plaintext, key) {
  const enc = new TextEncoder();
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

  const cipherBuffer = await crypto.subtle.encrypt(
    { name: ALGO, iv },
    key,
    enc.encode(plaintext)
  );

  const combined = new Uint8Array(IV_LENGTH + cipherBuffer.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(cipherBuffer), IV_LENGTH);
  return bufferToBase64(combined);
}

export async function decryptWithKey(encryptedBase64, key) {
  const combined = base64ToBuffer(encryptedBase64);
  if (combined.byteLength < IV_LENGTH + GCM_TAG_BYTES) {
    throw new Error('Ciphertext too short or corrupted.');
  }
  const iv = combined.slice(0, IV_LENGTH);
  const ciphertext = combined.slice(IV_LENGTH);

  const plainBuffer = await crypto.subtle.decrypt(
    { name: ALGO, iv },
    key,
    ciphertext
  );

  return new TextDecoder().decode(plainBuffer);
}

export async function encryptField(plaintext) {
  if (!_masterKey) throw new Error('Vault is locked.');
  return encryptWithKey(String(plaintext), _masterKey);
}

export async function decryptField(encryptedBase64) {
  if (!_masterKey) throw new Error('Vault is locked.');
  return decryptWithKey(encryptedBase64, _masterKey);
}

// ─── PORTABLE ENCRYPTED EXPORT / IMPORT ───────────────────────────────────────

export async function encryptVaultExport(plainVaultData, exportPassphrase) {
  const { key, salt } = await deriveKey(exportPassphrase);
  const encryptedPayload = await encryptWithKey(JSON.stringify(plainVaultData), key);

  return {
    app: 'SavePass',
    version: 3,
    alg: ALGO,
    kdf: KDF,
    iterations: PBKDF2_ITERATIONS,
    salt: bufferToBase64(salt),
    payload: encryptedPayload,
    exported_at: new Date().toISOString(),
  };
}

export async function decryptVaultExport(exportObj, exportPassphrase) {
  if (!exportObj || typeof exportObj !== 'object' || !exportObj.salt || !exportObj.payload) {
    throw new Error('Invalid backup file format.');
  }
  const salt = base64ToBuffer(exportObj.salt);
  if (salt.byteLength < 16) {
    throw new Error('Invalid backup salt.');
  }
  const iterations = exportObj.iterations ?? PBKDF2_ITERATIONS;
  const { key } = await deriveKey(exportPassphrase, salt, iterations);

  try {
    const json = await decryptWithKey(exportObj.payload, key);
    const parsed = JSON.parse(json);
    if (!parsed || !Array.isArray(parsed.credentials)) {
      throw new Error('Backup payload missing credentials array.');
    }
    return parsed;
  } catch (err) {
    if (err.message?.includes('credentials')) throw err;
    throw new Error('Wrong backup passphrase or corrupted backup file.');
  }
}

// ─── SHA-1 FOR HIBP K-ANONYMITY ───────────────────────────────────────────────

export async function sha1Hex(text) {
  const buffer = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

// ─── PASSWORD STRENGTH ANALYZER ───────────────────────────────────────────────

export function analyzePasswordStrength(password) {
  if (!password) return { score: 0, label: '', color: '', suggestions: [] };

  let score = 0;
  const suggestions = [];

  if (password.length >= 8) score += 1;
  if (password.length >= 12) score += 1;
  else suggestions.push('Use at least 12 characters');

  if (/[A-Z]/.test(password)) score += 0.5;
  else suggestions.push('Add uppercase letters');

  if (/[a-z]/.test(password)) score += 0.5;
  else suggestions.push('Add lowercase letters');

  if (/[0-9]/.test(password)) score += 0.5;
  else suggestions.push('Add numbers');

  if (/[^A-Za-z0-9]/.test(password)) score += 0.5;
  else suggestions.push('Add symbols (!@#$%)');

  if (/(.)\1{2,}/.test(password)) {
    score -= 0.5;
    suggestions.push('Avoid repeated characters');
  }
  if (/^[0-9]+$/.test(password)) {
    score -= 1;
    suggestions.push('Avoid numbers-only passwords');
  }

  const finalScore = Math.max(1, Math.min(4, Math.round(score)));
  const labels = ['', 'Weak', 'Fair', 'Good', 'Strong'];
  const colors = ['', 'danger', 'warning', 'info', 'success'];

  return {
    score: finalScore,
    label: labels[finalScore],
    color: colors[finalScore],
    suggestions: suggestions.slice(0, 3),
  };
}

// ─── SECURE PASSWORD GENERATOR (UNBIASED REJECTION SAMPLING) ──────────────────

const CHARSETS = {
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lower: 'abcdefghijklmnopqrstuvwxyz',
  numbers: '0123456789',
  symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?',
};

export function generatePassword({
  length = 20,
  upper = true,
  lower = true,
  numbers = true,
  symbols = true,
} = {}) {
  let pool = '';
  const required = [];

  if (upper) { pool += CHARSETS.upper; required.push(secureRandomChar(CHARSETS.upper)); }
  if (lower) { pool += CHARSETS.lower; required.push(secureRandomChar(CHARSETS.lower)); }
  if (numbers) { pool += CHARSETS.numbers; required.push(secureRandomChar(CHARSETS.numbers)); }
  if (symbols) { pool += CHARSETS.symbols; required.push(secureRandomChar(CHARSETS.symbols)); }

  if (!pool) pool = CHARSETS.lower + CHARSETS.numbers;

  const targetLen = Math.max(Math.min(Number(length) || 20, 128), required.length);
  const chars = [...required];
  while (chars.length < targetLen) {
    chars.push(secureRandomChar(pool));
  }

  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  return chars.join('');
}

// Rejection sampling eliminates modulo bias
function secureRandomInt(maxExclusive) {
  const maxUint32 = 0xffffffff;
  const limit = maxUint32 - (maxUint32 % maxExclusive);
  const arr = new Uint32Array(1);
  let value;
  do {
    crypto.getRandomValues(arr);
    value = arr[0];
  } while (value >= limit);
  return value % maxExclusive;
}

function secureRandomChar(charset) {
  return charset[secureRandomInt(charset.length)];
}

// ─── BASE64 HELPERS ───────────────────────────────────────────────────────────

export function bufferToBase64(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBuffer(base64) {
  if (typeof base64 !== 'string' || base64.length === 0) {
    throw new Error('Invalid base64 input.');
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
