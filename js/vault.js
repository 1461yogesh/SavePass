/**
 * SavePass v4.0 — Hardened Vault Operations Module
 * Adds: encrypted TOTP 2FA secrets, encrypted offline read-only cache, and Vault Health Score analyzer.
 */
import { supabase } from './supabase.js';
import { encryptField, decryptField, sha1Hex, analyzePasswordStrength } from './encryption.js';
import { normalizeUrl } from './utils.js';
import { extractTotpSecret } from './totp.js';

export const CATEGORIES = [
  { id: 'Login',   icon: '🔑', label: 'Login' },
  { id: 'Banking', icon: '🏦', label: 'Banking' },
  { id: 'Card',    icon: '💳', label: 'Card' },
  { id: 'WiFi',    icon: '📶', label: 'Wi-Fi' },
  { id: 'API',     icon: '⚙️', label: 'API Key' },
  { id: 'Note',    icon: '📝', label: 'Secure Note' },
  { id: 'Other',   icon: '📦', label: 'Other' },
];

const VALID_CATEGORY_IDS = new Set(CATEGORIES.map((c) => c.id));
const MAX_IMPORT_ITEMS = 500;
const OFFLINE_CACHE_PREFIX = 'savepass_enc_cache_v1_';

export function getCategoryMeta(categoryId) {
  return CATEGORIES.find((c) => c.id === categoryId) || CATEGORIES[CATEGORIES.length - 1];
}

function sanitizeCategory(category) {
  return VALID_CATEGORY_IDS.has(category) ? category : 'Other';
}

function sanitizeText(val, maxLen) {
  if (val === null || val === undefined) return null;
  const trimmed = String(val).trim();
  return trimmed ? trimmed.slice(0, maxLen) : null;
}

// ─── ENCRYPTED OFFLINE READ-ONLY CACHE ────────────────────────────────────────
// Stores ONLY the already AES-256-GCM encrypted rows from Supabase (never plaintext).

export function saveEncryptedOfflineCache(userId, rows) {
  if (!userId || !Array.isArray(rows)) return;
  try {
    localStorage.setItem(
      `${OFFLINE_CACHE_PREFIX}${userId}`,
      JSON.stringify({ cachedAt: new Date().toISOString(), rows })
    );
  } catch {
    // Ignore quota errors
  }
}

export function loadEncryptedOfflineCache(userId) {
  if (!userId) return null;
  try {
    const raw = localStorage.getItem(`${OFFLINE_CACHE_PREFIX}${userId}`);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function clearEncryptedOfflineCache(userId) {
  if (!userId) return;
  localStorage.removeItem(`${OFFLINE_CACHE_PREFIX}${userId}`);
}

// ─── CRUD ─────────────────────────────────────────────────────────────────────

export async function getCredentials(userId) {
  const { data, error } = await supabase
    .from('credentials')
    .select('*')
    .eq('user_id', userId)
    .order('favorite', { ascending: false })
    .order('updated_at', { ascending: false });

  if (error) throw error;
  const rows = data ?? [];
  saveEncryptedOfflineCache(userId, rows);
  return rows;
}

export async function createCredential(userId, item) {
  const title = sanitizeText(item.title, 200);
  if (!title) throw new Error('Title is required.');

  const safeUrl = item.url ? normalizeUrl(item.url) || null : null;
  const rawTotp = item.totp_secret ? extractTotpSecret(item.totp_secret) : '';

  const payload = {
    user_id: userId,
    title,
    username: sanitizeText(item.username, 255),
    url: safeUrl ? safeUrl.slice(0, 2048) : null,
    category: sanitizeCategory(item.category),
    favorite: Boolean(item.favorite),
    encrypted_password: item.password ? await encryptField(String(item.password).slice(0, 4096)) : null,
    encrypted_totp_secret: rawTotp ? await encryptField(rawTotp.slice(0, 512)) : null,
    notes: item.notes ? await encryptField(String(item.notes).slice(0, 12000)) : null,
  };

  const { data, error } = await supabase
    .from('credentials')
    .insert(payload)
    .select()
    .single();

  if (error) throw error;
  logActivity(userId, 'create_credential', data.id);
  return data;
}

export async function updateCredential(id, userId, item) {
  const title = sanitizeText(item.title, 200);
  if (!title) throw new Error('Title is required.');

  const safeUrl = item.url ? normalizeUrl(item.url) || null : null;

  const payload = {
    title,
    username: sanitizeText(item.username, 255),
    url: safeUrl ? safeUrl.slice(0, 2048) : null,
    category: sanitizeCategory(item.category),
    favorite: Boolean(item.favorite),
  };

  if (item.password !== undefined) {
    payload.encrypted_password = item.password ? await encryptField(String(item.password).slice(0, 4096)) : null;
  }
  if (item.totp_secret !== undefined) {
    const rawTotp = item.totp_secret ? extractTotpSecret(item.totp_secret) : '';
    payload.encrypted_totp_secret = rawTotp ? await encryptField(rawTotp.slice(0, 512)) : null;
  }
  if (item.notes !== undefined) {
    payload.notes = item.notes ? await encryptField(String(item.notes).slice(0, 12000)) : null;
  }

  const { data, error } = await supabase
    .from('credentials')
    .update(payload)
    .eq('id', id)
    .eq('user_id', userId)
    .select()
    .single();

  if (error) throw error;
  logActivity(userId, 'update_credential', id);
  return data;
}

export async function toggleFavorite(id, userId, nextValue) {
  const { data, error } = await supabase
    .from('credentials')
    .update({ favorite: Boolean(nextValue) })
    .eq('id', id)
    .eq('user_id', userId)
    .select()
    .single();

  if (error) throw error;
  return data;
}

export async function deleteCredential(id, userId) {
  const { error } = await supabase
    .from('credentials')
    .delete()
    .eq('id', id)
    .eq('user_id', userId);

  if (error) throw error;
  logActivity(userId, 'delete_credential', null);
}

// ─── DECRYPTION ───────────────────────────────────────────────────────────────

export async function decryptCredential(cred) {
  const result = {
    ...cred,
    password: '',
    totp_secret: '',
    decrypted_notes: '',
    decrypt_error: false,
  };

  if (cred.encrypted_password) {
    try {
      result.password = await decryptField(cred.encrypted_password);
    } catch {
      result.decrypt_error = true;
    }
  }

  if (cred.encrypted_totp_secret) {
    try {
      result.totp_secret = await decryptField(cred.encrypted_totp_secret);
    } catch {
      result.decrypt_error = true;
    }
  }

  if (cred.notes) {
    try {
      result.decrypted_notes = await decryptField(cred.notes);
    } catch {
      result.decrypt_error = true;
    }
  }

  return result;
}

// ─── SEARCH & FILTER ──────────────────────────────────────────────────────────

export function filterCredentials(credentials, { category = 'All', query = '' } = {}) {
  let list = credentials;

  if (category === 'Favorites') {
    list = list.filter((c) => c.favorite);
  } else if (category && category !== 'All') {
    list = list.filter((c) => c.category === category);
  }

  const q = String(query || '').trim().toLowerCase();
  if (q) {
    list = list.filter(
      (c) =>
        c.title?.toLowerCase().includes(q) ||
        c.username?.toLowerCase().includes(q) ||
        c.url?.toLowerCase().includes(q) ||
        c.category?.toLowerCase().includes(q)
    );
  }

  return list;
}

// ─── VAULT HEALTH SCORE ANALYZER ──────────────────────────────────────────────

/**
 * Analyzes decrypted passwords in memory (never leaves browser):
 * detects weak, reused, old (>90 days), and missing 2FA entries.
 */
export async function computeVaultHealth(credentials, { nowMs = Date.now() } = {}) {
  const weak = [];
  const reused = [];
  const old = [];
  const with2fa = [];
  const hashCounts = new Map();
  const decryptedRows = [];

  for (const cred of credentials) {
    if (!cred.encrypted_password) continue;
    const dec = await decryptCredential(cred);
    if (!dec.password || dec.decrypt_error) continue;

    if (dec.totp_secret) with2fa.push(cred);

    const strength = analyzePasswordStrength(dec.password);
    if (strength.score <= 2) {
      weak.push({ id: cred.id, title: cred.title, username: cred.username || '', label: strength.label });
    }

    const updatedMs = cred.updated_at ? new Date(cred.updated_at).getTime() : 0;
    const ageDays = updatedMs ? Math.floor((nowMs - updatedMs) / (1000 * 60 * 60 * 24)) : 0;
    if (ageDays > 90) {
      old.push({ id: cred.id, title: cred.title, username: cred.username || '', ageDays });
    }

    const h = await sha1Hex(dec.password);
    hashCounts.set(h, (hashCounts.get(h) || 0) + 1);
    decryptedRows.push({ id: cred.id, title: cred.title, username: cred.username || '', hash: h });
  }

  for (const row of decryptedRows) {
    const count = hashCounts.get(row.hash) || 0;
    if (count > 1) {
      reused.push({ id: row.id, title: row.title, username: row.username, count });
    }
  }

  const total = decryptedRows.length;
  let score = 100;
  if (total > 0) {
    score -= Math.min(45, (weak.length / total) * 50);
    score -= Math.min(35, (reused.length / total) * 45);
    score -= Math.min(20, (old.length / total) * 25);
  }
  score = Math.max(0, Math.round(score));

  return {
    total,
    score,
    weak,
    reused,
    old,
    twoFactorCount: with2fa.length,
  };
}

// ─── HAVE I BEEN PWNED (K-ANONYMITY) ──────────────────────────────────────────

export async function checkPasswordBreach(password) {
  if (!password) return { breached: false, count: 0 };
  try {
    const hash = await sha1Hex(password);
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);

    const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { 'Add-Padding': 'true' },
    });
    if (!res.ok) return { breached: false, count: 0, error: true };

    const lines = (await res.text()).split('\n');
    for (const line of lines) {
      const [hashSuffix, countStr] = line.split(':');
      if (hashSuffix?.trim().toUpperCase() === suffix) {
        const count = parseInt(countStr?.trim() || '0', 10);
        return { breached: count > 0, count };
      }
    }
    return { breached: false, count: 0 };
  } catch {
    return { breached: false, count: 0, error: true };
  }
}

// ─── PORTABLE EXPORT / IMPORT ─────────────────────────────────────────────────

export async function buildPortableExportData(userId) {
  const rows = await getCredentials(userId);
  const items = [];
  for (const row of rows) {
    const dec = await decryptCredential(row);
    items.push({
      title: dec.title,
      username: dec.username || '',
      password: dec.password || '',
      totp_secret: dec.totp_secret || '',
      url: dec.url || '',
      category: sanitizeCategory(dec.category),
      favorite: Boolean(dec.favorite),
      notes: dec.decrypted_notes || '',
    });
  }
  return { version: 4, exported_at: new Date().toISOString(), credentials: items };
}

export async function importPortableCredentials(userId, items = []) {
  if (!Array.isArray(items)) {
    throw new Error('Invalid backup structure.');
  }
  const batch = items.slice(0, MAX_IMPORT_ITEMS);
  let count = 0;
  for (const item of batch) {
    if (!item || typeof item !== 'object') continue;
    const title = sanitizeText(item.title, 200);
    if (!title) continue;
    await createCredential(userId, {
      title,
      username: typeof item.username === 'string' ? item.username : '',
      password: typeof item.password === 'string' ? item.password : '',
      totp_secret: typeof item.totp_secret === 'string' ? item.totp_secret : '',
      url: typeof item.url === 'string' ? item.url : '',
      category: sanitizeCategory(item.category),
      favorite: Boolean(item.favorite),
      notes: typeof item.notes === 'string' ? item.notes : '',
    });
    count += 1;
  }
  return count;
}

// ─── APPEND-ONLY ACTIVITY LOGGING ─────────────────────────────────────────────

export async function logActivity(userId, action, credentialId = null) {
  try {
    await supabase.from('activity_logs').insert({
      user_id: userId,
      action: String(action).slice(0, 80),
      credential_id: credentialId,
      user_agent: navigator.userAgent?.slice(0, 255) || null,
    });
  } catch {
    // Non-blocking
  }
}
