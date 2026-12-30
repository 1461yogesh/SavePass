/**
 * SavePass — RFC 6238 TOTP 2FA Authenticator (Pure Web Crypto HMAC-SHA1)
 * 100% client-side, zero dependencies.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Normalizes and decodes a Base32 TOTP secret (accepts spaces, lowercase, optional padding).
 */
export function decodeBase32(input = '') {
  const cleaned = String(input)
    .toUpperCase()
    .replace(/[\s\-=]+/g, '');

  if (!cleaned) throw new Error('TOTP secret is empty.');
  if (!/^[A-Z2-7]+$/.test(cleaned)) {
    throw new Error('Invalid Base32 TOTP secret. Use letters A-Z and digits 2-7.');
  }

  let bits = '';
  for (const ch of cleaned) {
    const val = BASE32_ALPHABET.indexOf(ch);
    bits += val.toString(2).padStart(5, '0');
  }

  const byteLen = Math.floor(bits.length / 8);
  const bytes = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  }
  return bytes;
}

/**
 * Extracts raw Base32 secret from either a plain secret or an otpauth://totp/... URI.
 */
export function extractTotpSecret(input = '') {
  const trimmed = String(input).trim();
  if (!trimmed) return '';
  if (/^otpauth:\/\//i.test(trimmed)) {
    try {
      const url = new URL(trimmed);
      return (url.searchParams.get('secret') || '').trim();
    } catch {
      return '';
    }
  }
  return trimmed;
}

/**
 * Generates an RFC 6238 TOTP code (default 6 digits, 30s period, HMAC-SHA1).
 */
export async function generateTOTP(rawSecret, {
  digits = 6,
  period = 30,
  timestampMs = Date.now(),
} = {}) {
  const secret = extractTotpSecret(rawSecret);
  const keyBytes = decodeBase32(secret);
  const epochSec = Math.floor(timestampMs / 1000);
  const counter = Math.floor(epochSec / period);
  const remaining = period - (epochSec % period);

  // 8-byte big-endian counter buffer
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );

  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, counterBuf));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const otp = (binary % Math.pow(10, digits)).toString().padStart(digits, '0');
  return { code: otp, remaining, period };
}
