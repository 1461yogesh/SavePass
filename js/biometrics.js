/**
 * SavePass — Hardware-Bound Biometric / Passkey Quick Unlock (WebAuthn PRF)
 *
 * Uses the WebAuthn PRF extension so the wrapping key is derived directly inside
 * the device authenticator (Fingerprint / Face ID / Windows Hello) — the Vault Key
 * is NEVER stored unprotected in localStorage.
 */
import { bufferToBase64, base64ToBuffer, encryptWithKey, decryptWithKey } from './encryption.js';

const STORAGE_PREFIX = 'savepass_bio_v1_';
const PRF_SALT_LABEL = new TextEncoder().encode('SavePass-WebAuthn-PRF-VaultWrap-v1');

export async function isBiometricSupported() {
  if (!window.PublicKeyCredential || !navigator.credentials?.create) {
    return false;
  }
  try {
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

export function hasLocalBiometric(userId) {
  if (!userId) return false;
  try {
    const raw = localStorage.getItem(`${STORAGE_PREFIX}${userId}`);
    if (!raw) return false;
    const parsed = JSON.parse(raw);
    return Boolean(parsed?.credentialId && parsed?.wrappedVaultKey);
  } catch {
    return false;
  }
}

export function removeLocalBiometric(userId) {
  if (!userId) return;
  localStorage.removeItem(`${STORAGE_PREFIX}${userId}`);
}

async function deriveWrappingKeyFromPrf(prfBytes) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    prfBytes,
    'HKDF',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(32),
      info: PRF_SALT_LABEL,
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Registers a platform passkey and wraps rawVaultKeyBytes with its PRF output.
 */
export async function enableBiometricUnlock(user, rawVaultKeyBytes) {
  const available = await isBiometricSupported();
  if (!available) {
    throw new Error('Platform biometric authenticator (Fingerprint/Face ID) is unavailable on this device.');
  }

  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const userIdBytes = new TextEncoder().encode(user.id);

  const credential = await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'SavePass' },
      user: {
        id: userIdBytes,
        name: user.email || user.id,
        displayName: user.email || 'SavePass User',
      },
      pubKeyCredParams: [
        { alg: -7, type: 'public-key' },   // ES256
        { alg: -257, type: 'public-key' }, // RS256
      ],
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        userVerification: 'required',
        residentKey: 'preferred',
      },
      timeout: 60000,
      extensions: {
        prf: {
          eval: { first: PRF_SALT_LABEL },
        },
      },
    },
  });

  if (!credential) {
    throw new Error('Biometric registration was cancelled.');
  }

  const prfFirst = credential.getClientExtensionResults?.()?.prf?.results?.first;
  if (!prfFirst) {
    throw new Error(
      'Your browser/authenticator does not support hardware-bound WebAuthn PRF yet. Use Chrome/Edge/Safari 18+ or continue unlocking with your Master Passphrase.'
    );
  }

  const wrapKey = await deriveWrappingKeyFromPrf(new Uint8Array(prfFirst));
  const wrappedVaultKey = await encryptWithKey(bufferToBase64(rawVaultKeyBytes), wrapKey);

  const record = {
    credentialId: bufferToBase64(new Uint8Array(credential.rawId)),
    wrappedVaultKey,
    createdAt: new Date().toISOString(),
  };
  localStorage.setItem(`${STORAGE_PREFIX}${user.id}`, JSON.stringify(record));
  return true;
}

/**
 * Prompts biometric verification and unwraps the Vault Key bytes.
 */
export async function unlockWithBiometric(userId) {
  const raw = localStorage.getItem(`${STORAGE_PREFIX}${userId}`);
  if (!raw) throw new Error('Biometric unlock is not configured on this device.');
  const record = JSON.parse(raw);

  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge,
      allowCredentials: [
        {
          id: base64ToBuffer(record.credentialId),
          type: 'public-key',
          transports: ['internal'],
        },
      ],
      userVerification: 'required',
      timeout: 60000,
      extensions: {
        prf: {
          eval: { first: PRF_SALT_LABEL },
        },
      },
    },
  });

  const prfFirst = assertion?.getClientExtensionResults?.()?.prf?.results?.first;
  if (!prfFirst) {
    throw new Error('Authenticator did not return PRF key material.');
  }

  const wrapKey = await deriveWrappingKeyFromPrf(new Uint8Array(prfFirst));
  const keyB64 = await decryptWithKey(record.wrappedVaultKey, wrapKey);
  return base64ToBuffer(keyB64);
}
