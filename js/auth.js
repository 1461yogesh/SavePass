/**
 * SavePass — Authentication, Profile & Vault Recovery Helpers
 */
import { supabase, supabaseConfigured } from './supabase.js';
import { routeUrl, absoluteRouteUrl } from './config.js';
import { clearMasterKey } from './encryption.js';

// ─── ROUTE GUARDS ─────────────────────────────────────────────────────────────

export async function requireAuth() {
  if (!supabaseConfigured) {
    document.body.classList.remove('auth-pending');
    return null;
  }

  try {
    const { data: { session }, error } = await supabase.auth.getSession();
    if (error || !session) {
      window.location.replace(routeUrl('login/'));
      return null;
    }

    document.body.classList.remove('auth-pending');

    supabase.auth.onAuthStateChange((event, currentSession) => {
      if (event === 'SIGNED_OUT' || !currentSession) {
        clearMasterKey();
        window.location.replace(routeUrl('login/'));
      }
    });

    return session;
  } catch (err) {
    console.error('Auth verification error:', err);
    window.location.replace(routeUrl('login/'));
    return null;
  }
}

export async function redirectIfAuthenticated() {
  if (!supabaseConfigured) {
    document.body.classList.remove('auth-pending');
    return false;
  }

  try {
    const { data: { session } } = await supabase.auth.getSession();
    if (session) {
      window.location.replace(routeUrl('dashboard/'));
      return true;
    }
  } catch (err) {
    console.error('Session check error:', err);
  }

  document.body.classList.remove('auth-pending');
  return false;
}

export async function requireRecoverySession() {
  if (!supabaseConfigured) {
    document.body.classList.remove('auth-pending');
    return false;
  }

  try {
    const { data: { session } } = await supabase.auth.getSession();
    const hasRecoveryToken =
      window.location.hash.includes('type=recovery') ||
      window.location.search.includes('code=');

    if (!session && !hasRecoveryToken) {
      window.location.replace(routeUrl('forgot-password/'));
      return false;
    }

    supabase.auth.onAuthStateChange((event) => {
      if (event === 'SIGNED_OUT') {
        window.location.replace(routeUrl('login/'));
      }
    });

    document.body.classList.remove('auth-pending');
    return true;
  } catch (err) {
    console.error('Recovery check error:', err);
    window.location.replace(routeUrl('forgot-password/'));
    return false;
  }
}

// ─── AUTH ACTIONS ─────────────────────────────────────────────────────────────

export async function signInUser(email, password) {
  const { data, error } = await supabase.auth.signInWithPassword({
    email: email.trim(),
    password,
  });
  if (error) throw error;
  return data;
}

export async function signUpUser(email, password, fullName = '') {
  const { data, error } = await supabase.auth.signUp({
    email: email.trim(),
    password,
    options: {
      data: { full_name: fullName.trim() },
      emailRedirectTo: absoluteRouteUrl('dashboard/'),
    },
  });
  if (error) throw error;
  return data;
}

export async function signInWithGoogle() {
  const { data, error } = await supabase.auth.signInWithOAuth({
    provider: 'google',
    options: {
      redirectTo: absoluteRouteUrl('dashboard/'),
      queryParams: {
        access_type: 'offline',
        prompt: 'select_account',
      },
    },
  });
  if (error) throw error;
  return data;
}

export async function sendPasswordReset(email) {
  const { data, error } = await supabase.auth.resetPasswordForEmail(email.trim(), {
    redirectTo: absoluteRouteUrl('update-password/'),
  });
  if (error) throw error;
  return data;
}

export async function updateUserPassword(newPassword) {
  const { data, error } = await supabase.auth.updateUser({
    password: newPassword,
  });
  if (error) throw error;
  return data;
}

export async function signOutUser() {
  clearMasterKey();
  try {
    const { error } = await supabase.auth.signOut();
    if (error) throw error;
  } catch (err) {
    console.error('Sign-out error:', err.message);
  } finally {
    window.location.replace(routeUrl('login/'));
  }
}

// ─── PROFILE & KEY-WRAPPING STORAGE ───────────────────────────────────────────

export async function getOrCreateProfile(user) {
  const { data, error } = await supabase
    .from('profiles')
    .select('*')
    .eq('id', user.id)
    .maybeSingle();

  if (error) throw error;
  if (data) return data;

  const fullName =
    user.user_metadata?.full_name ||
    user.user_metadata?.name ||
    '';

  const { data: created, error: insertError } = await supabase
    .from('profiles')
    .upsert({
      id: user.id,
      email: user.email,
      full_name: fullName,
    })
    .select()
    .single();

  if (insertError) throw insertError;
  return created;
}

export async function saveVaultSetup(userId, fields) {
  const { data, error } = await supabase
    .from('profiles')
    .upsert({
      id: userId,
      vault_salt: fields.vaultSalt,
      wrapped_key_passphrase: fields.wrappedKeyPassphrase,
      recovery_salt: fields.recoverySalt,
      wrapped_key_recovery: fields.wrappedKeyRecovery,
      security_questions: fields.securityQuestions || null,
      security_salt: fields.securitySalt || null,
      wrapped_key_security: fields.wrappedKeySecurity || null,
      vault_verifier: fields.vaultVerifier,
      master_passphrase_hint: fields.hint?.trim() || null,
      has_vault: true,
    })
    .select()
    .single();

  if (error) throw error;
  return data;
}

export async function updateProfileFields(userId, updates) {
  const { data, error } = await supabase
    .from('profiles')
    .update(updates)
    .eq('id', userId)
    .select()
    .single();

  if (error) throw error;
  return data;
}

/**
 * Permanently wipes all encrypted credentials and resets vault key metadata
 * so the user can initialize a brand-new vault on the same account.
 */
export async function resetUserVault(userId) {
  const { error: delError } = await supabase
    .from('credentials')
    .delete()
    .eq('user_id', userId);
  if (delError) throw delError;

  const { data, error: profError } = await supabase
    .from('profiles')
    .update({
      vault_salt: null,
      wrapped_key_passphrase: null,
      recovery_salt: null,
      wrapped_key_recovery: null,
      security_questions: null,
      security_salt: null,
      wrapped_key_security: null,
      vault_verifier: null,
      master_passphrase_hint: null,
      has_vault: false,
    })
    .eq('id', userId)
    .select()
    .single();

  if (profError) throw profError;
  return data;
}
