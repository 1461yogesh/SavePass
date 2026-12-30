-- ============================================================
-- SavePass v4.0 — Hardened Supabase Database Schema
-- Zero-Knowledge Key Wrapping + Least-Privilege RLS
-- ============================================================
-- Run this entire script in: Supabase Dashboard -> SQL Editor
-- ============================================================

-- 1. PROFILES TABLE
CREATE TABLE IF NOT EXISTS public.profiles (
  id                       UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email                    TEXT,
  full_name                TEXT,

  -- Key-wrapped Vault Key (DEK) copies — server NEVER sees plaintext keys or passphrase
  vault_salt               TEXT,          -- Base64 random 32-byte PBKDF2 salt for Master Passphrase
  wrapped_key_passphrase   TEXT,          -- Vault Key encrypted by Master Passphrase KEK

  recovery_salt            TEXT,          -- Base64 random 32-byte PBKDF2 salt for Recovery Key
  wrapped_key_recovery     TEXT,          -- Vault Key encrypted by Recovery Key KEK

  security_questions       JSONB,         -- Array of 2-3 { question } objects (NO answers stored)
  security_salt            TEXT,          -- Base64 random 32-byte PBKDF2 salt for Security Answers
  wrapped_key_security     TEXT,          -- Vault Key encrypted by Security Answers KEK

  vault_verifier           TEXT,          -- Verification token encrypted with the Vault Key itself
  master_passphrase_hint   TEXT CHECK (char_length(master_passphrase_hint) <= 200),
  has_vault                BOOLEAN DEFAULT FALSE,
  created_at               TIMESTAMPTZ DEFAULT NOW(),
  updated_at               TIMESTAMPTZ DEFAULT NOW()
);

-- Safe migrations if upgrading from earlier versions
ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS wrapped_key_passphrase TEXT;
ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS recovery_salt TEXT;
ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS wrapped_key_recovery TEXT;
ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS security_questions JSONB;
ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS security_salt TEXT;
ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS wrapped_key_security TEXT;

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "profiles_select_own" ON public.profiles;
CREATE POLICY "profiles_select_own"
  ON public.profiles FOR SELECT
  USING (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_insert_own" ON public.profiles;
CREATE POLICY "profiles_insert_own"
  ON public.profiles FOR INSERT
  WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_update_own" ON public.profiles;
CREATE POLICY "profiles_update_own"
  ON public.profiles FOR UPDATE
  USING (auth.uid() = id)
  WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "profiles_delete_own" ON public.profiles;
CREATE POLICY "profiles_delete_own"
  ON public.profiles FOR DELETE
  USING (auth.uid() = id);

-- 2. CREDENTIALS TABLE
CREATE TABLE IF NOT EXISTS public.credentials (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id            UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  title              TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
  username           TEXT CHECK (char_length(username) <= 255),
  encrypted_password    TEXT CHECK (char_length(encrypted_password) <= 16384),
  encrypted_totp_secret TEXT CHECK (char_length(encrypted_totp_secret) <= 4096),
  url                TEXT CHECK (char_length(url) <= 2048),
  category           TEXT DEFAULT 'Login' CHECK (category IN ('Login', 'Banking', 'Card', 'WiFi', 'API', 'Note', 'Other')),
  notes              TEXT CHECK (char_length(notes) <= 32768),
  favorite           BOOLEAN DEFAULT FALSE,
  created_at         TIMESTAMPTZ DEFAULT NOW(),
  updated_at         TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE public.credentials ADD COLUMN IF NOT EXISTS encrypted_totp_secret TEXT;

CREATE INDEX IF NOT EXISTS idx_credentials_user_id ON public.credentials(user_id);
CREATE INDEX IF NOT EXISTS idx_credentials_category ON public.credentials(user_id, category);
CREATE INDEX IF NOT EXISTS idx_credentials_favorite ON public.credentials(user_id, favorite);

ALTER TABLE public.credentials ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "credentials_select_own" ON public.credentials;
CREATE POLICY "credentials_select_own"
  ON public.credentials FOR SELECT
  USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "credentials_insert_own" ON public.credentials;
CREATE POLICY "credentials_insert_own"
  ON public.credentials FOR INSERT
  WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "credentials_update_own" ON public.credentials;
CREATE POLICY "credentials_update_own"
  ON public.credentials FOR UPDATE
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "credentials_delete_own" ON public.credentials;
CREATE POLICY "credentials_delete_own"
  ON public.credentials FOR DELETE
  USING (auth.uid() = user_id);

-- 3. ACTIVITY LOGS TABLE (Append-only per user: no UPDATE/DELETE policies)
CREATE TABLE IF NOT EXISTS public.activity_logs (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  action        TEXT NOT NULL CHECK (char_length(action) <= 80),
  credential_id UUID REFERENCES public.credentials(id) ON DELETE SET NULL,
  user_agent    TEXT CHECK (char_length(user_agent) <= 300),
  created_at    TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_activity_logs_user_id ON public.activity_logs(user_id);

ALTER TABLE public.activity_logs ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "activity_logs_select_own" ON public.activity_logs;
CREATE POLICY "activity_logs_select_own"
  ON public.activity_logs FOR SELECT
  USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "activity_logs_insert_own" ON public.activity_logs;
CREATE POLICY "activity_logs_insert_own"
  ON public.activity_logs FOR INSERT
  WITH CHECK (auth.uid() = user_id);

-- 4. AUTO-UPDATE TIMESTAMPS (Hardened search_path)
CREATE OR REPLACE FUNCTION public.update_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS profiles_updated_at ON public.profiles;
CREATE TRIGGER profiles_updated_at
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.update_updated_at();

DROP TRIGGER IF EXISTS credentials_updated_at ON public.credentials;
CREATE TRIGGER credentials_updated_at
  BEFORE UPDATE ON public.credentials
  FOR EACH ROW EXECUTE FUNCTION public.update_updated_at();

-- 5. AUTO-CREATE PROFILE ON SIGNUP (SECURITY DEFINER + pinned search_path)
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  INSERT INTO public.profiles (id, email, full_name)
  VALUES (
    NEW.id,
    NEW.email,
    COALESCE(NEW.raw_user_meta_data->>'full_name', NEW.raw_user_meta_data->>'name', '')
  )
  ON CONFLICT (id) DO NOTHING;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

-- 6. LEAST-PRIVILEGE GRANTS (Revoke anon access to user tables)
REVOKE ALL ON public.profiles FROM anon;
REVOKE ALL ON public.credentials FROM anon;
REVOKE ALL ON public.activity_logs FROM anon;

GRANT USAGE ON SCHEMA public TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.profiles TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.credentials TO authenticated;
GRANT SELECT, INSERT ON public.activity_logs TO authenticated;
