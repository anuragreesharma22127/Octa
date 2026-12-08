-- ============================================================================
-- OCTA — MULTI-VECTOR FRAUD INTELLIGENCE PLATFORM
-- PostgreSQL & Supabase Schema Migration with Row-Level Security (RLS)
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. PROFILES TABLE
CREATE TABLE IF NOT EXISTS public.profiles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT UNIQUE NOT NULL,
  full_name TEXT NOT NULL,
  password_hash TEXT,
  avatar_url TEXT DEFAULT '',
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'analyst', 'admin')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  email_verified BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_profiles_email ON public.profiles(email);
CREATE INDEX IF NOT EXISTS idx_profiles_role ON public.profiles(role);

-- 2. SCANS TABLE
CREATE TABLE IF NOT EXISTS public.scans (
  scan_id TEXT PRIMARY KEY,
  user_id UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
  scan_type TEXT NOT NULL CHECK (scan_type IN ('url', 'apk', 'image', 'audio', 'message')),
  target TEXT NOT NULL,
  verdict TEXT NOT NULL CHECK (verdict IN ('SAFE / NO KNOWN THREAT DETECTED', 'LOW RISK', 'SUSPICIOUS', 'HIGH RISK', 'CRITICAL')),
  trust_score INTEGER NOT NULL CHECK (trust_score >= 0 AND trust_score <= 100),
  severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  confidence TEXT NOT NULL CHECK (confidence IN ('LOW', 'MEDIUM', 'HIGH')),
  summary TEXT NOT NULL,
  technical_details JSONB NOT NULL DEFAULT '{}'::jsonb,
  recommendations JSONB NOT NULL DEFAULT '[]'::jsonb,
  sources JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scans_user_id ON public.scans(user_id);
CREATE INDEX IF NOT EXISTS idx_scans_scan_type ON public.scans(scan_type);
CREATE INDEX IF NOT EXISTS idx_scans_verdict ON public.scans(verdict);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON public.scans(created_at DESC);

-- 3. SCAN FINDINGS TABLE
CREATE TABLE IF NOT EXISTS public.scan_findings (
  finding_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id TEXT NOT NULL REFERENCES public.scans(scan_id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  source TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_findings_scan_id ON public.scan_findings(scan_id);

-- 4. THREAT REPORTS TABLE (VERIFIED EXTERNAL & CURATED INTEL)
CREATE TABLE IF NOT EXISTS public.threat_reports (
  threat_id TEXT PRIMARY KEY,
  threat_name TEXT NOT NULL,
  category TEXT NOT NULL,
  target TEXT NOT NULL,
  source TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  is_verified BOOLEAN NOT NULL DEFAULT TRUE,
  description TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threat_reports_severity ON public.threat_reports(severity);

-- 5. COMMUNITY REPORTS TABLE (USER-SUBMITTED FRAUD REPORTS)
CREATE TABLE IF NOT EXISTS public.community_reports (
  report_id TEXT PRIMARY KEY,
  user_id UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
  reporter_name TEXT NOT NULL DEFAULT 'Anonymous Reporter',
  category TEXT NOT NULL,
  target TEXT NOT NULL,
  description TEXT NOT NULL,
  evidence_reference TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'unverified', 'rejected')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_community_reports_status ON public.community_reports(status);
CREATE INDEX IF NOT EXISTS idx_community_reports_created_at ON public.community_reports(created_at DESC);

-- 6. REVIEWS & FEEDBACK TABLE
CREATE TABLE IF NOT EXISTS public.reviews (
  review_id TEXT PRIMARY KEY,
  user_id UUID REFERENCES public.profiles(id) ON DELETE SET NULL,
  user_name TEXT NOT NULL,
  user_email TEXT NOT NULL,
  overall_rating INTEGER NOT NULL CHECK (overall_rating >= 1 AND overall_rating <= 5),
  ease_of_use_rating INTEGER NOT NULL DEFAULT 5 CHECK (ease_of_use_rating >= 1 AND ease_of_use_rating <= 5),
  accuracy_rating INTEGER NOT NULL DEFAULT 5 CHECK (accuracy_rating >= 1 AND accuracy_rating <= 5),
  category TEXT NOT NULL,
  written_review TEXT NOT NULL,
  improvement_suggestions TEXT DEFAULT '',
  is_visible BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_reviews_visible_created ON public.reviews(is_visible, created_at DESC);

-- ============================================================================
-- ROW LEVEL SECURITY (RLS) POLICIES
-- ============================================================================

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scan_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threat_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.community_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.reviews ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Users can view own profile"
  ON public.profiles FOR SELECT
  USING (auth.uid() = id);

CREATE POLICY "Users can update own profile"
  ON public.profiles FOR UPDATE
  USING (auth.uid() = id)
  WITH CHECK (auth.uid() = id AND role = (SELECT role FROM public.profiles WHERE id = auth.uid()));

CREATE POLICY "Users can view own scans"
  ON public.scans FOR SELECT
  USING (auth.uid() = user_id);

CREATE POLICY "Users can insert own scans"
  ON public.scans FOR INSERT
  WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Users can delete own scans"
  ON public.scans FOR DELETE
  USING (auth.uid() = user_id);

CREATE POLICY "Users can view own scan findings"
  ON public.scan_findings FOR SELECT
  USING (
    EXISTS (
      SELECT 1 FROM public.scans s
      WHERE s.scan_id = scan_findings.scan_id AND s.user_id = auth.uid()
    )
  );

CREATE POLICY "Anyone can view threat reports"
  ON public.threat_reports FOR SELECT
  USING (true);

CREATE POLICY "Anyone can view active community reports"
  ON public.community_reports FOR SELECT
  USING (status <> 'rejected');

CREATE POLICY "Authenticated users can submit community reports"
  ON public.community_reports FOR INSERT
  WITH CHECK (auth.uid() = user_id OR user_id IS NULL);

CREATE POLICY "Anyone can view visible reviews"
  ON public.reviews FOR SELECT
  USING (is_visible = true);

CREATE POLICY "Users can insert reviews"
  ON public.reviews FOR INSERT
  WITH CHECK (auth.uid() = user_id OR user_id IS NULL);
