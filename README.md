# OCTA — Multi-Vector Fraud Intelligence Platform

OCTA is a full-stack cybersecurity and multi-vector fraud detection platform built on Next.js 15 App Router, TypeScript, Tailwind CSS v4, and the Google Gemini (`@google/genai`) server-side multimodal engine.

## Core Capabilities

1. **5 Independent Fraud Detection Vectors**:
   - **URL & Website Phishing Inspector** (`/api/scan/url`): Static lexical, brand typosquatting, IDN homograph, high-abuse TLD, and passive HTTP/TLS redirect inspection paired with Google Safe Browsing v4, VirusTotal v3, and URLhaus (abuse.ch).
   - **Android APK Static Binary & Manifest Inspector** (`/api/scan/apk`): Non-executed PKZIP header verification, `AndroidManifest.xml` & `classes.dex` presence checks, high-risk permission correlation (`READ_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `SYSTEM_ALERT_WINDOW`), and SHA-256 hash lookup.
   - **Image & Payment Receipt Forensics** (`/api/scan/image`): PNG/JPEG/WEBP header verification, editing/generative software signature detection (`Photoshop`, `Canva`, `Stable Diffusion`), EXIF stripping detection, and Gemini multimodal inspection.
   - **Call & Audio Fraud Detector** (`/api/scan/audio`): "Digital Arrest" coercion script detection, OTP/screen-sharing solicitation triggers, international prefix analysis, and audio specimen inspection.
   - **SMS, WhatsApp & Email Fraud Analyzer** (`/api/scan/message`): Urgency coercion rules, obfuscated link shortener detection, personal mobile sender verification, and inline lexical trigger highlighting.

2. **Standardized Trust Score Methodology**:
   - `0–20`: **CRITICAL**
   - `21–40`: **HIGH RISK**
   - `41–60`: **SUSPICIOUS**
   - `61–80`: **LOW RISK**
   - `81–100`: **SAFE / NO KNOWN THREAT DETECTED**

3. **Authentication, RBAC & Persistent Storage**:
   - PBKDF2-SHA512 salted password hashing and HMAC-SHA256 signed `HttpOnly` session cookies (`octa_session_token`) + Bearer token support for Capacitor Android clients.
   - Pre-seeded RBAC accounts (`admin@octa-security.io` / `AdminOcta#2026` and `aarav.mehta@octa-security.io` / `OctaShield#2025`).
   - Full PostgreSQL / Supabase migration with Row-Level Security (`supabase/migrations/001_octa_schema.sql`) and automatic persistent local JSON database fallback (`.octa-data/database.json`).
