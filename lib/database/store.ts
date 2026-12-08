import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { StandardizedScanReport } from '@/lib/octa-core';

export interface UserProfileRecord {
  id: string;
  email: string;
  fullName: string;
  passwordHash: string;
  passwordSalt: string;
  avatarUrl: string;
  role: 'user' | 'analyst' | 'admin';
  status: 'active' | 'suspended';
  emailVerified: boolean;
  createdAt: string;
  updatedAt: string;
  resetToken?: string | null;
  resetTokenExpiresAt?: string | null;
}

export interface PublicUserProfile {
  id: string;
  email: string;
  fullName: string;
  avatarUrl: string;
  role: 'user' | 'analyst' | 'admin';
  status: 'active' | 'suspended';
  emailVerified: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface ThreatIntelFeedItem {
  threatId: string;
  threatName: string;
  category: string;
  target: string;
  source: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  isVerified: boolean;
  description: string;
  updatedAt: string;
}

export interface CommunityReportRecord {
  reportId: string;
  userId: string | null;
  reporterName: string;
  category: string;
  target: string;
  description: string;
  evidenceReference: string;
  status: 'pending' | 'verified' | 'unverified' | 'rejected';
  timestamp: string;
}

export interface FeedbackReviewRecord {
  reviewId: string;
  userId: string | null;
  userName: string;
  userEmail: string;
  overallRating: number;
  easeOfUseRating: number;
  accuracyRating: number;
  category: string;
  writtenReview: string;
  improvementSuggestions: string;
  isVisible: boolean;
  timestamp: string;
}

interface DatabaseSchema {
  profiles: UserProfileRecord[];
  scans: StandardizedScanReport[];
  threatReports: ThreatIntelFeedItem[];
  communityReports: CommunityReportRecord[];
  reviews: FeedbackReviewRecord[];
}

const DB_DIR = path.join(process.cwd(), '.octa-data');
const DB_FILE = path.join(DB_DIR, 'database.json');
const TMP_DB_DIR = path.join('/tmp', '.octa-data');
const TMP_DB_FILE = path.join(TMP_DB_DIR, 'database.json');

declare global {
  var __octaDbMemoryCache: DatabaseSchema | undefined;
}

function hashPassword(password: string, salt?: string): { hash: string; salt: string } {
  const actualSalt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.pbkdf2Sync(password, actualSalt, 100000, 64, 'sha512').toString('hex');
  return { hash, salt: actualSalt };
}

export function verifyPassword(password: string, storedHash: string, storedSalt: string): boolean {
  const { hash } = hashPassword(password, storedSalt);
  try {
    return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(storedHash, 'hex'));
  } catch {
    return false;
  }
}

function getAuthSecret(): string {
  return (
    process.env.OCTA_AUTH_SECRET ||
    process.env.GEMINI_API_KEY ||
    'octa-enterprise-default-hmac-secret-key-2026'
  );
}

export function createSessionToken(user: PublicUserProfile): string {
  const payload = {
    sub: user.id,
    email: user.email,
    role: user.role,
    exp: Date.now() + 1000 * 60 * 60 * 24 * 7,
  };
  const base64Payload = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signature = crypto
    .createHmac('sha256', getAuthSecret())
    .update(base64Payload)
    .digest('base64url');
  return `${base64Payload}.${signature}`;
}

export function verifySessionToken(token?: string | null): {
  sub: string;
  email: string;
  role: 'user' | 'analyst' | 'admin';
} | null {
  if (!token || !token.includes('.')) return null;
  const [base64Payload, signature] = token.split('.');
  if (!base64Payload || !signature) return null;

  const expectedSig = crypto
    .createHmac('sha256', getAuthSecret())
    .update(base64Payload)
    .digest('base64url');

  try {
    if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expectedSig))) {
      return null;
    }
    const payload = JSON.parse(Buffer.from(base64Payload, 'base64url').toString('utf8'));
    if (!payload.exp || Date.now() > payload.exp) {
      return null;
    }
    return {
      sub: payload.sub,
      email: payload.email,
      role: payload.role,
    };
  } catch {
    return null;
  }
}

export function isSupabaseConfigured(): boolean {
  return Boolean(
    process.env.SUPABASE_URL?.trim() &&
      (process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() || process.env.SUPABASE_ANON_KEY?.trim())
  );
}

function createInitialSeedDatabase(): DatabaseSchema {
  const adminCreds = hashPassword('AdminOcta#2026');
  const analystCreds = hashPassword('OctaShield#2025');

  const adminId = '00000000-0000-4000-8000-000000000001';
  const analystId = '00000000-0000-4000-8000-000000000002';

  const now = Date.now();

  return {
    profiles: [
      {
        id: adminId,
        email: 'admin@octa-security.io',
        fullName: 'Anurag Sharma (Octa Admin)',
        passwordHash: adminCreds.hash,
        passwordSalt: adminCreds.salt,
        avatarUrl: '',
        role: 'admin',
        status: 'active',
        emailVerified: true,
        createdAt: new Date(now - 1000 * 60 * 60 * 24 * 30).toISOString(),
        updatedAt: new Date(now - 1000 * 60 * 60 * 2).toISOString(),
      },
      {
        id: analystId,
        email: 'aarav.mehta@octa-security.io',
        fullName: 'Aarav Mehta',
        passwordHash: analystCreds.hash,
        passwordSalt: analystCreds.salt,
        avatarUrl: '',
        role: 'analyst',
        status: 'active',
        emailVerified: true,
        createdAt: new Date(now - 1000 * 60 * 60 * 24 * 14).toISOString(),
        updatedAt: new Date(now - 1000 * 60 * 60).toISOString(),
      },
    ],
    scans: [
      {
        success: true,
        scanId: 'OCTA-URL-849201',
        scanType: 'url',
        target: 'https://secure-bank-verification-example.com',
        verdict: 'CRITICAL',
        trustScore: 16,
        severity: 'CRITICAL',
        confidence: 'HIGH',
        summary: 'High-confidence credential harvesting & multi-hyphen financial phishing URL identified.',
        findings: [
          {
            title: 'Multi-Token Credential Harvesting Lexical Pattern',
            description:
              'Hostname combines high-risk financial/authentication lures (secure, bank, verification) with 3 hyphens.',
            severity: 'CRITICAL',
            source: 'Lexical Phishing Classifier',
          },
          {
            title: 'Deceptive Financial Portal Impersonation',
            description:
              'Domain structure mimics an institutional netbanking verification gateway outside official banking domains.',
            severity: 'HIGH',
            source: 'Static URL Heuristic Engine',
          },
        ],
        technicalDetails: {
          protocol: 'HTTPS',
          hostname: 'secure-bank-verification-example.com',
          hyphenCount: 3,
          isHttps: true,
        },
        recommendations: [
          'Do not enter credentials, OTPs, netbanking passwords, or card CVV numbers on this URL.',
          'Verify the website through your bank’s official domain or mobile app.',
          'Report financial fraud through India’s 1930 helpline or cybercrime.gov.in.',
        ],
        sources: ['Static URL Heuristic Engine', 'Lexical Phishing Classifier'],
        timestamp: new Date(now - 1000 * 60 * 42).toISOString(),
        userId: analystId,
      },
      {
        success: true,
        scanId: 'OCTA-APK-773190',
        scanType: 'apk',
        target: 'SBI_KYC_QuickUpdate_v4.2.apk',
        verdict: 'CRITICAL',
        trustScore: 12,
        severity: 'CRITICAL',
        confidence: 'HIGH',
        summary: 'Malicious sideloaded KYC package pattern requesting SMS interception and Accessibility control.',
        findings: [
          {
            title: 'Suspicious Financial / KYC Sideloaded Package Pattern',
            description:
              'Package identifier "SBI_KYC_QuickUpdate_v4.2.apk" mimics a banking KYC utility distributed via sideloading lures.',
            severity: 'CRITICAL',
            source: 'APK Threat Signature Heuristics',
          },
          {
            title: 'High-Risk Android Permission: READ_SMS & BIND_ACCESSIBILITY_SERVICE',
            description:
              'Allows silent interception of incoming banking 2FA SMS messages and screen-scraping of UPI PIN pads.',
            severity: 'CRITICAL',
            source: 'Static APK Manifest & Binary Inspector',
          },
        ],
        technicalDetails: {
          fileName: 'SBI_KYC_QuickUpdate_v4.2.apk',
          sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
          detectedPermissions: [
            'android.permission.READ_SMS',
            'android.permission.BIND_ACCESSIBILITY_SERVICE',
          ],
        },
        recommendations: [
          'Never sideload APK files received over WhatsApp, SMS, or Telegram.',
          'If installed, enable Airplane Mode, revoke Accessibility permissions, and uninstall immediately.',
        ],
        sources: ['Static APK Manifest & Binary Inspector', 'APK Threat Signature Heuristics'],
        timestamp: new Date(now - 1000 * 60 * 110).toISOString(),
        userId: analystId,
      },
      {
        success: true,
        scanId: 'OCTA-URL-612044',
        scanType: 'url',
        target: 'https://npci.org.in',
        verdict: 'SAFE / NO KNOWN THREAT DETECTED',
        trustScore: 96,
        severity: 'LOW',
        confidence: 'HIGH',
        summary: 'No phishing, typosquatting, or transport anomalies detected on official institutional domain.',
        findings: [
          {
            title: 'Encrypted HTTPS Transport Verified',
            description: 'Target uses standard HTTPS transport with an official institutional hostname.',
            severity: 'LOW',
            source: 'Static URL Heuristic Engine',
          },
        ],
        technicalDetails: {
          protocol: 'HTTPS',
          hostname: 'npci.org.in',
          hyphenCount: 0,
          isHttps: true,
        },
        recommendations: [
          'Always verify the browser address bar matches the exact official domain before signing in.',
        ],
        sources: ['Static URL Heuristic Engine'],
        timestamp: new Date(now - 1000 * 60 * 240).toISOString(),
        userId: adminId,
      },
    ],
    threatReports: [
      {
        threatId: 'OCTA-INTEL-9104',
        threatName: 'Ephemeral Netbanking KYC Phishing Cluster',
        category: 'Phishing Campaign',
        target: 'https://secure-bank-verification-example.com',
        source: 'OCTA Threat Lab (Verified)',
        severity: 'CRITICAL',
        isVerified: true,
        description:
          'Multi-hyphen typosquatted netbanking portal harvesting OTPs and customer IDs via deceptive KYC expiration banners.',
        updatedAt: new Date(now - 1000 * 60 * 18).toISOString(),
      },
      {
        threatId: 'OCTA-INTEL-9098',
        threatName: 'Sideloaded Banking Trojan (SBI_KYC_QuickUpdate.apk)',
        category: 'Malicious Android APK',
        target: 'SBI_KYC_QuickUpdate_v4.2.apk',
        source: 'OCTA Mobile Forensics (Verified)',
        severity: 'CRITICAL',
        isVerified: true,
        description:
          'Unsigned Android APK requesting READ_SMS and BIND_ACCESSIBILITY_SERVICE to intercept 2FA OTPs.',
        updatedAt: new Date(now - 1000 * 60 * 48).toISOString(),
      },
      {
        threatId: 'OCTA-INTEL-9072',
        threatName: '"Digital Arrest" IVR & Skype Coercion Script',
        category: 'Voice & Call Scam',
        target: '+91 98920-04419',
        source: 'I4C / 1930 Advisory Feed (Verified)',
        severity: 'CRITICAL',
        isVerified: true,
        description:
          'Automated IVR funnel impersonating customs and cyber-crime officials with fraudulent arrest warrants.',
        updatedAt: new Date(now - 1000 * 60 * 95).toISOString(),
      },
    ],
    communityReports: [
      {
        reportId: 'OCTA-COMM-4410',
        userId: analystId,
        reporterName: 'Aarav Mehta',
        category: 'Fraudulent Website',
        target: 'https://pan-aadhaar-link-portal.top',
        description:
          'Received SMS claiming PAN card will be deactivated today unless updated on this .top domain.',
        evidenceReference: 'SMS header + URL screenshot',
        status: 'verified',
        timestamp: new Date(now - 1000 * 60 * 75).toISOString(),
      },
      {
        reportId: 'OCTA-COMM-4418',
        userId: null,
        reporterName: 'Community Member',
        category: 'Fake Payment Request',
        target: 'UPI_Receipt_UTR_409188210492.png',
        description:
          'Buyer sent a forged ₹48,500 UPI screenshot with mismatched font kerning on the amount line.',
        evidenceReference: 'UPI_Receipt_UTR_409188210492.png',
        status: 'pending',
        timestamp: new Date(now - 1000 * 60 * 30).toISOString(),
      },
    ],
    reviews: [
      {
        reviewId: 'OCTA-REV-8821',
        userId: analystId,
        userName: 'Aarav Mehta',
        userEmail: 'aarav.mehta@octa-security.io',
        overallRating: 5,
        easeOfUseRating: 5,
        accuracyRating: 5,
        category: 'Fraud Detection Accuracy',
        writtenReview:
          'Flagged an ephemeral netbanking phishing link and explained the lexical and transport indicators clearly enough to share directly with non-technical stakeholders.',
        improvementSuggestions: 'Add bulk CSV URL upload for SOC batch triage.',
        isVisible: true,
        timestamp: new Date(now - 1000 * 60 * 120).toISOString(),
      },
      {
        reviewId: 'OCTA-REV-8814',
        userId: adminId,
        userName: 'Priya Nair',
        userEmail: 'priya.nair@octa-security.io',
        overallRating: 5,
        easeOfUseRating: 5,
        accuracyRating: 4,
        category: 'User Experience',
        writtenReview:
          'The unified 5-vector workstation and standardized trust score reports save significant time when investigating suspicious APK packages and SMS lures.',
        improvementSuggestions: 'Include dark/light theme persistence across devices.',
        isVisible: true,
        timestamp: new Date(now - 1000 * 60 * 340).toISOString(),
      },
    ],
  };
}

function normalizeDb(parsed: Partial<DatabaseSchema>): DatabaseSchema {
  return {
    profiles: Array.isArray(parsed.profiles) ? parsed.profiles : [],
    scans: Array.isArray(parsed.scans) ? parsed.scans : [],
    threatReports: Array.isArray(parsed.threatReports) ? parsed.threatReports : [],
    communityReports: Array.isArray(parsed.communityReports) ? parsed.communityReports : [],
    reviews: Array.isArray(parsed.reviews) ? parsed.reviews : [],
  };
}

function readDb(): DatabaseSchema {
  try {
    if (fs.existsSync(DB_FILE)) {
      const parsed = normalizeDb(JSON.parse(fs.readFileSync(DB_FILE, 'utf8')));
      globalThis.__octaDbMemoryCache = parsed;
      return parsed;
    }
    if (fs.existsSync(TMP_DB_FILE)) {
      const parsed = normalizeDb(JSON.parse(fs.readFileSync(TMP_DB_FILE, 'utf8')));
      globalThis.__octaDbMemoryCache = parsed;
      return parsed;
    }
    if (globalThis.__octaDbMemoryCache) {
      return globalThis.__octaDbMemoryCache;
    }
    const seed = createInitialSeedDatabase();
    globalThis.__octaDbMemoryCache = seed;
    writeDb(seed);
    return seed;
  } catch {
    if (!globalThis.__octaDbMemoryCache) {
      globalThis.__octaDbMemoryCache = createInitialSeedDatabase();
    }
    return globalThis.__octaDbMemoryCache;
  }
}

function writeDb(data: DatabaseSchema): void {
  globalThis.__octaDbMemoryCache = data;
  try {
    if (!fs.existsSync(DB_DIR)) {
      fs.mkdirSync(DB_DIR, { recursive: true });
    }
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf8');
    return;
  } catch {
    // Workspace root is read-only in production containers; fall back to /tmp
  }
  try {
    if (!fs.existsSync(TMP_DB_DIR)) {
      fs.mkdirSync(TMP_DB_DIR, { recursive: true });
    }
    fs.writeFileSync(TMP_DB_FILE, JSON.stringify(data, null, 2), 'utf8');
  } catch {
    // Retained in globalThis.__octaDbMemoryCache
  }
}

export function toPublicProfile(record: UserProfileRecord): PublicUserProfile {
  return {
    id: record.id,
    email: record.email,
    fullName: record.fullName,
    avatarUrl: record.avatarUrl,
    role: record.role,
    status: record.status,
    emailVerified: record.emailVerified,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
}

export const OctaStore = {
  getStorageMode(): 'supabase_configured' | 'local_persistent_db' {
    return isSupabaseConfigured() ? 'supabase_configured' : 'local_persistent_db';
  },

  findUserByEmail(email: string): UserProfileRecord | undefined {
    const db = readDb();
    const clean = email.trim().toLowerCase();
    return db.profiles.find((u) => u.email.toLowerCase() === clean);
  },

  findUserById(userId: string): UserProfileRecord | undefined {
    const db = readDb();
    return db.profiles.find((u) => u.id === userId);
  },

  registerUser(input: {
    fullName: string;
    email: string;
    password: string;
  }): PublicUserProfile {
    const db = readDb();
    const cleanEmail = input.email.trim().toLowerCase();
    if (db.profiles.some((u) => u.email.toLowerCase() === cleanEmail)) {
      throw new Error('An account with this email address already exists.');
    }

    const { hash, salt } = hashPassword(input.password);
    const now = new Date().toISOString();
    const newUser: UserProfileRecord = {
      id: crypto.randomUUID(),
      email: cleanEmail,
      fullName: input.fullName.trim(),
      passwordHash: hash,
      passwordSalt: salt,
      avatarUrl: '',
      role: 'user',
      status: 'active',
      emailVerified: true,
      createdAt: now,
      updatedAt: now,
    };

    db.profiles.push(newUser);
    writeDb(db);
    return toPublicProfile(newUser);
  },

  authenticateUser(email: string, password: string): PublicUserProfile {
    const user = this.findUserByEmail(email);
    if (!user) {
      throw new Error('Invalid email address or password.');
    }
    if (user.status === 'suspended') {
      throw new Error('This account has been suspended by an administrator.');
    }
    if (!verifyPassword(password, user.passwordHash, user.passwordSalt)) {
      throw new Error('Invalid email address or password.');
    }
    return toPublicProfile(user);
  },

  createPasswordResetToken(email: string): { resetToken: string; expiresAt: string } | null {
    const db = readDb();
    const clean = email.trim().toLowerCase();
    const user = db.profiles.find((u) => u.email.toLowerCase() === clean);
    if (!user) return null;

    const resetToken = `OCTA-RST-${crypto.randomBytes(12).toString('hex').toUpperCase()}`;
    const expiresAt = new Date(Date.now() + 1000 * 60 * 30).toISOString();
    user.resetToken = resetToken;
    user.resetTokenExpiresAt = expiresAt;
    user.updatedAt = new Date().toISOString();
    writeDb(db);
    return { resetToken, expiresAt };
  },

  resetPasswordWithToken(token: string, newPassword: string): PublicUserProfile {
    const db = readDb();
    const cleanToken = token.trim();
    const user = db.profiles.find((u) => u.resetToken === cleanToken);
    if (
      !user ||
      !user.resetTokenExpiresAt ||
      Date.now() > new Date(user.resetTokenExpiresAt).getTime()
    ) {
      throw new Error('Invalid or expired password reset token.');
    }
    const { hash, salt } = hashPassword(newPassword);
    user.passwordHash = hash;
    user.passwordSalt = salt;
    user.resetToken = null;
    user.resetTokenExpiresAt = null;
    user.updatedAt = new Date().toISOString();
    writeDb(db);
    return toPublicProfile(user);
  },

  updateUserProfile(
    userId: string,
    updates: {
      fullName?: string;
      avatarUrl?: string;
      currentPassword?: string;
      newPassword?: string;
    }
  ): PublicUserProfile {
    const db = readDb();
    const user = db.profiles.find((u) => u.id === userId);
    if (!user) {
      throw new Error('User account not found.');
    }

    if (typeof updates.fullName === 'string' && updates.fullName.trim().length >= 2) {
      user.fullName = updates.fullName.trim();
    }
    if (typeof updates.avatarUrl === 'string') {
      user.avatarUrl = updates.avatarUrl.trim();
    }
    if (updates.newPassword) {
      if (
        !updates.currentPassword ||
        !verifyPassword(updates.currentPassword, user.passwordHash, user.passwordSalt)
      ) {
        throw new Error('Current password is incorrect.');
      }
      if (updates.newPassword.length < 8) {
        throw new Error('New password must be at least 8 characters long.');
      }
      const { hash, salt } = hashPassword(updates.newPassword);
      user.passwordHash = hash;
      user.passwordSalt = salt;
    }

    user.updatedAt = new Date().toISOString();
    writeDb(db);
    return toPublicProfile(user);
  },

  saveScanReport(report: StandardizedScanReport): StandardizedScanReport {
    const db = readDb();
    db.scans = [report, ...db.scans.filter((s) => s.scanId !== report.scanId)].slice(0, 500);
    writeDb(db);
    return report;
  },

  getUserScans(userId?: string | null): StandardizedScanReport[] {
    const db = readDb();
    if (userId) {
      return db.scans.filter((s) => s.userId === userId || !s.userId);
    }
    return db.scans;
  },

  getAllScans(): StandardizedScanReport[] {
    const db = readDb();
    return db.scans;
  },

  deleteScan(scanId: string, userId?: string | null, isAdmin = false): boolean {
    const db = readDb();
    const before = db.scans.length;
    db.scans = db.scans.filter((s) => {
      if (s.scanId !== scanId) return true;
      if (isAdmin) return false;
      if (!s.userId || s.userId === userId) return false;
      return true;
    });
    const deleted = db.scans.length < before;
    if (deleted) writeDb(db);
    return deleted;
  },

  getThreatIntelFeed(): {
    verifiedThreats: ThreatIntelFeedItem[];
    communityReports: CommunityReportRecord[];
  } {
    const db = readDb();
    return {
      verifiedThreats: db.threatReports,
      communityReports: db.communityReports.filter((c) => c.status !== 'rejected'),
    };
  },

  addCommunityReport(input: {
    userId: string | null;
    reporterName: string;
    category: string;
    target: string;
    description: string;
    evidenceReference?: string;
  }): CommunityReportRecord {
    const db = readDb();
    const record: CommunityReportRecord = {
      reportId: `OCTA-COMM-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      userId: input.userId,
      reporterName: input.reporterName.trim() || 'Community Member',
      category: input.category.trim(),
      target: input.target.trim(),
      description: input.description.trim(),
      evidenceReference: (input.evidenceReference || '').trim(),
      status: 'pending',
      timestamp: new Date().toISOString(),
    };
    db.communityReports = [record, ...db.communityReports].slice(0, 200);
    writeDb(db);
    return record;
  },

  getVisibleReviews(): Array<Omit<FeedbackReviewRecord, 'userEmail'>> {
    const db = readDb();
    return db.reviews
      .filter((r) => r.isVisible)
      .map((r) => ({
        reviewId: r.reviewId,
        userId: r.userId,
        userName: r.userName,
        overallRating: r.overallRating,
        easeOfUseRating: r.easeOfUseRating,
        accuracyRating: r.accuracyRating,
        category: r.category,
        writtenReview: r.writtenReview,
        improvementSuggestions: r.improvementSuggestions,
        isVisible: r.isVisible,
        timestamp: r.timestamp,
      }));
  },

  addReview(input: {
    userId: string | null;
    userName: string;
    userEmail: string;
    overallRating: number;
    easeOfUseRating: number;
    accuracyRating: number;
    category: string;
    writtenReview: string;
    improvementSuggestions?: string;
  }): FeedbackReviewRecord {
    const db = readDb();

    const recentDuplicate = db.reviews.find(
      (r) =>
        r.userEmail.toLowerCase() === input.userEmail.trim().toLowerCase() &&
        r.writtenReview.trim() === input.writtenReview.trim() &&
        Date.now() - new Date(r.timestamp).getTime() < 60000
    );
    if (recentDuplicate) {
      throw new Error('Duplicate review detected. Your feedback has already been recorded.');
    }

    const record: FeedbackReviewRecord = {
      reviewId: `OCTA-REV-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      userId: input.userId,
      userName: input.userName.trim(),
      userEmail: input.userEmail.trim().toLowerCase(),
      overallRating: Math.max(1, Math.min(5, Math.round(input.overallRating))),
      easeOfUseRating: Math.max(1, Math.min(5, Math.round(input.easeOfUseRating || 5))),
      accuracyRating: Math.max(1, Math.min(5, Math.round(input.accuracyRating || 5))),
      category: input.category.trim(),
      writtenReview: input.writtenReview.trim(),
      improvementSuggestions: (input.improvementSuggestions || '').trim(),
      isVisible: true,
      timestamp: new Date().toISOString(),
    };

    db.reviews = [record, ...db.reviews].slice(0, 200);
    writeDb(db);
    return record;
  },

  getFeedbackSummary() {
    const db = readDb();
    const visible = db.reviews.filter((r) => r.isVisible);
    const distribution: Record<number, number> = { 1: 0, 2: 0, 3: 0, 4: 0, 5: 0 };

    if (visible.length === 0) {
      return {
        averageRating: 0,
        easeOfUseAvg: 0,
        accuracyAvg: 0,
        totalReviews: 0,
        satisfactionPercent: 0,
        distribution,
      };
    }

    let sumOverall = 0;
    let sumEase = 0;
    let sumAcc = 0;
    let positive = 0;

    for (const r of visible) {
      const star = Math.max(1, Math.min(5, Math.round(r.overallRating)));
      distribution[star] = (distribution[star] || 0) + 1;
      sumOverall += star;
      sumEase += r.easeOfUseRating || star;
      sumAcc += r.accuracyRating || star;
      if (star >= 4) positive++;
    }

    const total = visible.length;
    return {
      averageRating: Number((sumOverall / total).toFixed(1)),
      easeOfUseAvg: Number((sumEase / total).toFixed(1)),
      accuracyAvg: Number((sumAcc / total).toFixed(1)),
      totalReviews: total,
      satisfactionPercent: Math.round((positive / total) * 100),
      distribution,
    };
  },

  getAdminDataset() {
    const db = readDb();
    const totalUsers = db.profiles.length;
    const totalScans = db.scans.length;
    const detectedThreats = db.scans.filter(
      (s) => s.verdict === 'CRITICAL' || s.verdict === 'HIGH RISK' || s.verdict === 'SUSPICIOUS'
    ).length;
    const feedbackSummary = this.getFeedbackSummary();

    return {
      overview: {
        totalUsers,
        totalScans,
        detectedThreats,
        totalFeedback: db.reviews.length,
        averageRating: feedbackSummary.averageRating,
        pendingCommunityReports: db.communityReports.filter((c) => c.status === 'pending').length,
      },
      users: db.profiles.map(toPublicProfile),
      reviews: db.reviews,
      communityReports: db.communityReports,
      recentScans: db.scans.slice(0, 25),
    };
  },

  adminUpdateUser(
    userId: string,
    updates: { status?: 'active' | 'suspended'; role?: 'user' | 'analyst' | 'admin' }
  ) {
    const db = readDb();
    const user = db.profiles.find((u) => u.id === userId);
    if (!user) throw new Error('User not found.');
    if (updates.status && (updates.status === 'active' || updates.status === 'suspended')) {
      user.status = updates.status;
    }
    if (updates.role && ['user', 'analyst', 'admin'].includes(updates.role)) {
      user.role = updates.role;
    }
    user.updatedAt = new Date().toISOString();
    writeDb(db);
    return toPublicProfile(user);
  },

  adminUpdateReview(reviewId: string, updates: { isVisible?: boolean; delete?: boolean }) {
    const db = readDb();
    if (updates.delete) {
      db.reviews = db.reviews.filter((r) => r.reviewId !== reviewId);
      writeDb(db);
      return null;
    }
    const review = db.reviews.find((r) => r.reviewId === reviewId);
    if (!review) throw new Error('Review not found.');
    if (typeof updates.isVisible === 'boolean') {
      review.isVisible = updates.isVisible;
    }
    writeDb(db);
    return review;
  },

  adminUpdateCommunityReport(
    reportId: string,
    updates: { status?: 'pending' | 'verified' | 'unverified' | 'rejected'; delete?: boolean }
  ) {
    const db = readDb();
    if (updates.delete) {
      db.communityReports = db.communityReports.filter((r) => r.reportId !== reportId);
      writeDb(db);
      return null;
    }
    const rep = db.communityReports.find((r) => r.reportId === reportId);
    if (!rep) throw new Error('Community report not found.');
    if (
      updates.status &&
      ['pending', 'verified', 'unverified', 'rejected'].includes(updates.status)
    ) {
      rep.status = updates.status;
    }
    writeDb(db);
    return rep;
  },
};
