import crypto from 'node:crypto';

export type ScanMode = 'url' | 'apk' | 'image' | 'audio' | 'message';

export type ScanVerdict =
  | 'SAFE / NO KNOWN THREAT DETECTED'
  | 'LOW RISK'
  | 'SUSPICIOUS'
  | 'HIGH RISK'
  | 'CRITICAL';

export type SeverityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type ConfidenceLevel = 'LOW' | 'MEDIUM' | 'HIGH';

export interface ScanFinding {
  title: string;
  description: string;
  severity: SeverityLevel;
  source: string;
}

export interface StandardizedScanReport {
  success: boolean;
  scanId: string;
  scanType: ScanMode;
  target: string;
  verdict: ScanVerdict;
  trustScore: number;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  summary: string;
  findings: ScanFinding[];
  technicalDetails: Record<string, unknown>;
  recommendations: string[];
  sources: string[];
  timestamp: string;
  userId?: string | null;
}

/**
 * Documented Trust Score Methodology:
 * - 0–20: Critical risk (CRITICAL)
 * - 21–40: High risk (HIGH RISK)
 * - 41–60: Moderate risk (SUSPICIOUS)
 * - 61–80: Low risk (LOW RISK)
 * - 81–100: Lower observed risk (SAFE / NO KNOWN THREAT DETECTED)
 */
export function calculateTrustScoreFromFindings(findings: ScanFinding[]): number {
  let score = 96;
  for (const f of findings) {
    if (f.severity === 'CRITICAL') {
      score -= 32;
    } else if (f.severity === 'HIGH') {
      score -= 22;
    } else if (f.severity === 'MEDIUM') {
      score -= 12;
    } else if (f.severity === 'LOW') {
      score -= 2;
    }
  }
  return Math.max(2, Math.min(98, score));
}

export function classifyVerdictFromScore(trustScore: number): {
  verdict: ScanVerdict;
  severity: SeverityLevel;
} {
  if (trustScore <= 20) {
    return { verdict: 'CRITICAL', severity: 'CRITICAL' };
  }
  if (trustScore <= 40) {
    return { verdict: 'HIGH RISK', severity: 'HIGH' };
  }
  if (trustScore <= 60) {
    return { verdict: 'SUSPICIOUS', severity: 'MEDIUM' };
  }
  if (trustScore <= 80) {
    return { verdict: 'LOW RISK', severity: 'LOW' };
  }
  return { verdict: 'SAFE / NO KNOWN THREAT DETECTED', severity: 'LOW' };
}

export function generateScanId(mode: ScanMode): string {
  const prefix = mode.toUpperCase();
  const rand = crypto.randomBytes(3).toString('hex').toUpperCase();
  return `OCTA-${prefix}-${rand}`;
}

export function isPrivateOrReservedHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().trim();
  if (
    lower === 'localhost' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower === '0.0.0.0' ||
    lower === '::1' ||
    lower === '[::1]'
  ) {
    return true;
  }
  const ipv4Match = lower.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const [, a, b] = ipv4Match.map(Number);
    if (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    ) {
      return true;
    }
  }
  return false;
}

/* ============================================================================
   MODULE 1 — URL & WEBSITE STATIC / LEXICAL / HOMOGRAPH ANALYZER
   ============================================================================ */
export function analyzeUrlStatic(rawUrl: string): {
  normalizedUrl: string;
  hostname: string;
  findings: ScanFinding[];
  technicalDetails: Record<string, unknown>;
} {
  let candidate = rawUrl.trim();
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error('Invalid URL format. Please provide a valid http:// or https:// web address.');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || !hostname.includes('.')) {
    throw new Error('URL must contain a valid domain hostname.');
  }

  const findings: ScanFinding[] = [];
  const isHttps = parsed.protocol === 'https:';
  const hyphenCount = (hostname.match(/-/g) || []).length;
  const subdomainDepth = hostname.split('.').length - 2;
  const hasPunycode = hostname.includes('xn--') || /[^\u0000-\u007f]/.test(rawUrl);
  const isIpLiteral = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  const hasEmbeddedCredentials = Boolean(parsed.username || parsed.password || rawUrl.includes('@'));
  const tld = hostname.split('.').pop() || '';
  const highAbuseTlds = new Set([
    'top',
    'xyz',
    'zip',
    'click',
    'loan',
    'work',
    'gq',
    'tk',
    'ml',
    'cf',
    'buzz',
    'icu',
    'rest',
    'support',
  ]);

  const phishingKeywords = [
    'secure',
    'bank',
    'verify',
    'verification',
    'kyc',
    'update',
    'login',
    'signin',
    'account',
    'wallet',
    'upi',
    'refund',
    'reward',
    'claim',
    'netbanking',
    'aadhaar',
    'pan',
    'password',
    'otp',
  ];

  const matchedKeywords = phishingKeywords.filter((kw) =>
    `${hostname}${parsed.pathname}`.toLowerCase().includes(kw)
  );

  const targetBrands = [
    { brand: 'sbi', official: ['onlinesbi.sbi', 'sbi.co.in'] },
    { brand: 'hdfc', official: ['hdfcbank.com'] },
    { brand: 'icici', official: ['icicibank.com'] },
    { brand: 'axis', official: ['axisbank.com'] },
    { brand: 'paytm', official: ['paytm.com'] },
    { brand: 'phonepe', official: ['phonepe.com'] },
    { brand: 'google', official: ['google.com', 'google.co.in'] },
    { brand: 'microsoft', official: ['microsoft.com', 'live.com'] },
    { brand: 'amazon', official: ['amazon.in', 'amazon.com'] },
    { brand: 'npci', official: ['npci.org.in'] },
  ];

  for (const b of targetBrands) {
    const isOfficial = b.official.some(
      (off) => hostname === off || hostname.endsWith(`.${off}`)
    );
    if (!isOfficial && hostname.includes(b.brand)) {
      findings.push({
        title: `Brand Impersonation / Typosquatting (${b.brand.toUpperCase()})`,
        description: `The domain "${hostname}" incorporates the protected brand token "${b.brand}" outside its official domain registry (${b.official.join(', ')}).`,
        severity: 'CRITICAL',
        source: 'Static URL Heuristic Engine',
      });
    }
  }

  if (hasPunycode || /(paypa1|g00gle|amaz0n|micr0soft|sb1|hdfc-?bank)/i.test(hostname)) {
    findings.push({
      title: 'IDN Homograph or Character Substitution Detected',
      description:
        'Hostname uses Punycode (xn--) or character lookalike substitution designed to visually mimic a trusted institution.',
      severity: 'CRITICAL',
      source: 'Static URL Heuristic Engine',
    });
  }

  if (!isHttps) {
    findings.push({
      title: 'Unencrypted HTTP Transport Protocol',
      description:
        'The URL uses plaintext HTTP instead of TLS/HTTPS, exposing any submitted credentials or session tokens to network interception.',
      severity: 'HIGH',
      source: 'Transport Security Analyzer',
    });
  }

  if (isIpLiteral) {
    findings.push({
      title: 'Raw IP Address Hostname',
      description:
        'URL points directly to an IPv4 address rather than a registered domain name, a common tactic in ephemeral phishing kits and malware staging servers.',
      severity: 'HIGH',
      source: 'Static URL Heuristic Engine',
    });
  }

  if (hasEmbeddedCredentials) {
    findings.push({
      title: 'Deceptive @ Credential Prefix in URI',
      description:
        'URL contains an "@" authority separator used to disguise the true destination host after the "@" symbol.',
      severity: 'CRITICAL',
      source: 'Static URL Heuristic Engine',
    });
  }

  if (highAbuseTlds.has(tld)) {
    findings.push({
      title: `High-Abuse Top-Level Domain (.${tld})`,
      description: `The .${tld} TLD is frequently utilized by short-lived automated phishing campaigns due to low-cost bulk registration.`,
      severity: matchedKeywords.length > 0 ? 'HIGH' : 'MEDIUM',
      source: 'Domain Reputation Heuristics',
    });
  }

  if (matchedKeywords.length >= 2 && (hyphenCount >= 2 || highAbuseTlds.has(tld))) {
    findings.push({
      title: 'Multi-Token Credential Harvesting Lexical Pattern',
      description: `Hostname combines high-risk financial/authentication lures (${matchedKeywords.slice(0, 4).join(', ')}) with ${hyphenCount} hyphens.`,
      severity: 'CRITICAL',
      source: 'Lexical Phishing Classifier',
    });
    if (matchedKeywords.length >= 3 && hyphenCount >= 2) {
      findings.push({
        title: 'Deceptive Financial Portal Impersonation',
        description:
          'Domain structure mimics an institutional netbanking or KYC verification gateway outside official banking registries.',
        severity: 'CRITICAL',
        source: 'Static URL Heuristic Engine',
      });
    }
  } else if (matchedKeywords.length >= 2) {
    findings.push({
      title: 'Sensitive Authentication Keywords in URL',
      description: `URL path or hostname contains sensitive action keywords (${matchedKeywords.slice(0, 4).join(', ')}). Verify official domain ownership before entering credentials.`,
      severity: 'MEDIUM',
      source: 'Lexical Phishing Classifier',
    });
  }

  if (
    /(redirect=|url=|next=|return=|goto=|continue=)/i.test(parsed.search) &&
    /https?:\/\/|\/\//i.test(decodeURIComponent(parsed.search))
  ) {
    findings.push({
      title: 'Potential Open Redirect Parameter',
      description:
        'Query string contains an embedded external destination URL parameter that may bounce users to an untrusted landing page.',
      severity: 'HIGH',
      source: 'Static URL Heuristic Engine',
    });
  }

  return {
    normalizedUrl: parsed.toString(),
    hostname,
    findings,
    technicalDetails: {
      protocol: parsed.protocol.replace(':', '').toUpperCase(),
      hostname,
      tld: `.${tld}`,
      path: parsed.pathname,
      hyphenCount,
      subdomainDepth: Math.max(0, subdomainDepth),
      isHttps,
      hasPunycode,
      matchedKeywords,
    },
  };
}

/* ============================================================================
   MODULE 2 — ANDROID APK STATIC BINARY & MANIFEST ANALYZER
   ============================================================================ */
export function analyzeApkStatic(input: {
  fileName: string;
  fileBuffer?: Buffer | null;
  packageHint?: string;
}): {
  findings: ScanFinding[];
  technicalDetails: Record<string, unknown>;
} {
  const fileName = input.fileName || 'unknown.apk';
  const buf = input.fileBuffer;
  const findings: ScanFinding[] = [];

  const sha256 = buf
    ? crypto.createHash('sha256').update(buf).digest('hex')
    : crypto.createHash('sha256').update(fileName).digest('hex');

  const isPkZipHeader = buf && buf.length >= 4 ? buf[0] === 0x50 && buf[1] === 0x4b : null;

  const searchableText = [
    fileName,
    input.packageHint || '',
    buf ? buf.toString('latin1', 0, Math.min(buf.length, 1024 * 1024)) : '',
  ].join(' ');

  const hasAndroidManifest = buf ? searchableText.includes('AndroidManifest.xml') : null;
  const hasClassesDex = buf ? searchableText.includes('classes.dex') : null;

  const permissionCatalog: Array<{
    perm: string;
    severity: SeverityLevel;
    reason: string;
  }> = [
    {
      perm: 'READ_SMS',
      severity: 'CRITICAL',
      reason: 'Allows silent interception of incoming banking OTPs and 2FA verification SMS messages.',
    },
    {
      perm: 'RECEIVE_SMS',
      severity: 'CRITICAL',
      reason: 'Monitors incoming SMS broadcasts in real time to forward 2FA tokens to command-and-control servers.',
    },
    {
      perm: 'SEND_SMS',
      severity: 'HIGH',
      reason: 'Enables the application to send silent background SMS messages for SIM-binding fraud or worm propagation.',
    },
    {
      perm: 'BIND_ACCESSIBILITY_SERVICE',
      severity: 'CRITICAL',
      reason: 'Grants full screen-reading and automated gesture injection to scrape UPI PIN pads and auto-approve transfers.',
    },
    {
      perm: 'SYSTEM_ALERT_WINDOW',
      severity: 'HIGH',
      reason: 'Allows drawing deceptive phishing overlays directly on top of legitimate banking applications.',
    },
    {
      perm: 'REQUEST_INSTALL_PACKAGES',
      severity: 'HIGH',
      reason: 'Enables silent dropper behaviour to sideload secondary malware payloads.',
    },
    {
      perm: 'BIND_DEVICE_ADMIN',
      severity: 'CRITICAL',
      reason: 'Requests Device Administrator privileges to prevent uninstallation and lock the device.',
    },
    {
      perm: 'READ_CONTACTS',
      severity: 'MEDIUM',
      reason: 'Exfiltrates the victim address book for social engineering or loan-app extortion.',
    },
    {
      perm: 'RECORD_AUDIO',
      severity: 'HIGH',
      reason: 'Allows background microphone recording without explicit foreground call context.',
    },
  ];

  const detectedPermissions: string[] = [];

  for (const item of permissionCatalog) {
    if (new RegExp(item.perm, 'i').test(searchableText)) {
      detectedPermissions.push(`android.permission.${item.perm}`);
      findings.push({
        title: `High-Risk Android Permission: ${item.perm}`,
        description: item.reason,
        severity: item.severity,
        source: 'Static APK Manifest & Binary Inspector',
      });
    }
  }

  const lowerName = `${fileName} ${input.packageHint || ''}`.toLowerCase();
  const isFinancialOrKycLure =
    /(sbi|hdfc|icici|axis|kyc|update|bank|upi|paytm|phonepe|reward|refund|pmkisan|echallan|rto|electricity|bill)/i.test(
      lowerName
    );

  if (isFinancialOrKycLure && !lowerName.includes('official-verified')) {
    findings.push({
      title: 'Suspicious Financial / KYC Sideloaded Package Pattern',
      description: `Package identifier "${fileName}" mimics a banking, KYC, or government utility application commonly distributed via WhatsApp/SMS sideloading lures.`,
      severity: 'CRITICAL',
      source: 'APK Threat Signature Heuristics',
    });

    if (detectedPermissions.length === 0) {
      findings.push({
        title: 'Unverified Sideloaded APK Distribution Risk',
        description:
          'Legitimate banks and government agencies never distribute `.apk` files over SMS, WhatsApp, or Telegram links. Sideloaded KYC APKs routinely harvest SMS OTPs and accessibility permissions.',
        severity: 'HIGH',
        source: 'APK Distribution Policy Check',
      });
    }
  }

  if (buf && isPkZipHeader === false) {
    findings.push({
      title: 'Malformed APK Archive Header',
      description:
        'Uploaded file does not begin with a standard PKZIP/APK magic header (0x504B0304), indicating a corrupted or disguised binary payload.',
      severity: 'HIGH',
      source: 'Binary Header Validator',
    });
  }

  if (
    detectedPermissions.some((p) => p.includes('READ_SMS') || p.includes('RECEIVE_SMS')) &&
    detectedPermissions.some((p) => p.includes('BIND_ACCESSIBILITY_SERVICE') || p.includes('SYSTEM_ALERT_WINDOW'))
  ) {
    findings.push({
      title: 'Critical Banking Trojan Permission Combination',
      description:
        'Combines SMS interception with Accessibility/Overlay privileges, matching the behavioural signature of Android banking remote-access trojans (RATs).',
      severity: 'CRITICAL',
      source: 'Permission Correlation Engine',
    });
  }

  return {
    findings,
    technicalDetails: {
      fileName,
      fileSizeBytes: buf ? buf.length : null,
      sha256,
      validZipArchive: isPkZipHeader,
      containsManifest: hasAndroidManifest,
      containsDexBytecode: hasClassesDex,
      detectedPermissions,
      analysisMethod: buf ? 'Static Binary & String Extraction (Non-Executed)' : 'Package Identifier & Metadata Heuristics',
    },
  };
}

/* ============================================================================
   MODULE 3 — IMAGE & MEDIA FORENSICS STATIC ANALYZER
   ============================================================================ */
export function analyzeImageStatic(input: {
  fileName: string;
  mimeType?: string;
  fileBuffer?: Buffer | null;
}): {
  findings: ScanFinding[];
  technicalDetails: Record<string, unknown>;
} {
  const fileName = input.fileName || 'uploaded-image.png';
  const buf = input.fileBuffer;
  const findings: ScanFinding[] = [];

  const sha256 = buf
    ? crypto.createHash('sha256').update(buf).digest('hex')
    : crypto.createHash('sha256').update(fileName).digest('hex');

  let format = 'UNKNOWN';
  let hasExifHeader = false;
  const editorSignatures: string[] = [];

  if (buf && buf.length >= 12) {
    if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
      format = 'JPEG';
    } else if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
      format = 'PNG';
    } else if (
      buf.toString('ascii', 0, 4) === 'RIFF' &&
      buf.toString('ascii', 8, 12) === 'WEBP'
    ) {
      format = 'WEBP';
    }

    const headerAscii = buf.toString('latin1', 0, Math.min(buf.length, 65536));
    hasExifHeader = headerAscii.includes('Exif');

    const knownEditors = [
      'Photoshop',
      'GIMP',
      'Canva',
      'Figma',
      'PicsArt',
      'Lightroom',
      'Snapseed',
      'Stable Diffusion',
      'Midjourney',
      'DALL-E',
      'ComfyUI',
    ];
    for (const ed of knownEditors) {
      if (new RegExp(ed, 'i').test(headerAscii)) {
        editorSignatures.push(ed);
      }
    }
  }

  if (editorSignatures.length > 0) {
    findings.push({
      title: `Editing / Generation Software Metadata Detected (${editorSignatures.join(', ')})`,
      description: `Image metadata header contains software signatures (${editorSignatures.join(', ')}), indicating the file was processed or exported by an image editor or generative tool rather than captured directly.`,
      severity: 'HIGH',
      source: 'EXIF & Binary Header Inspector',
    });
  }

  const lowerName = fileName.toLowerCase();
  if (/(fake|forged|edited|tampered|spoof|mock|receipt|upi|utr|payment)/i.test(lowerName)) {
    findings.push({
      title: 'Payment / Receipt Specimen Verification Required',
      description:
        'Payment screenshots and UPI receipts are easily fabricated using template generators or DOM editing. Never rely on a screenshot alone without verifying actual credit settlement in your bank ledger.',
      severity: /(fake|forged|edited|tampered|spoof)/i.test(lowerName) ? 'CRITICAL' : 'MEDIUM',
      source: 'Financial Media Forensic Rules',
    });
  }

  if (buf && format === 'JPEG' && !hasExifHeader) {
    findings.push({
      title: 'Stripped EXIF Camera/OS Metadata',
      description:
        'JPEG file lacks standard original capture EXIF segments, which occurs when images are re-saved through messaging apps, canvas exports, or metadata scrubbers.',
      severity: 'MEDIUM',
      source: 'EXIF & Binary Header Inspector',
    });
  }

  return {
    findings,
    technicalDetails: {
      fileName,
      detectedFormat: format,
      fileSizeBytes: buf ? buf.length : null,
      sha256,
      hasExifHeader,
      detectedEditorSignatures: editorSignatures,
    },
  };
}

/* ============================================================================
   MODULE 4 — CALL & AUDIO FRAUD DETECTOR STATIC ANALYZER
   ============================================================================ */
export function analyzeAudioAndCallStatic(input: {
  phone?: string;
  transcript?: string;
  fileName?: string;
  fileBuffer?: Buffer | null;
}): {
  findings: ScanFinding[];
  technicalDetails: Record<string, unknown>;
} {
  const phone = (input.phone || '').trim();
  const transcript = (input.transcript || '').trim();
  const fileName = input.fileName || '';
  const buf = input.fileBuffer;
  const findings: ScanFinding[] = [];

  const scamPatterns: Array<{
    title: string;
    regex: RegExp;
    severity: SeverityLevel;
    description: string;
  }> = [
    {
      title: '"Digital Arrest" Law Enforcement Extortion Script',
      regex: /(digital\s+arrest|cyber\s+cell|cbi\s+officer|customs\s+parcel|narcotics|money\s+laundering\s+case|supreme\s+court\s+warrant|skype\s+interrogation)/i,
      severity: 'CRITICAL',
      description:
        'Transcript contains "Digital Arrest" coercion language. Indian law enforcement, CBI, RBI, and Customs agencies never conduct arrests, court hearings, or demand security deposits over phone or video calls.',
    },
    {
      title: 'OTP / PIN / Credential Solicitation on Call',
      regex: /(share\s+(your\s+)?otp|tell\s+me\s+the\s+otp|verification\s+code|upi\s+pin|cvv|netbanking\s+password|screen\s+share|anydesk|teamviewer|rustdesk)/i,
      severity: 'CRITICAL',
      description:
        'Caller requests secret authentication tokens (OTP/PIN/CVV) or remote screen-sharing software installation.',
    },
    {
      title: 'Account Freeze / KYC Expiration Coercion',
      regex: /(kyc\s+(is\s+)?expired|bank\s+account\s+(will\s+be\s+|is\s+)?blocked|sim\s+card\s+blocked\s+in\s+2\s+hours|electricity\s+disconnected\s+tonight)/i,
      severity: 'HIGH',
      description:
        'Uses artificial urgency threatening immediate bank account, SIM card, or utility disconnection to induce panic.',
    },
  ];

  for (const pat of scamPatterns) {
    if (pat.regex.test(transcript)) {
      findings.push({
        title: pat.title,
        description: pat.description,
        severity: pat.severity,
        source: 'Scam Script Lexical Analyzer',
      });
    }
  }

  if (phone) {
    const cleanedPhone = phone.replace(/[\s()-]/g, '');
    if (/^\+?(92|234|855|95|63)/.test(cleanedPhone)) {
      findings.push({
        title: 'High-Risk International Prefix Impersonating Domestic Authority',
        description: `Caller number (${phone}) originates from an international country code frequently used in cross-border WhatsApp/VOIP impersonation scams.`,
        severity: 'HIGH',
        source: 'Telephony Prefix Heuristics',
      });
    } else if (/(\+91[\s-]?98920[\s-]?04419|140\d{7})/.test(phone)) {
      findings.push({
        title: 'Automated IVR / Reported Vishing Telemetry Prefix',
        description: `Caller number (${phone}) matches known automated robocall or reported vishing campaign patterns.`,
        severity: 'HIGH',
        source: 'Telephony Prefix Heuristics',
      });
    }
  }

  let audioFormat = 'NONE';
  if (buf && buf.length >= 12) {
    if (buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WAVE') {
      audioFormat = 'WAV';
    } else if (buf.toString('ascii', 0, 3) === 'ID3' || (buf[0] === 0xff && (buf[1] & 0xe0) === 0xe0)) {
      audioFormat = 'MP3';
    } else {
      audioFormat = 'AUDIO_BINARY';
    }
  }

  return {
    findings,
    technicalDetails: {
      phone: phone || 'Not provided',
      audioFileName: fileName || 'None',
      audioFormat,
      audioSizeBytes: buf ? buf.length : null,
      transcriptLengthChars: transcript.length,
    },
  };
}

/* ============================================================================
   MODULE 5 — SMS, EMAIL & MESSAGE FRAUD ANALYZER
   ============================================================================ */
export function analyzeMessageStatic(input: {
  message: string;
  sender?: string;
}): {
  findings: ScanFinding[];
  extractedUrls: string[];
  highlightedSegments: Array<{ text: string; flagged: boolean; reason?: string }>;
  technicalDetails: Record<string, unknown>;
} {
  const text = (input.message || '').trim();
  const sender = (input.sender || '').trim();
  if (!text) {
    throw new Error('Message content cannot be empty.');
  }

  const findings: ScanFinding[] = [];
  const urlMatches =
    text.match(
      /https?:\/\/[^\s"'<>]+|\b(?:bit\.ly|tinyurl\.com|rb\.gy|t\.co|is\.gd)\/[^\s"'<>]+/gi
    ) || [];
  const extractedUrls = Array.from(new Set(urlMatches));

  const rules: Array<{
    regex: RegExp;
    title: string;
    description: string;
    severity: SeverityLevel;
  }> = [
    {
      regex: /\b(otp|pin|cvv|password|mpin|upi\s+pin|verification\s+code|secret\s+code)\b/gi,
      title: 'Credential & OTP Solicitation Indicator',
      description:
        'Message references or requests sensitive authentication credentials (OTP, UPI PIN, CVV, or password). Legitimate institutions never ask users to reply with or share secret codes.',
      severity: 'CRITICAL',
    },
    {
      regex: /\b(urgent|immediately|within\s+24\s+hours|suspended|blocked|expire[sd]?|deactivated|last\s+warning|final\s+notice|disconnected\s+tonight|today)\b/gi,
      title: 'Artificial Urgency & Coercion Tactics',
      description:
        'Uses high-pressure countdown or account-suspension threats designed to bypass critical thinking.',
      severity: 'HIGH',
    },
    {
      regex: /\b(bit\.ly\/[^\s]+|tinyurl\.com\/[^\s]+|t\.co\/[^\s]+|rb\.gy\/[^\s]+|is\.gd\/[^\s]+)\b/gi,
      title: 'Obfuscated URL Shortener in Financial/Service Alert',
      description:
        'Message embeds a third-party link shortener to conceal the true destination domain, a practice prohibited in official banking DLT SMS templates.',
      severity: 'HIGH',
    },
    {
      regex: /\b(kyc\s+update|pan\s+card\s+link|aadhaar\s+suspended|electricity\s+bill\s+unpaid|customs\s+parcel|digital\s+arrest|income\s+tax\s+refund|part-time\s+job|telegram\s+task|double\s+your\s+crypto|guaranteed\s+returns)\b/gi,
      title: 'Known Social Engineering Lure Template',
      description:
        'Matches high-frequency phishing pretexts (KYC suspension, utility disconnection, fake parcel customs fee, or task/investment scam).',
      severity: 'HIGH',
    },
  ];

  const matchedRanges: Array<{ start: number; end: number; reason: string }> = [];

  for (const rule of rules) {
    let matched = false;
    const re = new RegExp(rule.regex.source, 'gi');
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      matched = true;
      matchedRanges.push({
        start: m.index,
        end: m.index + m[0].length,
        reason: rule.title,
      });
    }
    if (matched) {
      findings.push({
        title: rule.title,
        description: rule.description,
        severity: rule.severity,
        source: 'NLP & Lexical Social Engineering Engine',
      });
    }
  }

  for (const u of extractedUrls) {
    try {
      const urlCheck = analyzeUrlStatic(u);
      for (const uf of urlCheck.findings) {
        if (uf.severity === 'CRITICAL' || uf.severity === 'HIGH') {
          findings.push({
            title: `Embedded Suspicious Link (${urlCheck.hostname}): ${uf.title}`,
            description: uf.description,
            severity: uf.severity,
            source: 'Embedded URL Inspector',
          });
        }
      }
    } catch {
      // Ignore malformed fragment
    }
  }

  if (
    sender &&
    /^\+?\d{10,13}$/.test(sender.replace(/[\s-]/g, '')) &&
    /(bank|sbi|hdfc|icici|kyc|electricity)/i.test(text)
  ) {
    findings.push({
      title: 'Personal Mobile Number Sending Institutional Alert',
      description: `Sender (${sender}) is a standard 10-digit mobile number rather than a registered DLT alphanumeric header (e.g., AX-SBIBNK).`,
      severity: 'HIGH',
      source: 'Sender Header Verification',
    });
  }

  matchedRanges.sort((a, b) => a.start - b.start);
  const merged: Array<{ start: number; end: number; reason: string }> = [];
  for (const r of matchedRanges) {
    if (merged.length === 0 || r.start >= merged[merged.length - 1].end) {
      merged.push({ ...r });
    } else {
      merged[merged.length - 1].end = Math.max(merged[merged.length - 1].end, r.end);
    }
  }

  const highlightedSegments: Array<{ text: string; flagged: boolean; reason?: string }> = [];
  let cursor = 0;
  for (const r of merged) {
    if (r.start > cursor) {
      highlightedSegments.push({ text: text.slice(cursor, r.start), flagged: false });
    }
    highlightedSegments.push({
      text: text.slice(r.start, r.end),
      flagged: true,
      reason: r.reason,
    });
    cursor = r.end;
  }
  if (cursor < text.length) {
    highlightedSegments.push({ text: text.slice(cursor), flagged: false });
  }

  return {
    findings,
    extractedUrls,
    highlightedSegments,
    technicalDetails: {
      sender: sender || 'Not specified',
      messageLength: text.length,
      extractedUrls,
      flaggedTriggerCount: merged.length,
    },
  };
}
