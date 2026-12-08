import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeApkStatic,
  analyzeAudioAndCallStatic,
  analyzeImageStatic,
  analyzeMessageStatic,
  analyzeUrlStatic,
  calculateTrustScoreFromFindings,
  classifyVerdictFromScore,
  isPrivateOrReservedHost,
} from './octa-core';

test('URL Analyzer flags multi-hyphen financial credential phishing domains as CRITICAL', () => {
  const res = analyzeUrlStatic('https://secure-bank-verification-example.com/login');
  assert.equal(res.hostname, 'secure-bank-verification-example.com');
  assert.ok(res.findings.some((f) => f.severity === 'CRITICAL'));
  const score = calculateTrustScoreFromFindings(res.findings);
  const verdict = classifyVerdictFromScore(score);
  assert.ok(score <= 65);
  assert.ok(['CRITICAL', 'HIGH RISK', 'SUSPICIOUS'].includes(verdict.verdict));
});

test('URL Analyzer flags brand typosquatting outside official banking registries', () => {
  const res = analyzeUrlStatic('http://sbi-kyc-update-portal.top/verify');
  assert.ok(
    res.findings.some((f) => f.title.includes('Brand Impersonation'))
  );
  assert.ok(
    res.findings.some((f) => f.title.includes('Unencrypted HTTP'))
  );
  const score = calculateTrustScoreFromFindings(res.findings);
  assert.ok(score <= 20);
  assert.equal(classifyVerdictFromScore(score).verdict, 'CRITICAL');
});

test('URL Analyzer recognizes official institutional domains without false positives', () => {
  const res = analyzeUrlStatic('https://npci.org.in');
  assert.equal(res.findings.length, 0);
  const score = calculateTrustScoreFromFindings(res.findings);
  assert.equal(score, 96);
  assert.equal(classifyVerdictFromScore(score).verdict, 'SAFE / NO KNOWN THREAT DETECTED');
});

test('APK Analyzer detects high-risk SMS and Accessibility permissions in binary buffer', () => {
  const fakeApkBuffer = Buffer.from(
    'PK\x03\x04AndroidManifest.xml classes.dex android.permission.READ_SMS android.permission.BIND_ACCESSIBILITY_SERVICE',
    'latin1'
  );
  const res = analyzeApkStatic({
    fileName: 'SBI_KYC_QuickUpdate_v4.2.apk',
    fileBuffer: fakeApkBuffer,
  });
  assert.equal(res.technicalDetails.validZipArchive, true);
  assert.ok(
    res.findings.some((f) => f.title.includes('Critical Banking Trojan Permission Combination'))
  );
  const score = calculateTrustScoreFromFindings(res.findings);
  assert.ok(score <= 20);
});

test('Image Forensics Analyzer detects editing software metadata and forged receipt specimens', () => {
  const fakePng = Buffer.from(
    '\x89PNG\r\n\x1a\nSoftware: Adobe Photoshop CC 2026',
    'latin1'
  );
  const res = analyzeImageStatic({
    fileName: 'forged_upi_receipt_utr.png',
    fileBuffer: fakePng,
  });
  assert.equal(res.technicalDetails.detectedFormat, 'PNG');
  assert.ok(res.findings.some((f) => f.title.includes('Photoshop')));
  assert.ok(res.findings.some((f) => f.severity === 'CRITICAL'));
});

test('Audio & Call Analyzer detects Digital Arrest and OTP solicitation scripts', () => {
  const res = analyzeAudioAndCallStatic({
    phone: '+92 300 1234567',
    transcript:
      'This is CBI Officer speaking. You are under digital arrest for a customs parcel money laundering case. Share your OTP immediately.',
  });
  assert.ok(res.findings.some((f) => f.title.includes('Digital Arrest')));
  assert.ok(res.findings.some((f) => f.title.includes('OTP')));
  assert.ok(res.findings.some((f) => f.title.includes('International Prefix')));
});

test('SMS & Message Analyzer extracts obfuscated shortlinks and highlights social engineering triggers', () => {
  const res = analyzeMessageStatic({
    sender: '+919876543210',
    message:
      'URGENT: Dear customer, your SBI bank account will be blocked today due to KYC update pending. Click https://bit.ly/sbi-kyc-now and share OTP.',
  });
  assert.ok(res.extractedUrls.includes('https://bit.ly/sbi-kyc-now'));
  assert.ok(res.highlightedSegments.some((s) => s.flagged));
  assert.ok(res.findings.some((f) => f.severity === 'CRITICAL'));
});

test('SSRF host guard blocks localhost and RFC1918 private IP ranges', () => {
  assert.equal(isPrivateOrReservedHost('localhost'), true);
  assert.equal(isPrivateOrReservedHost('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedHost('192.168.1.10'), true);
  assert.equal(isPrivateOrReservedHost('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedHost('npci.org.in'), false);
});
