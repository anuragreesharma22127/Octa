import { NextRequest, NextResponse } from 'next/server';
import {
  ScanFinding,
  ScanMode,
  StandardizedScanReport,
  analyzeApkStatic,
  analyzeAudioAndCallStatic,
  analyzeImageStatic,
  analyzeMessageStatic,
  analyzeUrlStatic,
  calculateTrustScoreFromFindings,
  classifyVerdictFromScore,
  generateScanId,
} from '@/lib/octa-core';
import { queryApkHashIntelligence, queryUrlThreatIntelligence } from '@/lib/integrations/threat-intel';
import { runGeminiFraudAnalysis } from '@/lib/ai/gemini-engine';
import { OctaStore } from '@/lib/database/store';
import { getAuthenticatedUser } from '@/lib/security/auth-helper';

const MAX_FILE_SIZE_BYTES = 25 * 1024 * 1024;

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ mode: string }> }
) {
  try {
    const resolvedParams = await context.params;
    const rawMode = (resolvedParams.mode || '').toLowerCase();

    const modeMap: Record<string, ScanMode> = {
      url: 'url',
      apk: 'apk',
      image: 'image',
      audio: 'audio',
      call: 'audio',
      message: 'message',
    };

    const scanType = modeMap[rawMode];
    if (!scanType) {
      return NextResponse.json(
        {
          success: false,
          error: `Unsupported scan mode "${rawMode}". Supported modes: url, apk, image, audio, message.`,
        },
        { status: 400 }
      );
    }

    const currentUser = getAuthenticatedUser(req);
    const contentType = req.headers.get('content-type') || '';

    let bodyJson: Record<string, unknown> = {};
    let uploadedFile: File | null = null;
    let fileBuffer: Buffer | null = null;

    if (contentType.includes('multipart/form-data')) {
      const formData = await req.formData();
      for (const [key, val] of formData.entries()) {
        if (typeof val === 'object' && val !== null && 'arrayBuffer' in val) {
          const f = val as File;
          if (f.size > MAX_FILE_SIZE_BYTES) {
            return NextResponse.json(
              {
                success: false,
                error: `Uploaded file exceeds the 25 MB security limit (${(f.size / (1024 * 1024)).toFixed(1)} MB).`,
              },
              { status: 413 }
            );
          }
          if (f.size > 0) {
            uploadedFile = f;
            fileBuffer = Buffer.from(await f.arrayBuffer());
          }
        } else {
          bodyJson[key] = String(val);
        }
      }
    } else {
      try {
        bodyJson = (await req.json()) as Record<string, unknown>;
      } catch {
        return NextResponse.json(
          { success: false, error: 'Invalid JSON request body.' },
          { status: 400 }
        );
      }
    }

    let targetDisplay = '';
    const allFindings: ScanFinding[] = [];
    let technicalDetails: Record<string, unknown> = {};
    const sources = new Set<string>();
    const defaultRecommendations: string[] = [];
    let inlineMediaForAi: { mimeType: string; base64Data: string } | null = null;

    if (scanType === 'url') {
      const rawUrl = String(bodyJson.url || bodyJson.target || '').trim();
      if (!rawUrl) {
        return NextResponse.json(
          { success: false, error: 'Please provide a URL to scan.' },
          { status: 400 }
        );
      }

      const staticRes = analyzeUrlStatic(rawUrl);
      targetDisplay = staticRes.normalizedUrl;
      allFindings.push(...staticRes.findings);

      const intelRes = await queryUrlThreatIntelligence(
        staticRes.normalizedUrl,
        staticRes.hostname
      );
      allFindings.push(...intelRes.findings);
      intelRes.sourcesQueried.forEach((s) => sources.add(s));

      technicalDetails = {
        ...staticRes.technicalDetails,
        externalIntelligence: intelRes.providerDetails,
      };

      defaultRecommendations.push(
        'Do not enter credentials, OTPs, netbanking passwords, or card CVV numbers on unverified domains.',
        'Verify the website address manually through the institution’s official bookmark or mobile app.'
      );
    }

    if (scanType === 'apk') {
      const fileName =
        uploadedFile?.name ||
        String(bodyJson.fileName || bodyJson.link || bodyJson.target || '').trim();
      const packageHint = String(bodyJson.link || bodyJson.packageHint || '').trim();

      if (!fileName && !packageHint) {
        return NextResponse.json(
          {
            success: false,
            error: 'Please upload an APK file or provide a package name / URL.',
          },
          { status: 400 }
        );
      }

      const staticRes = analyzeApkStatic({
        fileName: fileName || packageHint,
        fileBuffer,
        packageHint,
      });
      targetDisplay = fileName || packageHint;
      allFindings.push(...staticRes.findings);

      const sha256 = String(staticRes.technicalDetails.sha256 || '');
      const intelRes = await queryApkHashIntelligence(sha256);
      allFindings.push(...intelRes.findings);
      intelRes.sourcesQueried.forEach((s) => sources.add(s));

      technicalDetails = {
        ...staticRes.technicalDetails,
        externalIntelligence: intelRes.providerDetails,
      };

      defaultRecommendations.push(
        'Never sideload APK packages received via SMS, WhatsApp, or Telegram links.',
        'Revoke Accessibility Service and SMS reading permissions from any untrusted applications immediately.'
      );
    }

    if (scanType === 'image') {
      const fileName =
        uploadedFile?.name || String(bodyJson.fileName || bodyJson.target || '').trim();
      if (!fileName && !fileBuffer) {
        return NextResponse.json(
          { success: false, error: 'Please upload an image file for forensic analysis.' },
          { status: 400 }
        );
      }

      const staticRes = analyzeImageStatic({
        fileName: fileName || 'specimen.png',
        mimeType: uploadedFile?.type,
        fileBuffer,
      });
      targetDisplay = fileName || 'Uploaded Image Specimen';
      allFindings.push(...staticRes.findings);
      sources.add('EXIF & Binary Header Inspector');

      technicalDetails = {
        ...staticRes.technicalDetails,
      };

      if (fileBuffer && fileBuffer.length <= 4 * 1024 * 1024) {
        inlineMediaForAi = {
          mimeType: uploadedFile?.type || 'image/png',
          base64Data: fileBuffer.toString('base64'),
        };
      }

      defaultRecommendations.push(
        'Do not release goods, services, or refunds based solely on a payment screenshot.',
        'Confirm actual credit settlement directly inside your official bank account statement or merchant ledger.'
      );
    }

    if (scanType === 'audio') {
      const phone = String(bodyJson.phone || '').trim();
      const transcript = String(bodyJson.transcript || '').trim();
      const fileName = uploadedFile?.name || String(bodyJson.fileName || '').trim();

      if (!phone && !transcript && !fileName && !fileBuffer) {
        return NextResponse.json(
          {
            success: false,
            error:
              'Please provide a caller phone number, an audio recording, or a call transcript.',
          },
          { status: 400 }
        );
      }

      const staticRes = analyzeAudioAndCallStatic({
        phone,
        transcript,
        fileName,
        fileBuffer,
      });

      targetDisplay =
        [phone, fileName].filter(Boolean).join(' · ') ||
        transcript.slice(0, 64) ||
        'Audio Call Scan';
      allFindings.push(...staticRes.findings);
      sources.add('Scam Script Lexical Analyzer');

      technicalDetails = {
        ...staticRes.technicalDetails,
      };

      if (fileBuffer && fileBuffer.length <= 4 * 1024 * 1024) {
        inlineMediaForAi = {
          mimeType: uploadedFile?.type || 'audio/mp3',
          base64Data: fileBuffer.toString('base64'),
        };
      }

      defaultRecommendations.push(
        'Disconnect suspicious calls immediately; law enforcement agencies never conduct "Digital Arrest" over phone or video calls.',
        'Never share OTPs, UPI PINs, or install screen-sharing apps during an unsolicited call.'
      );
    }

    if (scanType === 'message') {
      const message = String(bodyJson.message || bodyJson.text || bodyJson.target || '').trim();
      const sender = String(bodyJson.sender || '').trim();

      if (!message) {
        return NextResponse.json(
          { success: false, error: 'Please enter the suspicious SMS or email message text.' },
          { status: 400 }
        );
      }

      const staticRes = analyzeMessageStatic({ message, sender });
      targetDisplay = sender ? `[${sender}] ${message.slice(0, 68)}` : message.slice(0, 72);
      allFindings.push(...staticRes.findings);
      sources.add('NLP & Lexical Social Engineering Engine');

      technicalDetails = {
        ...staticRes.technicalDetails,
        highlightedSegments: staticRes.highlightedSegments,
      };

      defaultRecommendations.push(
        'Do not click shortened links or call phone numbers listed inside urgent account-freeze messages.',
        'Never share your OTP, UPI PIN, or netbanking password via SMS, email, or chat.'
      );
    }

    const aiRes = await runGeminiFraudAnalysis({
      mode: scanType,
      targetDescription:
        scanType === 'message'
          ? String(bodyJson.message || bodyJson.text || targetDisplay)
          : scanType === 'audio'
          ? `Phone: ${bodyJson.phone || 'N/A'} | Transcript: ${bodyJson.transcript || 'N/A'} | File: ${targetDisplay}`
          : targetDisplay,
      staticContext: {
        findingsDetectedByStaticEngine: allFindings,
        technicalDetails,
      },
      inlineMedia: inlineMediaForAi,
    });

    if (aiRes.aiExecuted) {
      sources.add('Google Gemini AI Analysis');
      allFindings.push(...aiRes.findings);
    }

    technicalDetails.aiEngine = {
      configured: aiRes.aiConfigured,
      executed: aiRes.aiExecuted,
      note: aiRes.errorNote || 'Gemini structured fraud analysis completed.',
    };

    if (allFindings.length === 0) {
      allFindings.push({
        title: 'No Known Fraud Signatures Observed',
        description:
          'Static inspection and connected intelligence checks did not identify active fraud indicators. Remain vigilant as zero detections do not guarantee absolute safety.',
        severity: 'LOW',
        source: 'OCTA Multi-Vector Core',
      });
    }

    const trustScore = calculateTrustScoreFromFindings(allFindings);
    const { verdict, severity } = classifyVerdictFromScore(trustScore);
    const confidence = sources.size >= 2 || aiRes.aiExecuted ? 'HIGH' : 'MEDIUM';

    const mergedRecommendations = Array.from(
      new Set([...aiRes.recommendations, ...defaultRecommendations])
    ).slice(0, 5);

    const summary =
      aiRes.summary ||
      (verdict === 'CRITICAL' || verdict === 'HIGH RISK'
        ? `High-severity fraud indicators detected across ${allFindings.length} technical and heuristic checks.`
        : verdict === 'SUSPICIOUS'
        ? `Moderate risk indicators observed (${allFindings.length} finding${allFindings.length === 1 ? '' : 's'}). Verify authenticity through official channels.`
        : 'No high-risk fraud signatures detected during static and heuristic inspection.');

    const report: StandardizedScanReport = {
      success: true,
      scanId: generateScanId(scanType),
      scanType,
      target: targetDisplay,
      verdict,
      trustScore,
      severity,
      confidence,
      summary,
      findings: allFindings,
      technicalDetails,
      recommendations: mergedRecommendations,
      sources: Array.from(sources),
      timestamp: new Date().toISOString(),
      userId: currentUser?.id || null,
    };

    OctaStore.saveScanReport(report);

    return NextResponse.json(report, { status: 200 });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Scan execution failed.';
    return NextResponse.json(
      {
        success: false,
        error: message,
      },
      { status: 400 }
    );
  }
}
