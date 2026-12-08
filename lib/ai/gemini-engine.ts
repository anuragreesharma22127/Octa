import { GoogleGenAI, Type } from '@google/genai';
import { ScanFinding, ScanMode, SeverityLevel } from '@/lib/octa-core';

export interface GeminiAnalysisOutput {
  aiConfigured: boolean;
  aiExecuted: boolean;
  summary?: string;
  findings: ScanFinding[];
  recommendations: string[];
  errorNote?: string;
}

/**
 * Server-Side Google Gemini AI Fraud Analysis Engine.
 * Uses `@google/genai` with `process.env.GEMINI_API_KEY`.
 * Strictly separates AI assessments (`source: "Gemini AI Analysis"`) from verified external findings.
 */
export async function runGeminiFraudAnalysis(params: {
  mode: ScanMode;
  targetDescription: string;
  staticContext: Record<string, unknown>;
  inlineMedia?: {
    mimeType: string;
    base64Data: string;
  } | null;
}): Promise<GeminiAnalysisOutput> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return {
      aiConfigured: false,
      aiExecuted: false,
      findings: [],
      recommendations: [],
      errorNote:
        'GEMINI_API_KEY is not configured on the server; report generated using deterministic static and threat intelligence engines.',
    };
  }

  try {
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });

    const systemInstruction = [
      'You are OCTA, an enterprise cybersecurity and multi-vector fraud intelligence analyst.',
      'Your task is to analyze the provided digital artifact and static technical telemetry for indicators of phishing, social engineering, financial scams, payment receipt manipulation, or mobile malware.',
      'CRITICAL RULES:',
      '1. NEVER invent or fabricate antivirus detections, WHOIS dates, or external blacklist entries that are not present in the provided static telemetry.',
      '2. For image or audio forensics, do NOT claim 100% conclusive proof of authenticity or deepfake manipulation; describe observed visual, structural, typography, or script coercion indicators accurately.',
      '3. Return structured JSON matching the requested schema.',
    ].join('\n');

    const promptText = [
      `Scan Vector: ${params.mode.toUpperCase()}`,
      `Target / Artifact: ${params.targetDescription.slice(0, 4000)}`,
      `Verified Static Telemetry: ${JSON.stringify(params.staticContext).slice(0, 4000)}`,
      'Analyze the artifact for fraud indicators, explain any suspicious behaviour in plain language accessible to non-technical users, and provide practical safety recommendations.',
    ].join('\n\n');

    const parts: Array<Record<string, unknown>> = [];
    if (params.inlineMedia && params.inlineMedia.base64Data) {
      parts.push({
        inlineData: {
          mimeType: params.inlineMedia.mimeType,
          data: params.inlineMedia.base64Data,
        },
      });
    }
    parts.push({ text: promptText });

    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: { parts },
      config: {
        systemInstruction,
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            summary: {
              type: Type.STRING,
              description: 'Concise 1-2 sentence assessment of the observed fraud risk.',
            },
            findings: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  title: { type: Type.STRING },
                  description: { type: Type.STRING },
                  severity: {
                    type: Type.STRING,
                    description: 'Must be one of LOW, MEDIUM, HIGH, CRITICAL',
                  },
                },
                required: ['title', 'description', 'severity'],
              },
            },
            recommendations: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
            },
          },
          required: ['summary', 'findings', 'recommendations'],
        },
      },
    });

    const rawText = response.text;
    if (!rawText) {
      return {
        aiConfigured: true,
        aiExecuted: false,
        findings: [],
        recommendations: [],
        errorNote: 'Gemini returned an empty response payload.',
      };
    }

    const parsed = JSON.parse(rawText) as {
      summary?: string;
      findings?: Array<{ title?: string; description?: string; severity?: string }>;
      recommendations?: string[];
    };

    const validSeverities = new Set<SeverityLevel>(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
    const aiFindings: ScanFinding[] = (parsed.findings || [])
      .filter((f) => f && f.title && f.description)
      .slice(0, 5)
      .map((f) => {
        const sevUpper = String(f.severity || 'MEDIUM').toUpperCase() as SeverityLevel;
        return {
          title: String(f.title).trim(),
          description: String(f.description).trim(),
          severity: validSeverities.has(sevUpper) ? sevUpper : 'MEDIUM',
          source: 'Gemini AI Analysis',
        };
      });

    const aiRecommendations = (parsed.recommendations || [])
      .filter((r) => typeof r === 'string' && r.trim().length > 0)
      .slice(0, 5);

    return {
      aiConfigured: true,
      aiExecuted: true,
      summary: parsed.summary ? String(parsed.summary).trim() : undefined,
      findings: aiFindings,
      recommendations: aiRecommendations,
    };
  } catch (err) {
    return {
      aiConfigured: true,
      aiExecuted: false,
      findings: [],
      recommendations: [],
      errorNote: err instanceof Error ? err.message : 'Gemini AI analysis encountered an error.',
    };
  }
}
