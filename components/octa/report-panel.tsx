'use client';

import React, { useState } from 'react';
import { StandardizedScanReport } from '@/lib/octa-core';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  ShieldAlert,
  ShieldCheck,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';

interface ReportPanelProps {
  report: StandardizedScanReport;
  onClose?: () => void;
}

export function ReportPanel({ report, onClose }: ReportPanelProps) {
  const [copied, setCopied] = useState(false);
  const [showRawTelemetry, setShowRawTelemetry] = useState(false);

  const isCriticalOrHigh =
    report.verdict === 'CRITICAL' || report.verdict === 'HIGH RISK';
  const isSuspicious = report.verdict === 'SUSPICIOUS';

  const scoreColorClass = isCriticalOrHigh
    ? 'text-red-600 dark:text-red-400'
    : isSuspicious
    ? 'text-amber-600 dark:text-amber-400'
    : 'text-emerald-600 dark:text-emerald-400';

  const barColorClass = isCriticalOrHigh
    ? 'bg-red-600 dark:bg-red-500'
    : isSuspicious
    ? 'bg-amber-500'
    : 'bg-emerald-600 dark:bg-emerald-500';

  const highlightedSegments = Array.isArray(
    report.technicalDetails?.highlightedSegments
  )
    ? (report.technicalDetails.highlightedSegments as Array<{
        text: string;
        flagged: boolean;
        reason?: string;
      }>)
    : null;

  const handleCopySummary = async () => {
    const text = [
      `OCTA Fraud Intelligence Report (${report.scanId})`,
      `Vector: ${report.scanType.toUpperCase()} · Target: ${report.target}`,
      `Verdict: ${report.verdict} · Trust Score: ${report.trustScore}/100 · Severity: ${report.severity}`,
      `Summary: ${report.summary}`,
      `Findings:`,
      ...report.findings.map(
        (f, i) => `  ${i + 1}. [${f.severity}] ${f.title} — ${f.description} (${f.source})`
      ),
      `Recommendations:`,
      ...report.recommendations.map((r, i) => `  ${i + 1}. ${r}`),
    ].join('\n');

    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Fallback ignored
    }
  };

  const handleDownloadJson = () => {
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${report.scanId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="Standardized Fraud Intelligence Report"
      className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-6 space-y-6"
    >
      {/* Header Row */}
      <div className="flex flex-wrap items-start justify-between gap-4 pb-5 border-b border-slate-200 dark:border-slate-800">
        <div className="space-y-1.5 min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            <span>{report.scanId}</span>
            <span aria-hidden="true">·</span>
            <span>Vector: {report.scanType.toUpperCase()}</span>
            <span aria-hidden="true">·</span>
            <span>Confidence: {report.confidence}</span>
            <span aria-hidden="true">·</span>
            <span>{new Date(report.timestamp).toLocaleString()}</span>
          </div>
          <h3 className="text-lg font-semibold text-slate-900 dark:text-slate-100 break-all">
            {report.target}
          </h3>
          <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
            {report.summary}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopySummary}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            <Copy className="w-3.5 h-3.5" />
            {copied ? 'Copied Report' : 'Copy Report'}
          </button>
          <button
            type="button"
            onClick={handleDownloadJson}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Export JSON
          </button>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              className="px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              Close
            </button>
          )}
        </div>
      </div>

      {/* Verdict & Trust Score Strip */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pb-5 border-b border-slate-200 dark:border-slate-800">
        <div className="space-y-1">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Classification Verdict
          </span>
          <div className="flex items-center gap-2">
            {isCriticalOrHigh ? (
              <ShieldAlert className="w-5 h-5 text-red-600 dark:text-red-400 shrink-0" />
            ) : isSuspicious ? (
              <AlertTriangle className="w-5 h-5 text-amber-500 shrink-0" />
            ) : (
              <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0" />
            )}
            <span className={`text-base font-bold tracking-tight ${scoreColorClass}`}>
              {report.verdict}
            </span>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Severity Level: {report.severity}
          </p>
        </div>

        <div className="space-y-2">
          <div className="flex items-baseline justify-between">
            <span className="text-xs text-slate-500 dark:text-slate-400">
              OCTA Trust Score
            </span>
            <span
              className={`text-xl font-bold font-mono tabular-nums ${scoreColorClass}`}
            >
              {report.trustScore}/100
            </span>
          </div>
          <div className="w-full h-2 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
            <div
              className={`h-full ${barColorClass} transition-all duration-300`}
              style={{ width: `${report.trustScore}%` }}
            />
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            0–20 Critical · 21–40 High · 41–60 Suspicious · 81–100 Safe
          </p>
        </div>

        <div className="space-y-1">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Intelligence Sources Queried ({report.sources.length})
          </span>
          <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
            {report.sources.join(' · ')}
          </p>
        </div>
      </div>

      {/* Highlighted Message Segments (SMS/Email mode) */}
      {highlightedSegments && highlightedSegments.length > 0 && (
        <div className="space-y-2 pb-5 border-b border-slate-200 dark:border-slate-800">
          <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Inline Lexical Trigger Inspection
          </h4>
          <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-sm leading-relaxed text-slate-800 dark:text-slate-200">
            {highlightedSegments.map((seg, idx) =>
              seg.flagged ? (
                <mark
                  key={idx}
                  title={seg.reason}
                  className="bg-red-500/20 text-red-700 dark:text-red-300 px-1 py-0.5 rounded font-medium"
                >
                  {seg.text}
                </mark>
              ) : (
                <span key={idx}>{seg.text}</span>
              )
            )}
          </div>
        </div>
      )}

      {/* Technical Findings & Recommendations 2-Column Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 space-y-3">
          <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Technical & Forensic Findings ({report.findings.length})
          </h4>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
            {report.findings.map((finding, index) => (
              <div key={index} className="p-4 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {finding.title}
                  </span>
                  <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {finding.severity} · {finding.source}
                  </span>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                  {finding.description}
                </p>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-5 space-y-3">
          <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Recommended Defensive Actions
          </h4>
          <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/50 space-y-3">
            {report.recommendations.map((rec, idx) => (
              <div key={idx} className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                <CheckCircle2 className="w-4 h-4 text-sky-600 dark:text-sky-400 shrink-0 mt-0.5" />
                <span>{rec}</span>
              </div>
            ))}
          </div>

          {/* Collapsible Raw Telemetry Disclosure */}
          <div className="pt-2">
            <button
              type="button"
              onClick={() => setShowRawTelemetry((prev) => !prev)}
              aria-expanded={showRawTelemetry}
              className="w-full flex items-center justify-between px-3.5 py-2.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70 transition-colors"
            >
              <span className="inline-flex items-center gap-2">
                <FileCode2 className="w-4 h-4 text-sky-600 dark:text-sky-400" />
                Inspect Raw Technical Telemetry JSON
              </span>
              {showRawTelemetry ? (
                <ChevronUp className="w-4 h-4" />
              ) : (
                <ChevronDown className="w-4 h-4" />
              )}
            </button>

            {showRawTelemetry && (
              <pre className="mt-2 p-3.5 rounded-lg bg-slate-950 text-slate-200 text-xs font-mono overflow-x-auto max-h-64 border border-slate-800">
                {JSON.stringify(report.technicalDetails, null, 2)}
              </pre>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
