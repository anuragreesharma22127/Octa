'use client';

import React, { useState } from 'react';
import { StandardizedScanReport } from '@/lib/octa-core';
import {
  CommunityReportRecord,
  PublicUserProfile,
  ThreatIntelFeedItem,
} from '@/lib/database/store';
import { ReportPanel } from './report-panel';
import {
  Download,
  Eye,
  Search,
  Star,
  Trash2,
  UserCheck,
  ShieldAlert,
  CheckCircle2,
} from 'lucide-react';

/* ============================================================================
   1. EXECUTIVE DASHBOARD VIEW
   ============================================================================ */
export function DashboardView({
  scans,
  onSelectScan,
  onNavigateScanner,
}: {
  scans: StandardizedScanReport[];
  onSelectScan: (report: StandardizedScanReport) => void;
  onNavigateScanner: () => void;
}) {
  const totalScans = scans.length;
  const criticalCount = scans.filter((s) => s.verdict === 'CRITICAL').length;
  const highRiskCount = scans.filter((s) => s.verdict === 'HIGH RISK').length;
  const suspiciousCount = scans.filter((s) => s.verdict === 'SUSPICIOUS').length;
  const safeCount = scans.filter(
    (s) => s.verdict === 'SAFE / NO KNOWN THREAT DETECTED' || s.verdict === 'LOW RISK'
  ).length;
  const threatsDetected = criticalCount + highRiskCount + suspiciousCount;
  const detectionRate = totalScans > 0 ? Math.round((threatsDetected / totalScans) * 100) : 0;

  const vectorCounts: Record<string, number> = {
    url: scans.filter((s) => s.scanType === 'url').length,
    apk: scans.filter((s) => s.scanType === 'apk').length,
    image: scans.filter((s) => s.scanType === 'image').length,
    audio: scans.filter((s) => s.scanType === 'audio').length,
    message: scans.filter((s) => s.scanType === 'message').length,
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            Security Telemetry & Threat Overview
          </h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Real-time metrics calculated from persisted multi-vector fraud inspections.
          </p>
        </div>
        <button
          type="button"
          onClick={onNavigateScanner}
          className="px-4 py-2 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 text-white transition-colors whitespace-nowrap shrink-0"
        >
          Launch New Scan
        </button>
      </div>

      {/* 4-Column KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-1">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Total Multi-Vector Scans
          </span>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {totalScans}
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            URL: {vectorCounts.url} · APK: {vectorCounts.apk} · Msg: {vectorCounts.message}
          </p>
        </div>

        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-1">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Active Threats Flagged
          </span>
          <div className="text-2xl font-bold font-mono tabular-nums text-red-600 dark:text-red-400">
            {threatsDetected}
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            Critical: {criticalCount} · High: {highRiskCount} · Suspicious: {suspiciousCount}
          </p>
        </div>

        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-1">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Verified Benign / Low Risk
          </span>
          <div className="text-2xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
            {safeCount}
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            Trust Score 61–100 threshold
          </p>
        </div>

        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-1">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Threat Detection Ratio
          </span>
          <div className="text-2xl font-bold font-mono tabular-nums text-sky-600 dark:text-sky-400">
            {detectionRate}%
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            Across 5 forensic engines
          </p>
        </div>
      </div>

      {/* Vector Distribution & Recent Inspections */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-4 p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Inspection Volume by Vector
          </h3>
          <div className="space-y-3">
            {[
              { key: 'url', label: 'URL & Website Phishing' },
              { key: 'apk', label: 'Android APK Binaries' },
              { key: 'image', label: 'Image & Receipt Forensics' },
              { key: 'audio', label: 'Call & Voice Transcripts' },
              { key: 'message', label: 'SMS & Email Messages' },
            ].map((v) => {
              const count = vectorCounts[v.key] || 0;
              const pct = totalScans > 0 ? Math.round((count / totalScans) * 100) : 0;
              return (
                <div key={v.key} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-700 dark:text-slate-300">{v.label}</span>
                    <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {count} ({pct}%)
                    </span>
                  </div>
                  <div className="w-full h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-sky-600 dark:bg-sky-500"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="lg:col-span-8 p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Recent Forensic Inspections
          </h3>
          {scans.length === 0 ? (
            <p className="text-xs text-slate-500 py-8 text-center">
              No scan records found. Run a scan in the Workstation to populate live telemetry.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 pr-3 font-medium">Scan ID</th>
                    <th className="py-2.5 px-3 font-medium">Vector</th>
                    <th className="py-2.5 px-3 font-medium">Target</th>
                    <th className="py-2.5 px-3 font-medium">Verdict</th>
                    <th className="py-2.5 px-3 font-medium text-right">Score</th>
                    <th className="py-2.5 pl-3 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  {scans.slice(0, 6).map((s) => (
                    <tr
                      key={s.scanId}
                      className="hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                    >
                      <td className="py-3 pr-3 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {s.scanId}
                      </td>
                      <td className="py-3 px-3 uppercase font-mono text-slate-700 dark:text-slate-300">
                        {s.scanType}
                      </td>
                      <td className="py-3 px-3 max-w-xs truncate text-slate-900 dark:text-slate-100">
                        {s.target}
                      </td>
                      <td className="py-3 px-3 font-semibold whitespace-nowrap">
                        <span
                          className={
                            s.verdict === 'CRITICAL' || s.verdict === 'HIGH RISK'
                              ? 'text-red-600 dark:text-red-400'
                              : s.verdict === 'SUSPICIOUS'
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-emerald-600 dark:text-emerald-400'
                          }
                        >
                          {s.verdict}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-right font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                        {s.trustScore}/100
                      </td>
                      <td className="py-3 pl-3 text-right">
                        <button
                          type="button"
                          onClick={() => onSelectScan(s)}
                          className="text-sky-600 dark:text-sky-400 hover:underline font-medium whitespace-nowrap"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

/* ============================================================================
   2. SCAN HISTORY VIEW
   ============================================================================ */
export function HistoryView({
  scans,
  onDeleteScan,
}: {
  scans: StandardizedScanReport[];
  onDeleteScan: (scanId: string) => Promise<void>;
}) {
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [verdictFilter, setVerdictFilter] = useState<string>('ALL');
  const [selectedReport, setSelectedReport] = useState<StandardizedScanReport | null>(null);

  const filtered = scans.filter((s) => {
    if (typeFilter !== 'all' && s.scanType !== typeFilter) return false;
    if (verdictFilter !== 'ALL' && s.verdict !== verdictFilter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        s.target.toLowerCase().includes(q) ||
        s.scanId.toLowerCase().includes(q) ||
        s.summary.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const handleExportAllJson = () => {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `octa-scan-history-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            Forensic Scan History ({filtered.length})
          </h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Search, filter, inspect full technical reports, or export structured JSON archives.
          </p>
        </div>

        <button
          type="button"
          onClick={handleExportAllJson}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
        >
          <Download className="w-3.5 h-3.5" />
          Export Filtered JSON
        </button>
      </div>

      {/* Filter Bar */}
      <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            aria-label="Search scan history"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by target URL, filename, scan ID, or finding..."
            className="w-full pl-9 pr-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
          />
        </div>

        <select
          aria-label="Filter by scan vector"
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          className="px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-800 dark:text-slate-200"
        >
          <option value="all">All Vectors</option>
          <option value="url">URL & Website</option>
          <option value="apk">Android APK</option>
          <option value="image">Image Forensics</option>
          <option value="audio">Call & Audio</option>
          <option value="message">SMS & Email</option>
        </select>

        <select
          aria-label="Filter by verdict"
          value={verdictFilter}
          onChange={(e) => setVerdictFilter(e.target.value)}
          className="px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-800 dark:text-slate-200"
        >
          <option value="ALL">All Verdicts</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH RISK">HIGH RISK</option>
          <option value="SUSPICIOUS">SUSPICIOUS</option>
          <option value="LOW RISK">LOW RISK</option>
          <option value="SAFE / NO KNOWN THREAT DETECTED">SAFE</option>
        </select>
      </div>

      {selectedReport && (
        <ReportPanel
          report={selectedReport}
          onClose={() => setSelectedReport(null)}
        />
      )}

      {/* History Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        {filtered.length === 0 ? (
          <div className="p-10 text-center text-xs text-slate-500 dark:text-slate-400">
            No scan history records match your current filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-xs text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-4 font-medium">Scan ID</th>
                  <th className="py-3 px-3 font-medium">Vector</th>
                  <th className="py-3 px-3 font-medium">Target Artifact</th>
                  <th className="py-3 px-3 font-medium">Verdict</th>
                  <th className="py-3 px-3 font-medium text-right">Trust Score</th>
                  <th className="py-3 px-3 font-medium">Timestamp</th>
                  <th className="py-3 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {filtered.map((item) => (
                  <tr
                    key={item.scanId}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="py-3.5 px-4 font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {item.scanId}
                    </td>
                    <td className="py-3.5 px-3 uppercase font-mono text-slate-600 dark:text-slate-400">
                      {item.scanType}
                    </td>
                    <td className="py-3.5 px-3 max-w-xs truncate font-medium text-slate-900 dark:text-slate-100">
                      {item.target}
                    </td>
                    <td className="py-3.5 px-3 font-semibold whitespace-nowrap">
                      <span
                        className={
                          item.verdict === 'CRITICAL' || item.verdict === 'HIGH RISK'
                            ? 'text-red-600 dark:text-red-400'
                            : item.verdict === 'SUSPICIOUS'
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-emerald-600 dark:text-emerald-400'
                        }
                      >
                        {item.verdict}
                      </span>
                    </td>
                    <td className="py-3.5 px-3 text-right font-mono tabular-nums font-bold text-slate-900 dark:text-slate-100">
                      {item.trustScore}/100
                    </td>
                    <td className="py-3.5 px-3 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {new Date(item.timestamp).toLocaleString()}
                    </td>
                    <td className="py-3.5 px-4 text-right whitespace-nowrap space-x-2">
                      <button
                        type="button"
                        onClick={() => setSelectedReport(item)}
                        aria-label={`View report ${item.scanId}`}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        Report
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteScan(item.scanId)}
                        aria-label={`Delete scan ${item.scanId}`}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-200 dark:border-slate-700 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

/* ============================================================================
   3. THREAT INTEL & COMMUNITY FRAUD REPORTING VIEW
   ============================================================================ */
export function ThreatIntelView({
  verifiedThreats,
  communityReports,
  currentUser,
  onReportSubmitted,
}: {
  verifiedThreats: ThreatIntelFeedItem[];
  communityReports: CommunityReportRecord[];
  currentUser: PublicUserProfile | null;
  onReportSubmitted: (newReport: CommunityReportRecord) => void;
}) {
  const [category, setCategory] = useState('Fraudulent Website');
  const [target, setTarget] = useState('');
  const [description, setDescription] = useState('');
  const [evidenceReference, setEvidenceReference] = useState('');
  const [reporterName, setReporterName] = useState(currentUser?.fullName || '');
  const [submitting, setSubmitting] = useState(false);
  const [feedbackMsg, setFeedbackMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(
    null
  );

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedbackMsg(null);
    setSubmitting(true);

    try {
      const res = await fetch('/api/community', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          reporterName: reporterName || currentUser?.fullName || 'Community Member',
          category,
          target,
          description,
          evidenceReference,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || 'Failed to submit fraud report.');
      }
      onReportSubmitted(data.report);
      setTarget('');
      setDescription('');
      setEvidenceReference('');
      setFeedbackMsg({
        type: 'ok',
        text: 'Community fraud report recorded and queued for analyst verification.',
      });
    } catch (err) {
      setFeedbackMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Submission error.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-8">
      {/* Left 7 Cols: Verified Threat Feed & Community Reports */}
      <div className="lg:col-span-7 space-y-6">
        <div className="space-y-1">
          <h2 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            Verified Threat Intelligence & Community Advisories
          </h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Strictly separates verified OCTA lab advisories from user-submitted community reports.
          </p>
        </div>

        <div className="space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Verified External & Lab Intelligence ({verifiedThreats.length})
          </h3>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900">
            {verifiedThreats.map((item) => (
              <div key={item.threatId} className="p-4 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  <span>
                    {item.threatId} · {item.category} · {item.source}
                  </span>
                  <span className="font-semibold text-red-600 dark:text-red-400">
                    {item.severity} · VERIFIED
                  </span>
                </div>
                <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {item.threatName}
                </h4>
                <p className="text-xs font-mono text-sky-600 dark:text-sky-400 break-all">
                  Indicator: {item.target}
                </p>
                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                  {item.description}
                </p>
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Community-Submitted Fraud Reports ({communityReports.length})
          </h3>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900">
            {communityReports.map((rep) => (
              <div key={rep.reportId} className="p-4 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  <span>
                    {rep.reportId} · {rep.category} · Reported by {rep.reporterName}
                  </span>
                  <span
                    className={
                      rep.status === 'verified'
                        ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                        : 'text-amber-600 dark:text-amber-400 font-semibold'
                    }
                  >
                    STATUS: {rep.status.toUpperCase()}
                  </span>
                </div>
                <p className="text-xs font-mono text-slate-900 dark:text-slate-100 break-all font-semibold">
                  Target: {rep.target}
                </p>
                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                  {rep.description}
                </p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Right 5 Cols: Report a Fraud Artifact Form */}
      <div className="lg:col-span-5">
        <form
          onSubmit={handleSubmit}
          className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-4"
        >
          <div className="space-y-1">
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Submit Community Fraud Report
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Report malicious URLs, phishing SMS numbers, sideloaded APKs, or forged payment screenshots.
            </p>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="comm-reporter"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Your Name or Alias
            </label>
            <input
              id="comm-reporter"
              type="text"
              value={reporterName}
              onChange={(e) => setReporterName(e.target.value)}
              placeholder="Aarav Mehta or Anonymous Analyst"
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="comm-category"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Threat Category
            </label>
            <select
              id="comm-category"
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
            >
              <option value="Fraudulent Website">Fraudulent Website / Phishing Link</option>
              <option value="Suspicious Phone Number">Suspicious Phone Number / Vishing</option>
              <option value="Malicious APK">Malicious Android APK</option>
              <option value="Fake Payment Request">Fake UPI / Payment Screenshot</option>
              <option value="Phishing SMS or Email">Phishing SMS or Email Lure</option>
            </select>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="comm-target"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Suspicious Target (URL, Phone Number, APK Filename, or Sender)
            </label>
            <input
              id="comm-target"
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="https://fake-kyc-update-bank.top or +91 98920-04419"
              className="w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="comm-desc"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Incident Description & Observed Pretext
            </label>
            <textarea
              id="comm-desc"
              rows={3}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe how the link, file, or caller attempted to deceive the recipient..."
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="comm-evidence"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Evidence Reference / Hash / UTR (Optional)
            </label>
            <input
              id="comm-evidence"
              type="text"
              value={evidenceReference}
              onChange={(e) => setEvidenceReference(e.target.value)}
              placeholder="SHA-256 hash or SMS header ID"
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
            />
          </div>

          {feedbackMsg && (
            <div
              role="status"
              className={`p-3 rounded-lg text-xs ${
                feedbackMsg.type === 'ok'
                  ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800'
                  : 'bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300 border border-red-200 dark:border-red-800'
              }`}
            >
              {feedbackMsg.text}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 px-4 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white transition-colors"
          >
            {submitting ? 'Submitting Report...' : 'Submit Threat Report'}
          </button>
        </form>
      </div>
    </div>
  );
}

/* ============================================================================
   4. FEEDBACK & RATINGS VIEW
   ============================================================================ */
export function FeedbackView({
  reviews,
  summary,
  currentUser,
  onReviewAdded,
}: {
  reviews: Array<{
    reviewId: string;
    userName: string;
    overallRating: number;
    easeOfUseRating: number;
    accuracyRating: number;
    category: string;
    writtenReview: string;
    improvementSuggestions: string;
    timestamp: string;
  }>;
  summary: {
    averageRating: number;
    easeOfUseAvg: number;
    accuracyAvg: number;
    totalReviews: number;
    satisfactionPercent: number;
    distribution: Record<number, number>;
  };
  currentUser: PublicUserProfile | null;
  onReviewAdded: () => Promise<void>;
}) {
  const [userName, setUserName] = useState(currentUser?.fullName || '');
  const [userEmail, setUserEmail] = useState(currentUser?.email || '');
  const [overallRating, setOverallRating] = useState(5);
  const [easeOfUseRating, setEaseOfUseRating] = useState(5);
  const [accuracyRating, setAccuracyRating] = useState(5);
  const [category, setCategory] = useState('Fraud Detection Accuracy');
  const [writtenReview, setWrittenReview] = useState('');
  const [improvementSuggestions, setImprovementSuggestions] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [statusMessage, setStatusMessage] = useState<{
    type: 'ok' | 'err';
    text: string;
  } | null>(null);

  const handleSubmitReview = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMessage(null);
    setSubmitting(true);

    try {
      const res = await fetch('/api/feedback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          userName: userName || currentUser?.fullName,
          userEmail: userEmail || currentUser?.email,
          overallRating,
          easeOfUseRating,
          accuracyRating,
          category,
          writtenReview,
          improvementSuggestions,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || 'Could not submit review.');
      }

      setWrittenReview('');
      setImprovementSuggestions('');
      setStatusMessage({
        type: 'ok',
        text: data.message || 'Review published.',
      });
      await onReviewAdded();
    } catch (err) {
      setStatusMessage({
        type: 'err',
        text: err instanceof Error ? err.message : 'Review submission failed.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-8">
      {/* Top Rating Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-1">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Average Platform Rating
          </span>
          <div className="flex items-baseline gap-2">
            <span className="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
              {summary.averageRating.toFixed(1)}
            </span>
            <span className="text-xs text-amber-500 font-mono">/ 5.0</span>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
            Based on {summary.totalReviews} verified reviews
          </p>
        </div>

        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-1">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Detection Accuracy Score
          </span>
          <div className="text-2xl font-bold font-mono tabular-nums text-sky-600 dark:text-sky-400">
            {summary.accuracyAvg.toFixed(1)} / 5.0
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Multi-vector forensic clarity
          </p>
        </div>

        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-1">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Workstation Ease of Use
          </span>
          <div className="text-2xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
            {summary.easeOfUseAvg.toFixed(1)} / 5.0
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Analyst & citizen usability
          </p>
        </div>

        <div className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-1">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            User Satisfaction Rate
          </span>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {summary.satisfactionPercent}%
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Reviews rated 4 stars or higher
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8">
        {/* Left 7 Cols: Public Reviews List */}
        <div className="lg:col-span-7 space-y-4">
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Public Analyst & Citizen Reviews ({reviews.length})
          </h3>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900">
            {reviews.map((r) => (
              <div key={r.reviewId} className="p-5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {r.userName}
                  </span>
                  <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {r.overallRating}/5 Stars · {r.category} ·{' '}
                    {new Date(r.timestamp).toLocaleDateString()}
                  </span>
                </div>
                <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                  {r.writtenReview}
                </p>
                {r.improvementSuggestions && (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Suggestion: {r.improvementSuggestions}
                  </p>
                )}
              </div>
            ))}
          </div>
        </div>

        {/* Right 5 Cols: Submit Review Form */}
        <div className="lg:col-span-5">
          <form
            onSubmit={handleSubmitReview}
            className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-4"
          >
            <div className="space-y-1">
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Submit Platform Rating & Feedback
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Your email is verified privately and never displayed on the public review board.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label
                  htmlFor="rev-name"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Full Name
                </label>
                <input
                  id="rev-name"
                  type="text"
                  value={userName}
                  onChange={(e) => setUserName(e.target.value)}
                  placeholder="Priya Nair"
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                />
              </div>

              <div className="space-y-1">
                <label
                  htmlFor="rev-email"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Email Address (Private)
                </label>
                <input
                  id="rev-email"
                  type="email"
                  value={userEmail}
                  onChange={(e) => setUserEmail(e.target.value)}
                  placeholder="priya@example.com"
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Overall Star Rating ({overallRating} / 5)
              </span>
              <div className="flex items-center gap-1.5">
                {[1, 2, 3, 4, 5].map((star) => (
                  <button
                    key={star}
                    type="button"
                    aria-label={`Rate ${star} stars`}
                    onClick={() => setOverallRating(star)}
                    className={`p-1.5 rounded border transition-colors ${
                      star <= overallRating
                        ? 'border-amber-400 bg-amber-500/10 text-amber-500'
                        : 'border-slate-200 dark:border-slate-800 text-slate-400'
                    }`}
                  >
                    <Star className="w-4 h-4 fill-current" />
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <label
                  htmlFor="rev-accuracy"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Detection Accuracy (1–5)
                </label>
                <select
                  id="rev-accuracy"
                  value={accuracyRating}
                  onChange={(e) => setAccuracyRating(Number(e.target.value))}
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                >
                  {[5, 4, 3, 2, 1].map((n) => (
                    <option key={n} value={n}>
                      {n} / 5
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-1">
                <label
                  htmlFor="rev-ease"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Ease of Use (1–5)
                </label>
                <select
                  id="rev-ease"
                  value={easeOfUseRating}
                  onChange={(e) => setEaseOfUseRating(Number(e.target.value))}
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
                >
                  {[5, 4, 3, 2, 1].map((n) => (
                    <option key={n} value={n}>
                      {n} / 5
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="space-y-1">
              <label
                htmlFor="rev-category"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Feedback Category
              </label>
              <select
                id="rev-category"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
              >
                <option value="Fraud Detection Accuracy">Fraud Detection Accuracy</option>
                <option value="User Experience">User Experience</option>
                <option value="Performance">Performance</option>
                <option value="Feature Request">Feature Request</option>
                <option value="Bug Report">Bug Report</option>
              </select>
            </div>

            <div className="space-y-1">
              <label
                htmlFor="rev-written"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Written Review
              </label>
              <textarea
                id="rev-written"
                rows={3}
                value={writtenReview}
                onChange={(e) => setWrittenReview(e.target.value)}
                placeholder="Share how OCTA helped you inspect a suspicious link, APK, or message..."
                className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
              />
            </div>

            <div className="space-y-1">
              <label
                htmlFor="rev-suggestion"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Improvement Suggestions (Optional)
              </label>
              <input
                id="rev-suggestion"
                type="text"
                value={improvementSuggestions}
                onChange={(e) => setImprovementSuggestions(e.target.value)}
                placeholder="Any threat feeds or features you would like added?"
                className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
              />
            </div>

            {statusMessage && (
              <div
                role="status"
                className={`p-3 rounded-lg text-xs ${
                  statusMessage.type === 'ok'
                    ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800'
                    : 'bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300 border border-red-200 dark:border-red-800'
                }`}
              >
                {statusMessage.text}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-2.5 px-4 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white transition-colors"
            >
              {submitting ? 'Publishing Review...' : 'Publish Review'}
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}

/* ============================================================================
   5. AUTHENTICATION, USER PROFILE & ADMIN CONSOLE VIEW
   ============================================================================ */
export function AccountAndAdminView({
  currentUser,
  onAuthChanged,
}: {
  currentUser: PublicUserProfile | null;
  onAuthChanged: (user: PublicUserProfile | null) => void;
}) {
  const [authTab, setAuthTab] = useState<'login' | 'register' | 'recovery'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [fullName, setFullName] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [newResetPassword, setNewResetPassword] = useState('');
  const [statusMsg, setStatusMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [loading, setLoading] = useState(false);

  // Profile editor states
  const [editNameDraft, setEditNameDraft] = useState<string | null>(null);
  const editName = editNameDraft ?? (currentUser?.fullName || '');
  const [currentPwd, setCurrentPwd] = useState('');
  const [newPwd, setNewPwd] = useState('');

  // Admin dataset state
  const [adminData, setAdminData] = useState<{
    overview: {
      totalUsers: number;
      totalScans: number;
      detectedThreats: number;
      totalFeedback: number;
      averageRating: number;
      pendingCommunityReports: number;
    };
    users: PublicUserProfile[];
    reviews: Array<{
      reviewId: string;
      userName: string;
      userEmail: string;
      overallRating: number;
      writtenReview: string;
      isVisible: boolean;
    }>;
    communityReports: CommunityReportRecord[];
  } | null>(null);

  const loadAdminConsole = async () => {
    try {
      const res = await fetch('/api/admin');
      const data = await res.json();
      if (res.ok && data.success) {
        setAdminData(data);
      }
    } catch {
      // Ignore non-admin error
    }
  };

  const currentUserId = currentUser?.id || null;
  const currentUserRole = currentUser?.role || null;

  React.useEffect(() => {
    if (!currentUserId || currentUserRole !== 'admin') {
      return;
    }
    let active = true;
    fetch('/api/admin')
      .then((res) => res.json())
      .then((data) => {
        if (active && data?.success) {
          setAdminData(data);
        }
      })
      .catch(() => {
        // Ignore error
      });
    return () => {
      active = false;
    };
  }, [currentUserId, currentUserRole]);

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg(null);
    setLoading(true);

    try {
      if (authTab === 'login') {
        const res = await fetch('/api/auth', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'login', email, password }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Login failed.');
        onAuthChanged(data.user);
      } else if (authTab === 'register') {
        const res = await fetch('/api/auth', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            action: 'register',
            fullName,
            email,
            password,
            confirmPassword,
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Registration failed.');
        onAuthChanged(data.user);
      } else if (authTab === 'recovery') {
        if (!resetToken) {
          const res = await fetch('/api/auth', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'forgot-password', email }),
          });
          const data = await res.json();
          if (!res.ok || !data.success) throw new Error(data.error || 'Recovery failed.');
          if (data.recoveryTokenPreview) {
            setResetToken(data.recoveryTokenPreview);
          }
          setStatusMsg({
            type: 'ok',
            text: data.recoveryTokenPreview
              ? `Recovery token issued: ${data.recoveryTokenPreview}. Enter a new password below.`
              : data.message,
          });
        } else {
          const res = await fetch('/api/auth', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              action: 'reset-password',
              token: resetToken,
              newPassword: newResetPassword,
            }),
          });
          const data = await res.json();
          if (!res.ok || !data.success) throw new Error(data.error || 'Password reset failed.');
          onAuthChanged(data.user);
        }
      }
    } catch (err) {
      setStatusMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Authentication error.',
      });
    } finally {
      setLoading(false);
    }
  };

  const handleLogout = async () => {
    await fetch('/api/auth', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'logout' }),
    });
    onAuthChanged(null);
  };

  const handleUpdateProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg(null);
    setLoading(true);
    try {
      const res = await fetch('/api/profile', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fullName: editName,
          currentPassword: currentPwd || undefined,
          newPassword: newPwd || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.success) throw new Error(data.error || 'Profile update failed.');
      onAuthChanged(data.profile);
      setCurrentPwd('');
      setNewPwd('');
      setStatusMsg({ type: 'ok', text: 'Profile updated successfully.' });
    } catch (err) {
      setStatusMsg({
        type: 'err',
        text: err instanceof Error ? err.message : 'Failed to update profile.',
      });
    } finally {
      setLoading(false);
    }
  };

  const handleAdminAction = async (payload: Record<string, unknown>) => {
    try {
      const res = await fetch('/api/admin', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (res.ok) {
        await loadAdminConsole();
      }
    } catch {
      // Ignore error
    }
  };

  if (!currentUser) {
    return (
      <div className="max-w-xl mx-auto space-y-6">
        <div className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-5">
          <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-4">
            <div className="flex items-center gap-2">
              {(['login', 'register', 'recovery'] as const).map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => {
                    setAuthTab(t);
                    setStatusMsg(null);
                  }}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                    authTab === t
                      ? 'bg-sky-600 text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`}
                >
                  {t === 'login'
                    ? 'Sign In'
                    : t === 'register'
                    ? 'Create Account'
                    : 'Password Recovery'}
                </button>
              ))}
            </div>
          </div>

          {/* Quick Demo Credentials Bar */}
          <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-slate-600 dark:text-slate-400">
              Instant Pre-Seeded RBAC Demo Accounts:
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setAuthTab('login');
                  setEmail('admin@octa-security.io');
                  setPassword('AdminOcta#2026');
                }}
                className="px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 font-mono"
              >
                Fill Admin
              </button>
              <button
                type="button"
                onClick={() => {
                  setAuthTab('login');
                  setEmail('aarav.mehta@octa-security.io');
                  setPassword('OctaShield#2025');
                }}
                className="px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 font-mono"
              >
                Fill Analyst
              </button>
            </div>
          </div>

          <form onSubmit={handleAuthSubmit} className="space-y-4">
            {authTab === 'register' && (
              <div className="space-y-1">
                <label
                  htmlFor="auth-fullname"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Full Name
                </label>
                <input
                  id="auth-fullname"
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Anurag Sharma"
                  className="w-full px-3.5 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
            )}

            <div className="space-y-1">
              <label
                htmlFor="auth-email"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Email Address
              </label>
              <input
                id="auth-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@octa-security.io"
                className="w-full px-3.5 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
              />
            </div>

            {authTab !== 'recovery' && (
              <div className="space-y-1">
                <label
                  htmlFor="auth-password"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Password
                </label>
                <input
                  id="auth-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full px-3.5 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
            )}

            {authTab === 'register' && (
              <div className="space-y-1">
                <label
                  htmlFor="auth-confirm"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Confirm Password
                </label>
                <input
                  id="auth-confirm"
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full px-3.5 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                />
              </div>
            )}

            {authTab === 'recovery' && resetToken && (
              <div className="space-y-3 pt-2 border-t border-slate-200 dark:border-slate-800">
                <div className="space-y-1">
                  <label
                    htmlFor="auth-token"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Recovery Token
                  </label>
                  <input
                    id="auth-token"
                    type="text"
                    value={resetToken}
                    onChange={(e) => setResetToken(e.target.value)}
                    className="w-full px-3.5 py-2 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
                <div className="space-y-1">
                  <label
                    htmlFor="auth-newpwd"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    New Password (min 8 chars)
                  </label>
                  <input
                    id="auth-newpwd"
                    type="password"
                    value={newResetPassword}
                    onChange={(e) => setNewResetPassword(e.target.value)}
                    className="w-full px-3.5 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950"
                  />
                </div>
              </div>
            )}

            {statusMsg && (
              <div
                role="alert"
                className={`p-3 rounded-lg text-xs ${
                  statusMsg.type === 'ok'
                    ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800'
                    : 'bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300 border border-red-200 dark:border-red-800'
                }`}
              >
                {statusMsg.text}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 px-4 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white transition-colors"
            >
              {loading
                ? 'Processing...'
                : authTab === 'login'
                ? 'Sign In to OCTA'
                : authTab === 'register'
                ? 'Register Account'
                : resetToken
                ? 'Complete Password Reset'
                : 'Generate Recovery Token'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-8">
      {/* Signed-In Profile Card */}
      <div className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <UserCheck className="w-5 h-5 text-sky-600 dark:text-sky-400" />
              <h2 className="text-lg font-bold text-slate-900 dark:text-slate-100">
                {currentUser.fullName}
              </h2>
            </div>
            <p className="text-xs font-mono text-slate-500 dark:text-slate-400">
              {currentUser.email} · Role: {currentUser.role.toUpperCase()} · Status:{' '}
              {currentUser.status.toUpperCase()}
            </p>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="px-4 py-2 text-xs font-semibold rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            Sign Out
          </button>
        </div>

        <form onSubmit={handleUpdateProfile} className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="space-y-1">
            <label
              htmlFor="prof-name"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Display Name
            </label>
            <input
              id="prof-name"
              type="text"
              value={editName}
              onChange={(e) => setEditNameDraft(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
            />
          </div>
          <div className="space-y-1">
            <label
              htmlFor="prof-curpwd"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Current Password (Only to change password)
            </label>
            <input
              id="prof-curpwd"
              type="password"
              value={currentPwd}
              onChange={(e) => setCurrentPwd(e.target.value)}
              placeholder="Leave blank to keep current"
              className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
            />
          </div>
          <div className="space-y-1">
            <label
              htmlFor="prof-newpwd"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              New Password
            </label>
            <div className="flex gap-2">
              <input
                id="prof-newpwd"
                type="password"
                value={newPwd}
                onChange={(e) => setNewPwd(e.target.value)}
                placeholder="Min 8 characters"
                className="flex-1 px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950"
              />
              <button
                type="submit"
                disabled={loading}
                className="px-4 py-2 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 text-white whitespace-nowrap shrink-0"
              >
                Save Profile
              </button>
            </div>
          </div>
        </form>

        {statusMsg && (
          <div className="text-xs text-emerald-600 dark:text-emerald-400">
            {statusMsg.text}
          </div>
        )}
      </div>

      {/* RBAC Admin Oversight Console */}
      {currentUser.role === 'admin' && adminData && (
        <div className="p-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 space-y-6">
          <div className="space-y-1 pb-4 border-b border-slate-200 dark:border-slate-800">
            <h3 className="text-base font-bold text-slate-900 dark:text-slate-100">
              Administrator RBAC Oversight Console
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              Users: {adminData.overview.totalUsers} · Total Scans:{' '}
              {adminData.overview.totalScans} · Detected Threats:{' '}
              {adminData.overview.detectedThreats} · Pending Community Reports:{' '}
              {adminData.overview.pendingCommunityReports}
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* User Account Governance */}
            <div className="space-y-3">
              <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Registered Accounts ({adminData.users.length})
              </h4>
              <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
                {adminData.users.map((u) => (
                  <div
                    key={u.id}
                    className="p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <div>
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        {u.fullName}
                      </div>
                      <div className="font-mono text-slate-500">
                        {u.email} · {u.role.toUpperCase()} · {u.status.toUpperCase()}
                      </div>
                    </div>
                    {u.id !== currentUser.id && (
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() =>
                            handleAdminAction({
                              entityType: 'user',
                              targetId: u.id,
                              status: u.status === 'active' ? 'suspended' : 'active',
                            })
                          }
                          className="px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          {u.status === 'active' ? 'Suspend' : 'Activate'}
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            {/* Community Report Verification Queue */}
            <div className="space-y-3">
              <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Community Fraud Report Moderation ({adminData.communityReports.length})
              </h4>
              <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
                {adminData.communityReports.map((c) => (
                  <div
                    key={c.reportId}
                    className="p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {c.target}
                      </div>
                      <div className="text-slate-500">
                        {c.reportId} · {c.category} · Status: {c.status.toUpperCase()}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() =>
                          handleAdminAction({
                            entityType: 'communityReport',
                            targetId: c.reportId,
                            status: 'verified',
                          })
                        }
                        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-emerald-300 dark:border-emerald-800 text-emerald-700 dark:text-emerald-300"
                      >
                        <CheckCircle2 className="w-3 h-3" />
                        Verify
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          handleAdminAction({
                            entityType: 'communityReport',
                            targetId: c.reportId,
                            status: 'rejected',
                          })
                        }
                        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-red-300 dark:border-red-800 text-red-600 dark:text-red-400"
                      >
                        <ShieldAlert className="w-3 h-3" />
                        Reject
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
