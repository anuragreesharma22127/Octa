'use client';

import React, { useEffect, useState } from 'react';
import { StandardizedScanReport } from '@/lib/octa-core';
import {
  CommunityReportRecord,
  PublicUserProfile,
  ThreatIntelFeedItem,
} from '@/lib/database/store';
import { ScannerWorkstation } from '@/components/octa/scanner-workstation';
import {
  AccountAndAdminView,
  DashboardView,
  FeedbackView,
  HistoryView,
  ThreatIntelView,
} from '@/components/octa/views-panel';
import { Menu, Moon, Sun, X } from 'lucide-react';

type ActiveSection = 'scanner' | 'dashboard' | 'history' | 'intel' | 'feedback' | 'account';

export default function OctaPlatformPage() {
  const [activeSection, setActiveSection] = useState<ActiveSection>('scanner');
  const [darkMode, setDarkMode] = useState(true);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [currentUser, setCurrentUser] = useState<PublicUserProfile | null>(null);
  const [scans, setScans] = useState<StandardizedScanReport[]>([]);
  const [latestReport, setLatestReport] = useState<StandardizedScanReport | null>(null);
  const [verifiedThreats, setVerifiedThreats] = useState<ThreatIntelFeedItem[]>([]);
  const [communityReports, setCommunityReports] = useState<CommunityReportRecord[]>([]);
  const [reviews, setReviews] = useState<
    Array<{
      reviewId: string;
      userName: string;
      overallRating: number;
      easeOfUseRating: number;
      accuracyRating: number;
      category: string;
      writtenReview: string;
      improvementSuggestions: string;
      timestamp: string;
    }>
  >([]);
  const [feedbackSummary, setFeedbackSummary] = useState<{
    averageRating: number;
    easeOfUseAvg: number;
    accuracyAvg: number;
    totalReviews: number;
    satisfactionPercent: number;
    distribution: Record<number, number>;
  }>({
    averageRating: 5.0,
    easeOfUseAvg: 5.0,
    accuracyAvg: 4.5,
    totalReviews: 2,
    satisfactionPercent: 100,
    distribution: { 1: 0, 2: 0, 3: 0, 4: 0, 5: 2 },
  });

  const syncInitialData = async () => {
    try {
      const [authRes, historyRes, commRes, fbRes] = await Promise.all([
        fetch('/api/auth'),
        fetch('/api/history'),
        fetch('/api/community'),
        fetch('/api/feedback'),
      ]);

      if (authRes.ok) {
        const authData = await authRes.json();
        setCurrentUser(authData.user || null);
      }
      if (historyRes.ok) {
        const histData = await historyRes.json();
        const loadedScans = Array.isArray(histData.scans) ? histData.scans : [];
        setScans(loadedScans);
        if (loadedScans.length > 0 && !latestReport) {
          setLatestReport(loadedScans[0]);
        }
      }
      if (commRes.ok) {
        const commData = await commRes.json();
        setVerifiedThreats(commData.verifiedThreats || []);
        setCommunityReports(commData.communityReports || []);
      }
      if (fbRes.ok) {
        const fbData = await fbRes.json();
        if (fbData.summary) setFeedbackSummary(fbData.summary);
        if (Array.isArray(fbData.reviews)) setReviews(fbData.reviews);
      }
    } catch {
      // Fallback to initial state if offline
    }
  };

  useEffect(() => {
    let active = true;
    Promise.all([
      fetch('/api/auth'),
      fetch('/api/history'),
      fetch('/api/community'),
      fetch('/api/feedback'),
    ])
      .then(async ([authRes, historyRes, commRes, fbRes]) => {
        if (!active) return;
        if (authRes.ok) {
          const authData = await authRes.json();
          setCurrentUser(authData.user || null);
        }
        if (historyRes.ok) {
          const histData = await historyRes.json();
          const loadedScans = Array.isArray(histData.scans) ? histData.scans : [];
          setScans(loadedScans);
          if (loadedScans.length > 0) {
            setLatestReport((prev) => prev || loadedScans[0]);
          }
        }
        if (commRes.ok) {
          const commData = await commRes.json();
          setVerifiedThreats(commData.verifiedThreats || []);
          setCommunityReports(commData.communityReports || []);
        }
        if (fbRes.ok) {
          const fbData = await fbRes.json();
          if (fbData.summary) setFeedbackSummary(fbData.summary);
          if (Array.isArray(fbData.reviews)) setReviews(fbData.reviews);
        }
      })
      .catch(() => {
        // Offline fallback
      });
    return () => {
      active = false;
    };
  }, []);

  const toggleTheme = () => {
    const nextDark = !darkMode;
    setDarkMode(nextDark);
    if (typeof document !== 'undefined') {
      document.documentElement.classList.toggle('dark', nextDark);
    }
  };

  const handleScanComplete = (report: StandardizedScanReport) => {
    setLatestReport(report);
    setScans((prev) => [report, ...prev.filter((s) => s.scanId !== report.scanId)]);
  };

  const handleDeleteScan = async (scanId: string) => {
    try {
      const res = await fetch(`/api/history?scanId=${encodeURIComponent(scanId)}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        setScans((prev) => prev.filter((s) => s.scanId !== scanId));
        if (latestReport?.scanId === scanId) {
          setLatestReport(null);
        }
      }
    } catch {
      // Ignore error
    }
  };

  const navItems: Array<{ id: ActiveSection; label: string }> = [
    { id: 'scanner', label: 'Scanner' },
    { id: 'dashboard', label: 'Dashboard' },
    { id: 'history', label: 'History' },
    { id: 'intel', label: 'Threat Intel' },
    { id: 'feedback', label: 'Reviews' },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Strict 3-Zone Top Navigation Bar */}
      <header className="sticky top-0 z-30 flex items-center justify-between gap-8 px-6 py-4 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 backdrop-blur-xs">
        {/* Zone 1: Single Text Element Brand Wordmark */}
        <a
          href="#scanner"
          onClick={(e) => {
            e.preventDefault();
            setActiveSection('scanner');
          }}
          className="text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0"
        >
          OCTA
        </a>

        {/* Zone 2: 5 Concise Single-Line Navigation Links */}
        <nav
          aria-label="Primary Navigation"
          className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-600 dark:text-slate-300"
        >
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveSection(item.id)}
              className={`transition-colors whitespace-nowrap shrink-0 pb-0.5 ${
                activeSection === item.id
                  ? 'text-sky-600 dark:text-sky-400 border-b-2 border-sky-600 dark:border-sky-400 font-semibold'
                  : 'hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {item.label}
            </button>
          ))}
        </nav>

        {/* Zone 3: 1 Primary Action Button (+ Mobile menu trigger on small viewports) */}
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => setActiveSection('account')}
            className="px-4 py-2 text-xs font-semibold rounded-lg bg-slate-900 text-white dark:bg-sky-600 dark:hover:bg-sky-500 hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
          >
            {currentUser
              ? currentUser.role === 'admin'
                ? 'Admin Console'
                : currentUser.fullName.split(' ')[0]
              : 'Sign In'}
          </button>

          <button
            type="button"
            aria-label="Toggle Mobile Navigation"
            onClick={() => setMobileMenuOpen((prev) => !prev)}
            className="md:hidden p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200"
          >
            {mobileMenuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
          </button>
        </div>
      </header>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <nav
          aria-label="Mobile Navigation"
          className="md:hidden px-6 py-4 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-wrap gap-2"
        >
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setActiveSection(item.id);
                setMobileMenuOpen(false);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-md ${
                activeSection === item.id
                  ? 'bg-sky-600 text-white'
                  : 'text-slate-700 dark:text-slate-300 bg-slate-100 dark:bg-slate-800'
              }`}
            >
              {item.label}
            </button>
          ))}
        </nav>
      )}

      {/* Main Content Container */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-8">
        {/* Hero & Workspace Context Strip */}
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 pb-6 border-b border-slate-200 dark:border-slate-800">
          <div className="space-y-2 max-w-2xl">
            <div className="text-xs font-mono tabular-nums text-sky-600 dark:text-sky-400">
              Multi-Vector Fraud Intelligence & Forensics Platform · National Cyber Helpline: 1930
            </div>
            <h1
              className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-100"
              style={{ textWrap: 'balance' }}
            >
              Inspect Suspicious Links, Android APKs, Payment Screenshots, Calls, and Messages
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              Combines deterministic lexical, binary manifest, and EXIF forensic rules with server-side external threat feeds and Google Gemini multimodal analysis.
            </p>
          </div>

          {/* Workspace Utility Controls */}
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <div className="text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400 pr-2">
              Inspections: {scans.length} · Rating: {feedbackSummary.averageRating.toFixed(1)}/5.0
            </div>
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={darkMode ? 'Switch to Light Theme' : 'Switch to Dark Theme'}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              {darkMode ? (
                <>
                  <Sun className="w-3.5 h-3.5 text-amber-400" />
                  <span>Light Theme</span>
                </>
              ) : (
                <>
                  <Moon className="w-3.5 h-3.5 text-slate-700" />
                  <span>Dark Theme</span>
                </>
              )}
            </button>
          </div>
        </div>

        {/* Active View Content */}
        {activeSection === 'scanner' && (
          <ScannerWorkstation
            onScanComplete={handleScanComplete}
            latestReport={latestReport}
          />
        )}

        {activeSection === 'dashboard' && (
          <DashboardView
            scans={scans}
            onSelectScan={(rep) => {
              setLatestReport(rep);
              setActiveSection('scanner');
            }}
            onNavigateScanner={() => setActiveSection('scanner')}
          />
        )}

        {activeSection === 'history' && (
          <HistoryView scans={scans} onDeleteScan={handleDeleteScan} />
        )}

        {activeSection === 'intel' && (
          <ThreatIntelView
            verifiedThreats={verifiedThreats}
            communityReports={communityReports}
            currentUser={currentUser}
            onReportSubmitted={(newReport) =>
              setCommunityReports((prev) => [newReport, ...prev])
            }
          />
        )}

        {activeSection === 'feedback' && (
          <FeedbackView
            reviews={reviews}
            summary={feedbackSummary}
            currentUser={currentUser}
            onReviewAdded={syncInitialData}
          />
        )}

        {activeSection === 'account' && (
          <AccountAndAdminView
            currentUser={currentUser}
            onAuthChanged={(u) => {
              setCurrentUser(u);
              syncInitialData();
            }}
          />
        )}
      </main>

      {/* Clean Enterprise Footer */}
      <footer className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 py-6 px-6">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-500 dark:text-slate-400">
          <div>
            OCTA Multi-Vector Fraud Intelligence Platform · Web & Capacitor Android Architecture
          </div>
          <div className="flex flex-wrap items-center gap-4">
            <button
              type="button"
              onClick={() => setActiveSection('scanner')}
              className="hover:text-slate-900 dark:hover:text-slate-200"
            >
              Workstation
            </button>
            <span aria-hidden="true">·</span>
            <button
              type="button"
              onClick={() => setActiveSection('intel')}
              className="hover:text-slate-900 dark:hover:text-slate-200"
            >
              Report Fraud
            </button>
            <span aria-hidden="true">·</span>
            <button
              type="button"
              onClick={() => setActiveSection('feedback')}
              className="hover:text-slate-900 dark:hover:text-slate-200"
            >
              Platform Reviews
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
