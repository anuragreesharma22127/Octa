'use client';

import React, { useState } from 'react';
import { ScanMode, StandardizedScanReport } from '@/lib/octa-core';
import { ReportPanel } from './report-panel';
import {
  FileArchive,
  Globe,
  Image as ImageIcon,
  MessageSquareWarning,
  PhoneCall,
  Play,
  RotateCcw,
  Upload,
} from 'lucide-react';

interface ScannerWorkstationProps {
  onScanComplete: (report: StandardizedScanReport) => void;
  latestReport: StandardizedScanReport | null;
}

export function ScannerWorkstation({
  onScanComplete,
  latestReport,
}: ScannerWorkstationProps) {
  const [activeMode, setActiveMode] = useState<ScanMode>('url');
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Vector 1: URL
  const [urlInput, setUrlInput] = useState('');

  // Vector 2: APK
  const [apkLinkInput, setApkLinkInput] = useState('');
  const [apkFile, setApkFile] = useState<File | null>(null);

  // Vector 3: Image
  const [imageHintInput, setImageHintInput] = useState('');
  const [imageFile, setImageFile] = useState<File | null>(null);

  // Vector 4: Audio / Call
  const [phoneInput, setPhoneInput] = useState('');
  const [transcriptInput, setTranscriptInput] = useState('');
  const [audioFile, setAudioFile] = useState<File | null>(null);

  // Vector 5: Message (SMS / Email)
  const [senderInput, setSenderInput] = useState('');
  const [messageInput, setMessageInput] = useState('');

  const modes: Array<{
    id: ScanMode;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    description: string;
  }> = [
    {
      id: 'url',
      label: 'URL & Website',
      icon: Globe,
      description:
        'Inspect domains for phishing lexical tokens, IDN homograph lookalikes, TLS transport risks, and external threat blacklists.',
    },
    {
      id: 'apk',
      label: 'Android APK',
      icon: FileArchive,
      description:
        'Non-executed static binary and manifest inspection for SMS interception, Accessibility abuse, and sideloaded KYC trojans.',
    },
    {
      id: 'image',
      label: 'Image Forensics',
      icon: ImageIcon,
      description:
        'Inspect UPI receipts, payment screenshots, and media headers for editing software signatures and stripped EXIF segments.',
    },
    {
      id: 'audio',
      label: 'Call & Audio',
      icon: PhoneCall,
      description:
        'Analyze caller prefixes, voice recordings, and transcripts for "Digital Arrest" extortion and OTP solicitation scripts.',
    },
    {
      id: 'message',
      label: 'SMS & Email',
      icon: MessageSquareWarning,
      description:
        'Detect urgency coercion, personal mobile senders impersonating banks, and obfuscated shortlinks with inline trigger highlighting.',
    },
  ];

  const handleLoadSample = (sampleType: 'threat' | 'safe') => {
    setErrorMessage(null);
    if (activeMode === 'url') {
      setUrlInput(
        sampleType === 'threat'
          ? 'https://secure-bank-verification-example.com/kyc-login'
          : 'https://npci.org.in'
      );
    } else if (activeMode === 'apk') {
      setApkFile(null);
      setApkLinkInput(
        sampleType === 'threat'
          ? 'SBI_KYC_QuickUpdate_v4.2.apk (READ_SMS, BIND_ACCESSIBILITY_SERVICE)'
          : 'com.official-verified.calculator.apk'
      );
    } else if (activeMode === 'image') {
      setImageFile(null);
      setImageHintInput(
        sampleType === 'threat'
          ? 'forged_upi_receipt_utr_409188210492.png'
          : 'camera_original_invoice.png'
      );
    } else if (activeMode === 'audio') {
      setAudioFile(null);
      if (sampleType === 'threat') {
        setPhoneInput('+92 300 9821410');
        setTranscriptInput(
          'This is CBI Officer speaking from Cyber Cell. A customs parcel in your Aadhaar name contains narcotics. You are placed under Digital Arrest on Skype. Share your bank verification OTP immediately to avoid warrant execution.'
        );
      } else {
        setPhoneInput('1800-11-2211');
        setTranscriptInput(
          'Thank you for calling customer support. Your branch appointment is confirmed for Monday at 10:30 AM. We will never ask for your OTP or PIN.'
        );
      }
    } else if (activeMode === 'message') {
      if (sampleType === 'threat') {
        setSenderInput('+919876543210');
        setMessageInput(
          'URGENT: Dear customer, your SBI bank account will be suspended today due to pending PAN KYC update. Click https://bit.ly/sbi-kyc-portal immediately and enter your OTP to reactivate.'
        );
      } else {
        setSenderInput('AX-NPCIUP');
        setMessageInput(
          'Your monthly account e-statement for November is ready. View it inside the official mobile banking app. Never share your OTP or UPI PIN with anyone.'
        );
      }
    }
  };

  const handleResetCurrent = () => {
    setErrorMessage(null);
    setUrlInput('');
    setApkLinkInput('');
    setApkFile(null);
    setImageHintInput('');
    setImageFile(null);
    setPhoneInput('');
    setTranscriptInput('');
    setAudioFile(null);
    setSenderInput('');
    setMessageInput('');
  };

  const handleSubmitScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setLoading(true);

    try {
      let response: Response;

      if (activeMode === 'url') {
        response = await fetch('/api/scan/url', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: urlInput }),
        });
      } else if (activeMode === 'apk') {
        if (apkFile) {
          const fd = new FormData();
          fd.append('file', apkFile);
          if (apkLinkInput) fd.append('link', apkLinkInput);
          response = await fetch('/api/scan/apk', {
            method: 'POST',
            body: fd,
          });
        } else {
          response = await fetch('/api/scan/apk', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              fileName: apkLinkInput,
              link: apkLinkInput,
            }),
          });
        }
      } else if (activeMode === 'image') {
        if (imageFile) {
          const fd = new FormData();
          fd.append('file', imageFile);
          if (imageHintInput) fd.append('fileName', imageHintInput);
          response = await fetch('/api/scan/image', {
            method: 'POST',
            body: fd,
          });
        } else {
          response = await fetch('/api/scan/image', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ fileName: imageHintInput }),
          });
        }
      } else if (activeMode === 'audio') {
        if (audioFile) {
          const fd = new FormData();
          fd.append('file', audioFile);
          if (phoneInput) fd.append('phone', phoneInput);
          if (transcriptInput) fd.append('transcript', transcriptInput);
          response = await fetch('/api/scan/audio', {
            method: 'POST',
            body: fd,
          });
        } else {
          response = await fetch('/api/scan/audio', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              phone: phoneInput,
              transcript: transcriptInput,
            }),
          });
        }
      } else {
        response = await fetch('/api/scan/message', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            sender: senderInput,
            message: messageInput,
          }),
        });
      }

      const data = await response.json();
      if (!response.ok || !data.success) {
        throw new Error(data.error || 'Unable to complete fraud analysis.');
      }

      onScanComplete(data as StandardizedScanReport);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'An unexpected error occurred during scanning.'
      );
    } finally {
      setLoading(false);
    }
  };

  const currentModeObj = modes.find((m) => m.id === activeMode) || modes[0];

  return (
    <div className="space-y-8">
      {/* Workstation Card */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-xl p-6 space-y-6">
        {/* Vector Selector Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div
            role="tablist"
            aria-label="Fraud Detection Vectors"
            className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-100 dark:bg-slate-950 rounded-lg border border-slate-200/70 dark:border-slate-800"
          >
            {modes.map((m) => {
              const Icon = m.icon;
              const isSelected = activeMode === m.id;
              return (
                <button
                  key={m.id}
                  role="tab"
                  type="button"
                  aria-selected={isSelected}
                  onClick={() => {
                    setActiveMode(m.id);
                    setErrorMessage(null);
                  }}
                  className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    isSelected
                      ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{m.label}</span>
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => handleLoadSample('threat')}
              className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              Load Threat Specimen
            </button>
            <button
              type="button"
              onClick={() => handleLoadSample('safe')}
              className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              Load Benign Specimen
            </button>
            <button
              type="button"
              onClick={handleResetCurrent}
              aria-label="Reset Input Fields"
              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset
            </button>
          </div>
        </div>

        {/* Active Vector Description */}
        <div className="space-y-1">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            {currentModeObj.label} Inspector
          </h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            {currentModeObj.description}
          </p>
        </div>

        {/* Vector Form */}
        <form onSubmit={handleSubmitScan} className="space-y-4">
          {activeMode === 'url' && (
            <div className="space-y-2">
              <label
                htmlFor="octa-url-input"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Target Website or Link URL
              </label>
              <div className="flex flex-col sm:flex-row gap-3">
                <input
                  id="octa-url-input"
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://secure-bank-verification-example.com/login"
                  className="flex-1 px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
                <button
                  type="submit"
                  disabled={loading}
                  className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white transition-colors whitespace-nowrap shrink-0"
                >
                  <Play className="w-3.5 h-3.5" />
                  {loading ? 'Analyzing URL...' : 'Run URL Scan'}
                </button>
              </div>
            </div>
          )}

          {activeMode === 'apk' && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <label
                    htmlFor="octa-apk-file"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Upload Android Package (.apk) Binary (Max 25 MB, Non-Executed)
                  </label>
                  <label
                    htmlFor="octa-apk-file"
                    className="flex items-center justify-between px-4 py-3 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 cursor-pointer hover:border-sky-500 transition-colors"
                  >
                    <span className="text-xs text-slate-600 dark:text-slate-300 truncate">
                      {apkFile
                        ? `${apkFile.name} (${(apkFile.size / 1024).toFixed(1)} KB)`
                        : 'Select .apk file for static manifest & permission inspection'}
                    </span>
                    <Upload className="w-4 h-4 text-slate-400 shrink-0 ml-2" />
                    <input
                      id="octa-apk-file"
                      type="file"
                      accept=".apk,application/vnd.android.package-archive"
                      onChange={(e) => setApkFile(e.target.files?.[0] || null)}
                      className="sr-only"
                    />
                  </label>
                </div>

                <div className="space-y-2">
                  <label
                    htmlFor="octa-apk-link"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Or Package Filename / Sideload Link / Permission Signature
                  </label>
                  <input
                    id="octa-apk-link"
                    type="text"
                    value={apkLinkInput}
                    onChange={(e) => setApkLinkInput(e.target.value)}
                    placeholder="SBI_KYC_QuickUpdate_v4.2.apk"
                    className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
                  />
                </div>
              </div>
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={loading}
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white transition-colors whitespace-nowrap shrink-0"
                >
                  <Play className="w-3.5 h-3.5" />
                  {loading ? 'Inspecting APK...' : 'Run APK Scan'}
                </button>
              </div>
            </div>
          )}

          {activeMode === 'image' && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <label
                    htmlFor="octa-image-file"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Upload Payment Screenshot or Media Specimen (PNG, JPEG, WEBP)
                  </label>
                  <label
                    htmlFor="octa-image-file"
                    className="flex items-center justify-between px-4 py-3 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 cursor-pointer hover:border-sky-500 transition-colors"
                  >
                    <span className="text-xs text-slate-600 dark:text-slate-300 truncate">
                      {imageFile
                        ? `${imageFile.name} (${(imageFile.size / 1024).toFixed(1)} KB)`
                        : 'Choose image file for EXIF & visual tampering checks'}
                    </span>
                    <Upload className="w-4 h-4 text-slate-400 shrink-0 ml-2" />
                    <input
                      id="octa-image-file"
                      type="file"
                      accept="image/png,image/jpeg,image/webp"
                      onChange={(e) => setImageFile(e.target.files?.[0] || null)}
                      className="sr-only"
                    />
                  </label>
                </div>

                <div className="space-y-2">
                  <label
                    htmlFor="octa-image-hint"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Specimen Reference / Filename Label
                  </label>
                  <input
                    id="octa-image-hint"
                    type="text"
                    value={imageHintInput}
                    onChange={(e) => setImageHintInput(e.target.value)}
                    placeholder="forged_upi_receipt_utr_409188210492.png"
                    className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
                  />
                </div>
              </div>
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={loading}
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white transition-colors whitespace-nowrap shrink-0"
                >
                  <Play className="w-3.5 h-3.5" />
                  {loading ? 'Analyzing Media...' : 'Run Image Forensics'}
                </button>
              </div>
            </div>
          )}

          {activeMode === 'audio' && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <label
                    htmlFor="octa-phone-input"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Caller Phone Number / VOIP Prefix
                  </label>
                  <input
                    id="octa-phone-input"
                    type="text"
                    value={phoneInput}
                    onChange={(e) => setPhoneInput(e.target.value)}
                    placeholder="+92 300 9821410 or +91 98920-04419"
                    className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
                  />
                </div>

                <div className="space-y-2">
                  <label
                    htmlFor="octa-audio-file"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Optional Call Recording (.mp3, .wav, .m4a)
                  </label>
                  <label
                    htmlFor="octa-audio-file"
                    className="flex items-center justify-between px-4 py-2.5 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 cursor-pointer hover:border-sky-500 transition-colors"
                  >
                    <span className="text-xs text-slate-600 dark:text-slate-300 truncate">
                      {audioFile
                        ? `${audioFile.name} (${(audioFile.size / 1024).toFixed(1)} KB)`
                        : 'Upload audio file (optional)'}
                    </span>
                    <Upload className="w-4 h-4 text-slate-400 shrink-0 ml-2" />
                    <input
                      id="octa-audio-file"
                      type="file"
                      accept="audio/*"
                      onChange={(e) => setAudioFile(e.target.files?.[0] || null)}
                      className="sr-only"
                    />
                  </label>
                </div>
              </div>

              <div className="space-y-2">
                <label
                  htmlFor="octa-transcript-input"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Call Dialogue or Voicemail Transcript
                </label>
                <textarea
                  id="octa-transcript-input"
                  rows={3}
                  value={transcriptInput}
                  onChange={(e) => setTranscriptInput(e.target.value)}
                  placeholder="Paste what the caller said (e.g., Digital Arrest threats, CBI/Customs parcel claim, or requests for OTP / AnyDesk screen sharing)..."
                  className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={loading}
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white transition-colors whitespace-nowrap shrink-0"
                >
                  <Play className="w-3.5 h-3.5" />
                  {loading ? 'Analyzing Call...' : 'Run Call & Audio Scan'}
                </button>
              </div>
            </div>
          )}

          {activeMode === 'message' && (
            <div className="space-y-4">
              <div className="space-y-2">
                <label
                  htmlFor="octa-sender-input"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Sender Header / Phone Number / Email Address (Optional)
                </label>
                <input
                  id="octa-sender-input"
                  type="text"
                  value={senderInput}
                  onChange={(e) => setSenderInput(e.target.value)}
                  placeholder="+919876543210 or AX-SBIBNK"
                  className="w-full sm:max-w-md px-3.5 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 font-mono focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>

              <div className="space-y-2">
                <label
                  htmlFor="octa-message-input"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Suspicious SMS, WhatsApp, or Email Message Content
                </label>
                <textarea
                  id="octa-message-input"
                  rows={4}
                  value={messageInput}
                  onChange={(e) => setMessageInput(e.target.value)}
                  placeholder="Paste the full SMS, WhatsApp, or email body here..."
                  className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={loading}
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white transition-colors whitespace-nowrap shrink-0"
                >
                  <Play className="w-3.5 h-3.5" />
                  {loading ? 'Scanning Message...' : 'Run Message Scan'}
                </button>
              </div>
            </div>
          )}

          {errorMessage && (
            <div
              role="alert"
              className="p-3.5 rounded-lg border border-red-300 dark:border-red-800 bg-red-50 dark:bg-red-950/40 text-xs text-red-700 dark:text-red-300"
            >
              {errorMessage}
            </div>
          )}
        </form>
      </div>

      {/* Standardized Output Report */}
      {latestReport && <ReportPanel report={latestReport} />}
    </div>
  );
}
