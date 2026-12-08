import type { Metadata } from 'next';
import { Plus_Jakarta_Sans, JetBrains_Mono } from 'next/font/google';
import './globals.css';

const plusJakarta = Plus_Jakarta_Sans({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-sans',
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  weight: ['400', '500', '600'],
  variable: '--font-mono',
});

export const metadata: Metadata = {
  title: 'OCTA — Multi-Vector Fraud Intelligence Platform',
  description:
    'Enterprise cybersecurity and multi-vector fraud detection platform for inspecting suspicious URLs, Android APKs, payment screenshots, voice call transcripts, and SMS/email lures.',
  openGraph: {
    title: 'OCTA — Multi-Vector Fraud Intelligence Platform',
    description:
      'Enterprise cybersecurity and multi-vector fraud detection platform for inspecting suspicious URLs, Android APKs, payment screenshots, voice call transcripts, and SMS/email lures.',
    type: 'website',
  },
  twitter: {
    card: 'summary_large_image',
    title: 'OCTA — Multi-Vector Fraud Intelligence Platform',
    description:
      'Enterprise cybersecurity and multi-vector fraud detection platform for inspecting suspicious URLs, Android APKs, payment screenshots, voice call transcripts, and SMS/email lures.',
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${plusJakarta.variable} ${jetbrainsMono.variable} dark`} suppressHydrationWarning>
      <body
        className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 antialiased selection:bg-sky-500/20 selection:text-sky-600 dark:selection:text-sky-300"
        style={{ fontFamily: 'var(--font-sans), sans-serif' }}
        suppressHydrationWarning
      >
        {children}
      </body>
    </html>
  );
}
