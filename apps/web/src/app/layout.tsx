import type { Metadata, Viewport } from 'next';
import { headers } from 'next/headers';
import { Inter } from 'next/font/google';
import './globals.css';

const inter = Inter({ subsets: ['latin'] });

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'ZYRO Connect — Connect Beyond Boundaries.',
  description:
    'Privacy-first, end-to-end encrypted messaging, WebRTC calling, communities, channels, student & business workspaces, and consent-gated ZYRO AI.',
  manifest: '/manifest.json',
  icons: {
    icon: '/favicon.ico',
    apple: '/icons/icon-180.png',
  },
};

export const viewport: Viewport = {
  themeColor: '#00A3FF',
  width: 'device-width',
  initialScale: 1,
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const nonce = (await headers()).get('x-nonce') || undefined;
  return (
    <html lang="en" className="dark" data-csp-nonce={nonce ? 'active' : undefined}>
      <body className={`${inter.className} antialiased min-h-screen`}>{children}</body>
    </html>
  );
}
