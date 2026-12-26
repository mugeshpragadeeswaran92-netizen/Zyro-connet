import type { Metadata } from 'next';
import { headers } from 'next/headers';
import { Inter } from 'next/font/google';
import './globals.css';

const inter = Inter({ subsets: ['latin'] });

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'ZYRO Connect — Master Administration Portal',
  description: 'RBAC-protected operations portal with zero access to private E2EE message plaintext.',
  icons: { icon: '/favicon.ico' },
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const nonce = (await headers()).get('x-nonce') || undefined;
  return (
    <html lang="en" data-csp-nonce={nonce ? 'active' : undefined}>
      <body className={`${inter.className} antialiased`}>{children}</body>
    </html>
  );
}
