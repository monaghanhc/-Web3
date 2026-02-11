import './globals.css';
import type { Metadata } from 'next';
import type { ReactNode } from 'react';

export const metadata: Metadata = {
  title: 'Tier3Net Signed Feed',
  description: 'OIDC + WebAuthn signed and verified public interactions for Tier3Net'
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-950 text-slate-100 antialiased">
        <main className="mx-auto w-full max-w-4xl px-6 py-10">{children}</main>
      </body>
    </html>
  );
}
