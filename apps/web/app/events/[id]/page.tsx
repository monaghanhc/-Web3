'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';

const API_BASE = process.env.NEXT_PUBLIC_API_BASE ?? 'http://localhost:8787';

interface EventDetail {
  ok: boolean;
  id: string;
  signer: {
    issuer: string;
    subject: string;
    display_name: string;
  };
  verifier_friendly: unknown;
  raw_json: string;
}

export default function EventDetailPage({ params }: { params: { id: string } }) {
  const [detail, setDetail] = useState<EventDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    async function loadDetail() {
      setLoading(true);
      setError(null);
      try {
        const response = await fetch(`${API_BASE}/events/${params.id}`);
        if (!response.ok) {
          throw new Error(`event_detail_failed:${response.status}`);
        }

        const body = (await response.json()) as EventDetail;
        if (active) {
          setDetail(body);
        }
      } catch (loadError) {
        if (active) {
          setError(loadError instanceof Error ? loadError.message : 'event_detail_load_failed');
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    void loadDetail();

    return () => {
      active = false;
    };
  }, [params.id]);

  return (
    <section className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold text-slate-100">Event Detail</h1>
        <Link className="text-sm text-cyan-300 hover:underline" href="/">
          Back to feed
        </Link>
      </div>

      {loading && <p className="text-sm text-slate-400">Loading event...</p>}
      {error && <p className="text-sm text-rose-300">{error}</p>}

      {detail && (
        <div className="space-y-4">
          <div className="rounded-lg border border-slate-800 bg-slate-900 p-4">
            <p className="text-sm text-slate-300">
              Signer: <span className="text-slate-100">{detail.signer.display_name}</span>
            </p>
            <p className="mt-1 text-xs break-all text-slate-400">
              {detail.signer.issuer} / {detail.signer.subject}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900 p-4">
            <h2 className="text-sm font-medium text-cyan-200">Verifier-Friendly Raw JSON</h2>
            <pre className="mt-3 overflow-auto rounded bg-slate-950 p-3 text-xs text-slate-200">
              {detail.raw_json}
            </pre>
          </div>
        </div>
      )}
    </section>
  );
}
