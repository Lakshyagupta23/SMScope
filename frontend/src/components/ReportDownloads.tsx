import { useState } from 'react';
import { downloadReport, errorMessage } from '../lib/api';
import type { ReportFormat } from '../lib/api';

const FORMATS: { id: ReportFormat; label: string }[] = [
  { id: 'json', label: 'JSON' },
  { id: 'html', label: 'HTML' },
  { id: 'pdf', label: 'PDF' },
  { id: 'ids', label: 'Suricata (.rules)' },
  { id: 'stix', label: 'STIX (.json)' },
];

export function ReportDownloads({ analysisId }: { analysisId: string | null }) {
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState('');
  const download = async (format: ReportFormat) => {
    if (!analysisId) return;
    setPending(true); setMessage('');
    try { await downloadReport(format, analysisId); setMessage(`${format.toUpperCase()} received; download requested for analysis ${analysisId}.`); }
    catch (e) { setMessage(errorMessage(e)); }
    finally { setPending(false); }
  };
  return <div className="space-y-3">
    <p className="text-xs text-gray-400 break-all">Report scope: {analysisId || 'Select a single analysis ID in Dataset scope first.'}</p>
    <p className="text-xs text-gray-400">Exports include structured JSON, HTML/PDF posture reports, Suricata IDS rules, and STIX bundles. Reports describe captured evidence, not confirmed incidents or compliance certification.</p>
    <div className="flex flex-wrap gap-3">{FORMATS.map(({ id, label }) => <button key={id} disabled={!analysisId || pending} onClick={() => void download(id)} className="border border-primary/40 px-4 py-2 text-sm text-primary disabled:opacity-40">{pending ? 'Please wait' : `Download ${label}`}</button>)}</div>
    {message && <p role="status" className="text-sm text-amber-300">{message}</p>}
  </div>;
}
