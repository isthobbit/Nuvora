import { useCallback, useEffect, useState } from 'react';
import { api, type AuditEntry } from '../api';
import { formatDate } from '../format';
import { ReauthCancelled, useReauth } from './Reauth';

type Props = { onError: (err: unknown) => void; onBack: () => void };

const FILTERS: [string, string][] = [
  ['', 'Everything'],
  ['auth.', 'Sign-ins'],
  ['file.', 'Files'],
  ['device.', 'Devices'],
  ['passkey.', 'Passkeys'],
  ['admin.', 'Admin'],
];

const OUTCOME_CLASS: Record<string, string> = { ok: 'ok', fail: 'warn', denied: 'warn', locked: 'warn' };

/** The audit log, newest first. Opening it requires a recent sign-in. */
export function Activity({ onError, onBack }: Props) {
  const withReauth = useReauth();
  const [filter, setFilter] = useState('');
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [next, setNext] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(
    async (before?: number) => {
      setBusy(true);
      try {
        const page = await withReauth(() => api.audit(before, filter || undefined));
        setEntries((old) => (before && old ? [...old, ...page.entries] : page.entries));
        setNext(page.next_before);
      } catch (err) {
        if (err instanceof ReauthCancelled) onBack();
        else onError(err);
      } finally {
        setBusy(false);
      }
    },
    [withReauth, filter, onError, onBack],
  );

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="activity">
      <div className="section-head">
        <h1 className="page-title">Activity</h1>
        <select
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          aria-label="Filter"
          className="auto"
        >
          {FILTERS.map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </div>
      {entries === null ? (
        <p className="muted">Loading…</p>
      ) : entries.length === 0 ? (
        <p className="muted">Nothing yet.</p>
      ) : (
        <ul className="entries audit">
          {entries.map((e) => (
            <li key={e.id} className="audit-row">
              <span className={`badge ${OUTCOME_CLASS[e.outcome] ?? ''}`}>{e.outcome}</span>
              <div>
                <div>
                  <strong>{e.action}</strong> {e.target && <span className="break">{e.target}</span>}
                </div>
                <div className="muted small">
                  {formatDate(e.ts)} · {e.username ?? '—'} · {e.ip ?? '—'}
                  {e.detail ? ` · ${e.detail}` : ''}
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}
      {next && (
        <p>
          <button className="secondary" disabled={busy} onClick={() => load(next)}>
            Load older
          </button>
        </p>
      )}
    </div>
  );
}
