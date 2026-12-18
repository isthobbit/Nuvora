import { useEffect, useState } from 'react';
import { api, type Alert } from '../api';
import { formatAgo } from '../format';

type Props = { onReview: () => void };

/** Security events about your account since you last dismissed them. */
export function AlertsBanner({ onReview }: Props) {
  const [alerts, setAlerts] = useState<Alert[]>([]);

  useEffect(() => {
    api.alerts().then(setAlerts, () => undefined);
  }, []);

  if (alerts.length === 0) return null;
  const warning = alerts.some((a) => a.severity === 'warning');

  async function dismiss() {
    const top = Math.max(...alerts.map((a) => a.id));
    setAlerts([]);
    await api.ackAlerts(top).catch(() => undefined);
  }

  return (
    <section className={`alerts card ${warning ? 'warning' : ''}`} role="status">
      <strong>{warning ? 'Check recent security activity' : 'Recent security activity'}</strong>
      <ul>
        {alerts.slice(0, 4).map((a) => (
          <li key={a.id}>
            {a.message} <span className="muted small">· {formatAgo(a.ts)}</span>
          </li>
        ))}
        {alerts.length > 4 && <li className="muted small">and {alerts.length - 4} more</li>}
      </ul>
      <p className="muted small">
        If you don't recognise something, remove the device and change your password.
      </p>
      <div className="row">
        <button className="secondary" onClick={onReview}>
          Review
        </button>
        <button className="secondary" onClick={dismiss}>
          Dismiss
        </button>
      </div>
    </section>
  );
}
