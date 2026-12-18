import { useRef, useState } from 'react';
import { api, ApiError } from '../api';
import { formatSize } from '../format';

type Job = {
  id: number;
  file: File;
  progress: number;
  status: 'waiting' | 'uploading' | 'done' | 'error';
  message?: string;
};

type Props = { onUploaded: () => void; onUnauthorized: () => void };

let nextId = 1;

/** Sends files from the phone to the laptop inbox, one at a time, with progress. */
export function UploadPanel({ onUploaded, onUnauthorized }: Props) {
  const [jobs, setJobs] = useState<Job[]>([]);
  const busy = useRef(false);
  const input = useRef<HTMLInputElement>(null);

  const update = (id: number, patch: Partial<Job>) =>
    setJobs((js) => js.map((j) => (j.id === id ? { ...j, ...patch } : j)));

  async function run(queue: Job[]) {
    if (busy.current) return;
    busy.current = true;
    try {
      for (const job of queue) {
        update(job.id, { status: 'uploading' });
        try {
          const result = await api.upload(job.file, (p) => update(job.id, { progress: p }));
          update(job.id, {
            status: 'done',
            progress: 1,
            message: result.name !== job.file.name ? `saved as ${result.name}` : undefined,
          });
          onUploaded();
        } catch (err) {
          if (err instanceof ApiError && err.status === 401) {
            onUnauthorized();
            return;
          }
          update(job.id, { status: 'error', message: err instanceof Error ? err.message : 'Failed' });
        }
      }
    } finally {
      busy.current = false;
    }
  }

  function choose(files: FileList | null) {
    if (!files?.length) return;
    const added = Array.from(files).map<Job>((file) => ({
      id: nextId++,
      file,
      progress: 0,
      status: 'waiting',
    }));
    setJobs((js) => [...added, ...js.filter((j) => j.status !== 'done')]);
    void run(added);
    if (input.current) input.current.value = '';
  }

  return (
    <section className="card upload-panel">
      <div className="upload-head">
        <div>
          <strong>Send to laptop</strong>
          <p className="muted small">Files go to your Nuvora Inbox. Nothing is ever overwritten.</p>
        </div>
        <label className="button">
          Choose files
          <input ref={input} type="file" multiple hidden onChange={(e) => choose(e.target.files)} />
        </label>
      </div>
      {jobs.length > 0 && (
        <ul className="upload-list">
          {jobs.map((j) => (
            <li key={j.id} className={`upload-job ${j.status}`}>
              <span className="upload-name">{j.file.name}</span>
              <span className="muted small">
                {j.status === 'error'
                  ? j.message
                  : j.status === 'done'
                    ? `Done${j.message ? `: ${j.message}` : ''}`
                    : `${formatSize(j.file.size)}${j.status === 'uploading' ? ` · ${Math.round(j.progress * 100)}%` : ' · waiting'}`}
              </span>
              <progress max={1} value={j.progress} />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
