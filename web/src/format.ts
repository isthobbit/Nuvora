const UNITS = ['B', 'KB', 'MB', 'GB', 'TB'];

export function formatSize(bytes: number | null): string {
  if (bytes === null) return '';
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value < 10 && unit > 0 ? value.toFixed(1) : Math.round(value)} ${UNITS[unit]}`;
}

export function formatDate(epochSeconds: number): string {
  return new Date(epochSeconds * 1000).toLocaleString(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  });
}

// Must match INLINE_TYPES on the server.
const PREVIEWABLE = new Set([
  'jpg', 'jpeg', 'png', 'gif', 'webp', 'avif',
  'mp4', 'm4v', 'webm', 'mov', 'mp3', 'm4a', 'wav', 'ogg',
]);

export function isPreviewable(name: string): boolean {
  const ext = name.includes('.') ? name.split('.').pop()!.toLowerCase() : '';
  return PREVIEWABLE.has(ext);
}

export function joinPath(base: string, name: string): string {
  return base ? `${base}/${name}` : name;
}
