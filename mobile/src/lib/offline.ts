/** Files saved for offline use. Only ciphertext is ever written; the list is encrypted too. */
import * as Crypto from 'expo-crypto';
import { Directory, File, FileMode, Paths } from 'expo-file-system';
import { type Api, CHUNK, type Cipher, type Entry, OVERHEAD, decryptStream, encryptStream } from './core';

export type OfflineItem = {
  id: string;
  rootId: number;
  rootName: string;
  path: string;
  entry: Entry;
  savedAt: number;
};

const dir = () => new Directory(Paths.document, 'offline');
const tempDir = () => new Directory(Paths.cache, 'open');
const INDEX = 'index';

export function clearTemp(): void {
  if (tempDir().exists) tempDir().delete();
}

export function wipeFiles(): void {
  clearTemp();
  if (dir().exists) dir().delete();
}

/** An empty private folder for one decrypted or downloaded file; removed by clearTemp(). */
export function tempFile(name: string): File {
  const d = new Directory(tempDir(), Crypto.randomUUID());
  d.create({ intermediates: true });
  return new File(d, name.replace(/[/\\]/g, '_'));
}

export class OfflineStore {
  items: OfflineItem[] = [];
  private cipher: Cipher;
  private writes: Promise<void> = Promise.resolve();

  private constructor(cipher: Cipher) {
    this.cipher = cipher;
  }

  static async open(cipher: Cipher): Promise<OfflineStore> {
    const store = new OfflineStore(cipher);
    dir().create({ intermediates: true, idempotent: true });
    // Two generations: a crash while saving the list leaves the previous one readable.
    for (const name of ['index.bin', 'index.old']) {
      const f = new File(dir(), name);
      if (!f.exists) continue;
      try {
        const all = await f.bytes();
        const size = all.length - Math.ceil(all.length / (CHUNK + OVERHEAD)) * OVERHEAD;
        const plain = new Uint8Array(size);
        let from = 0;
        let to = 0;
        await decryptStream(
          cipher, INDEX, size,
          async (n) => all.slice(from, (from += n)),
          async (p) => {
            plain.set(p, to);
            to += p.length;
          },
        );
        const items: OfflineItem[] = JSON.parse(new TextDecoder().decode(plain));
        store.items = items.filter((i) => new File(dir(), `${i.id}.bin`).exists);
        break;
      } catch {
        // damaged: try the older one
      }
    }
    // Remove leftovers of interrupted downloads.
    const known = new Set(store.items.map((i) => `${i.id}.bin`));
    for (const f of dir().list()) {
      if (f instanceof File && !f.name.startsWith('index.') && !known.has(f.name)) f.delete();
    }
    return store;
  }

  find(rootId: number, path: string): OfflineItem | undefined {
    return this.items.find((i) => i.rootId === rootId && i.path === path);
  }

  private saveIndex(change: (items: OfflineItem[]) => OfflineItem[]): Promise<void> {
    const run = this.writes.then(async () => {
      const next = change(this.items);
      const plain = new TextEncoder().encode(JSON.stringify(next));
      const tmp = new File(dir(), 'index.new');
      if (tmp.exists) tmp.delete();
      tmp.create();
      const out = tmp.open(FileMode.WriteOnly);
      try {
        await encryptStream(
          this.cipher, INDEX, plain.length,
          async (start, n) => plain.slice(start, start + n), (r) => out.writeBytes(r),
        );
      } finally {
        out.close();
      }
      const current = new File(dir(), 'index.bin');
      const old = new File(dir(), 'index.old');
      if (current.exists) {
        if (old.exists) old.delete();
        await current.move(old);
      }
      await tmp.move(new File(dir(), 'index.bin'));
      this.items = next;
    });
    this.writes = run.catch(() => {});
    return run;
  }

  async save(
    api: Api,
    src: { rootId: number; rootName: string; path: string; entry: Entry },
    onProgress: (fraction: number) => void,
    signal: AbortSignal,
  ): Promise<void> {
    const size = src.entry.size ?? 0;
    if (Paths.availableDiskSpace < size + 200 * 1024 * 1024) throw new Error('Not enough free space on the phone');
    const id = Crypto.randomUUID();
    const file = new File(dir(), `${id}.bin`);
    file.create();
    const out = file.open(FileMode.WriteOnly);
    try {
      const read = api.rangeReader(src.rootId, src.path, size, signal);
      await encryptStream(this.cipher, id, size, read, (r) => out.writeBytes(r), onProgress);
      out.close();
      if (signal.aborted) throw new Error('Cancelled');
      const before = this.find(src.rootId, src.path);
      await this.saveIndex((items) => [
        ...items.filter((i) => i.id !== before?.id),
        { id, ...src, savedAt: Date.now() / 1000 },
      ]);
      if (before) this.deleteFile(before.id);
    } catch (e) {
      try {
        out.close();
      } catch {
        // already closed
      }
      if (file.exists) file.delete();
      throw e;
    }
  }

  private deleteFile(id: string) {
    const f = new File(dir(), `${id}.bin`);
    if (f.exists) f.delete();
  }

  async remove(item: OfflineItem): Promise<void> {
    await this.saveIndex((items) => items.filter((i) => i.id !== item.id));
    this.deleteFile(item.id);
  }

  /** Decrypt into a private temporary file for viewing. The caller deletes it afterwards. */
  async decrypt(item: OfflineItem): Promise<File> {
    const input = new File(dir(), `${item.id}.bin`).open(FileMode.ReadOnly);
    const target = tempFile(item.entry.name);
    try {
      target.create();
      const out = target.open(FileMode.WriteOnly);
      try {
        await decryptStream(
          this.cipher, item.id, item.entry.size ?? 0,
          (n) => input.readBytes(n), (p) => out.writeBytes(p),
        );
      } finally {
        out.close();
      }
      return target;
    } catch (e) {
      if (target.parentDirectory.exists) target.parentDirectory.delete();
      throw e;
    } finally {
      input.close();
    }
  }
}
