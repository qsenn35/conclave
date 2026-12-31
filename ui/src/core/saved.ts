// Saved values in the origin's private file system, one file per key, written from the worker
// with synchronous access handles: no main-thread work, and no structured-clone round trips as
// IndexedDB would need.

const DIR = "conclave";

async function folder(): Promise<FileSystemDirectoryHandle> {
  const root = await navigator.storage.getDirectory();
  return root.getDirectoryHandle(DIR, { create: true });
}

const fileName = (key: string) => `${encodeURIComponent(key)}.json`;

/** Only in workers, so not in the DOM types. */
interface SyncAccessHandle {
  truncate(size: number): void;
  write(data: Uint8Array, options: { at: number }): number;
  flush(): void;
  close(): void;
}
const syncHandle = (file: FileSystemFileHandle) =>
  (file as unknown as { createSyncAccessHandle(): Promise<SyncAccessHandle> }).createSyncAccessHandle();

/** Every saved value, by key. */
export async function loadAll(): Promise<Record<string, string>> {
  const dir = await folder();
  const values: Record<string, string> = {};
  const reads: Promise<void>[] = [];
  for await (const [name, handle] of dir.entries() as AsyncIterable<[string, FileSystemHandle]>) {
    if (handle.kind !== "file" || !name.endsWith(".json")) continue;
    const key = decodeURIComponent(name.slice(0, -5));
    reads.push((handle as FileSystemFileHandle).getFile().then(async (f) => void (values[key] = await f.text())));
  }
  await Promise.all(reads);
  return values;
}

const encoder = new TextEncoder();
/** Waiting writes, latest per key; `null` removes. */
const pending = new Map<string, string | null>();
let writing: Promise<void> | null = null;

/** Saves (or with `null`, removes) a value soon. Later saves of the same key replace earlier ones. */
export function save(key: string, value: string | null): void {
  pending.set(key, value);
  writing ??= drain().finally(() => (writing = null));
}

/** Resolves once everything asked for so far is written. */
export async function settled(): Promise<void> {
  while (writing) await writing;
}

async function drain(): Promise<void> {
  const dir = await folder();
  while (pending.size) {
    const [key, value] = pending.entries().next().value!;
    pending.delete(key);
    try {
      if (value === null) {
        await dir.removeEntry(fileName(key)).catch(() => {});
        continue;
      }
      const handle = await dir.getFileHandle(fileName(key), { create: true });
      const access = await syncHandle(handle);
      try {
        const bytes = encoder.encode(value);
        access.truncate(0);
        access.write(bytes, { at: 0 });
        access.flush();
      } finally {
        access.close();
      }
    } catch (err) {
      console.error(`[storage] couldn't save ${key}:`, err);
    }
  }
}
