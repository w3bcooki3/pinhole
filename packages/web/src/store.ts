/**
 * Snapshots kept in this browser, so a refresh does not lose them, and a
 * trash for removed ones (restorable for 30 days).
 *
 * Stored in IndexedDB on this device only; nothing is uploaded. What is kept
 * is the snapshot after reading and cleaning (secrets removed, fields
 * validated), not the file as loaded, and it is analysed again on each load,
 * so a newer Pinhole reads it with its newer rules.
 *
 * Two different failures are told apart, because the reader needs different
 * advice: the browser not offering storage at all (some private windows,
 * storage turned off), and a write refused because the storage is full.
 * Either way the console keeps working for the session.
 */
export interface Stored {
  /** Snapshot key: account/region/collectedAt (or name). */
  id: string;
  name: string;
  /** The cleaned snapshot as JSON. */
  json: string;
  addedAt: number;
  /** Set while in the trash. */
  deletedAt?: number;
}

type Reason = 'quota' | 'unavailable' | 'error';
export type WriteResult = { ok: true } | { ok: false; reason: Reason };

export const TRASH_DAYS = 30;
const DB = 'pinhole';
const STORE = 'snapshots';

let db: Promise<IDBDatabase | undefined> | undefined;
/** False when the browser does not offer storage to this page. */
export let available = true;
/** Why the last write failed, until one succeeds. */
export let lastFailure: Reason | undefined;

function open(): Promise<IDBDatabase | undefined> {
  db ??= new Promise((resolve) => {
    const fail = () => {
      available = false;
      resolve(undefined);
    };
    try {
      if (typeof indexedDB === 'undefined') throw new Error('no IndexedDB');
      const req = indexedDB.open(DB, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE, { keyPath: 'id' });
      };
      req.onsuccess = () => {
        const d = req.result;
        // A newer Pinhole in another tab may need to upgrade the database: let it, and reopen on next use.
        d.onversionchange = () => {
          d.close();
          db = undefined;
        };
        resolve(d);
      };
      req.onerror = fail;
      req.onblocked = fail;
    } catch {
      fail();
    }
  });
  return db;
}

const isQuota = (e: unknown) => {
  const n = (e as DOMException | null)?.name ?? '';
  return n === 'QuotaExceededError' || n === 'NS_ERROR_DOM_QUOTA_REACHED';
};

function run<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T> | void): Promise<{ ok: boolean; result?: T; reason?: Reason }> {
  return open().then(
    (d) =>
      new Promise((resolve) => {
        if (!d) return resolve({ ok: false, reason: 'unavailable' });
        try {
          const tx = d.transaction(STORE, mode);
          const req = fn(tx.objectStore(STORE));
          tx.oncomplete = () => resolve({ ok: true, ...(req ? { result: req.result } : {}) });
          // onabort follows onerror; the first to resolve wins.
          tx.onerror = () => resolve({ ok: false, reason: isQuota(tx.error) ? 'quota' : 'error' });
          tx.onabort = () => resolve({ ok: false, reason: isQuota(tx.error) ? 'quota' : 'error' });
        } catch (e) {
          resolve({ ok: false, reason: isQuota(e) ? 'quota' : 'error' });
        }
      }),
  );
}

async function write(fn: (s: IDBObjectStore) => void): Promise<WriteResult> {
  const r = await run('readwrite', fn);
  if (r.ok) {
    lastFailure = undefined;
    notify();
    return { ok: true };
  }
  lastFailure = r.reason ?? 'error';
  return { ok: false, reason: lastFailure };
}

/** Every record, trash included. Records past their 30 days in the trash are removed first. */
export async function all(): Promise<Stored[]> {
  const list = ((await run<Stored[]>('readonly', (s) => s.getAll())).result ?? []).filter(valid);
  const cutoff = Date.now() - TRASH_DAYS * 864e5;
  const expired = list.filter((r) => r.deletedAt !== undefined && r.deletedAt < cutoff);
  if (expired.length) await run('readwrite', (s) => void expired.forEach((r) => s.delete(r.id)));
  return list.filter((r) => !expired.includes(r)).sort((a, b) => a.addedAt - b.addedAt);
}

/** A stored record that is not ours or is damaged is ignored rather than breaking the console. */
function valid(r: unknown): r is Stored {
  const o = r as Stored;
  return !!o && typeof o.id === 'string' && typeof o.name === 'string' && typeof o.json === 'string' && typeof o.addedAt === 'number' && (o.deletedAt === undefined || typeof o.deletedAt === 'number');
}

export const put = (list: Stored[]) => write((s) => void list.forEach((r) => s.put(r)));
export const remove = (ids: string[]) => write((s) => void ids.forEach((id) => s.delete(id)));
export const clear = () => write((s) => void s.clear());

/** Moves records to the trash, or back out of it. */
export async function setDeleted(ids: string[], deleted: boolean): Promise<WriteResult> {
  const list = (await all()).filter((r) => ids.includes(r.id));
  if (!list.length) return { ok: true };
  const now = Date.now();
  return put(
    list.map((r) => {
      const out: Stored = { ...r };
      if (deleted) out.deletedAt = now;
      else delete out.deletedAt;
      return out;
    }),
  );
}

/** Roughly what a record takes on disk. Browsers add their own overhead and some compress, so this is an estimate. */
export const sizeOf = (r: Pick<Stored, 'json' | 'name' | 'id'>) => r.json.length + r.name.length + r.id.length + 64;

export interface Usage {
  /** Bytes this site uses, all storage together. */
  usage: number;
  /** Bytes the browser lets this site use. */
  quota: number;
}

/** What the browser reports for this site's storage, when it reports it. */
export async function estimate(): Promise<Usage | undefined> {
  try {
    const e = await navigator.storage?.estimate?.();
    if (!e || typeof e.quota !== 'number' || !Number.isFinite(e.quota) || e.quota <= 0) return undefined;
    return { usage: Math.max(0, e.usage ?? 0), quota: e.quota };
  } catch {
    return undefined;
  }
}

/** Below this much free space, saving more is likely to fail soon: warn. */
export const LOW_SPACE = 50 * 1024 * 1024;
/** Space is low when less than 50 MB, or less than a tenth of a small allowance, is left. */
export const isLow = (u: Usage) => u.quota - u.usage < Math.min(LOW_SPACE, u.quota * 0.1);

/** Whether the browser has agreed not to clear this site's storage under pressure. */
export async function persisted(): Promise<boolean | undefined> {
  try {
    return (await navigator.storage?.persisted?.()) ?? undefined;
  } catch {
    return undefined;
  }
}

/** Asks the browser not to clear this site's storage under pressure. Most browsers decide without a prompt. */
export async function keep(): Promise<boolean | undefined> {
  try {
    return (await navigator.storage?.persist?.()) ?? undefined;
  } catch {
    return undefined;
  }
}

/** 1536 → "1.5 KB". */
export function bytes(n: number): string {
  if (n < 1024) return `${Math.round(n)} bytes`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1).replace(/\.0$/, '')} ${units[i]}`;
}

// ---------------------------------------------------------------- other tabs
// Pinhole open in two tabs: a change made in one shows in the other.

let channel: BroadcastChannel | undefined;
try {
  channel = typeof BroadcastChannel === 'undefined' ? undefined : new BroadcastChannel('pinhole');
} catch {
  channel = undefined;
}
function notify(): void {
  try {
    channel?.postMessage('changed');
  } catch {
    /* closed */
  }
}
/** Runs when another tab changed what is stored. */
export function onOtherTab(fn: () => void): void {
  if (channel) channel.onmessage = (e) => e.data === 'changed' && fn();
}
