import type { NormalizedEvent } from "./types.ts";

const DB_NAME = "sirenlog";
const STORE = "imported";
export const IMPORT_CAP = 50_000;

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("IndexedDB is not available"));
      return;
    }
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("IndexedDB failed"));
  });
}

export async function saveImported(events: NormalizedEvent[]): Promise<void> {
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put(events.slice(0, IMPORT_CAP), "events");
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("Could not save imported logs"));
  });
  db.close();
}

export async function loadImported(): Promise<NormalizedEvent[]> {
  const db = await openDb();
  const events = await new Promise<NormalizedEvent[]>((resolve, reject) => {
    const tx = db.transaction(STORE, "readonly");
    const request = tx.objectStore(STORE).get("events");
    request.onsuccess = () => {
      const value = request.result;
      resolve(Array.isArray(value) ? (value as NormalizedEvent[]) : []);
    };
    request.onerror = () => reject(request.error ?? new Error("Could not read imported logs"));
  });
  db.close();
  return events;
}

export async function clearImportedStore(): Promise<void> {
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).delete("events");
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("Could not clear imported logs"));
  });
  db.close();
}
