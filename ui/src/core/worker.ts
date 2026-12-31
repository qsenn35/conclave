// The worker that runs the Rust core: trackers, data channels, crypto, the event log and storage
// all live here, so the page's thread only draws.

import init, { Core, linkClosed } from "./pkg/core.js";
import { loadAll, save, settled } from "./saved";
import type { FromWorker, ToWorker } from "./types";

/** This worker's own scope. The DOM types describe a window, so only what's used is typed here. */
const scope = self as unknown as {
  postMessage(message: FromWorker, transfer: Transferable[]): void;
  onmessage: ((event: MessageEvent<ToWorker>) => void) | null;
  conclaveHost: unknown;
};

const post = (message: FromWorker, transfer: Transferable[] = []) => scope.postMessage(message, transfer);

/** Ticks at most this often, so a burst (a big history sync) is taken in as a few batches. */
const MIN_GAP_MS = 16;
/** And at least this often, for what waits on time: saving, timeouts. */
const HEARTBEAT_MS = 1000;

let core: Core | null = null;
let scheduled = false;
let lastTick = 0;

function tick() {
  scheduled = false;
  lastTick = performance.now();
  if (!core) return;
  try {
    const changes = core.tick();
    if (changes) post({ t: "changes", changes });
  } catch (err) {
    console.error("[core] tick failed:", err);
  }
}

function wake() {
  if (scheduled) return;
  scheduled = true;
  setTimeout(tick, Math.max(0, lastTick + MIN_GAP_MS - performance.now()));
}

/* ---------- What the core asks of the page ---------- */

interface Opening {
  channel?: RTCDataChannel;
  resolve: (made: { sdp: string; channel: RTCDataChannel }) => void;
  reject: (err: Error) => void;
}
const opening = new Map<number, Opening>();
const accepting = new Map<number, { resolve: () => void; reject: (err: Error) => void }>();

scope.conclaveHost = {
  openLink(link: number, ice: string, offer: string | undefined) {
    return new Promise((resolve, reject) => {
      opening.set(link, { resolve, reject });
      post({ t: "openLink", link, ice, offer: offer ?? null });
    });
  },
  acceptLink(link: number, sdp: string) {
    return new Promise<void>((resolve, reject) => {
      accepting.set(link, { resolve, reject });
      post({ t: "acceptLink", link, sdp });
    });
  },
  closeLink(link: number) {
    opening.delete(link);
    accepting.delete(link);
    post({ t: "closeLink", link });
  },
  persist(key: string, value: string | undefined) {
    save(key, value ?? null);
  },
  wake,
};

/* ---------- What the page sends ---------- */

let ready: Promise<void> | null = null;

/** With `?debug`, the worker's logs (the core's included) show in the page's console. */
function forwardLogs() {
  for (const level of ["log", "debug", "info", "warn", "error"] as const) {
    const original = console[level].bind(console);
    console[level] = (...args: unknown[]) => {
      original(...args);
      post({ t: "log", level, text: args.map(String).join(" ") });
    };
  }
}

async function start(debug: boolean) {
  if (debug) forwardLogs();
  const [, saved] = await Promise.all([init(), loadAll()]);
  core = new Core(saved, debug);
  setInterval(wake, HEARTBEAT_MS);
  tick();
}

scope.onmessage = async ({ data }: MessageEvent<ToWorker>) => {
  switch (data.t) {
    case "init":
      ready = start(data.debug).catch((err) => post({ t: "fatal", error: String(err?.message ?? err) }));
      return;
    case "act": {
      await ready;
      try {
        const value = core!.act(data.action);
        post({ t: "acted", id: data.id, value });
      } catch (err) {
        post({ t: "acted", id: data.id, error: String((err as Error)?.message ?? err) });
      }
      wake();
      return;
    }
    case "channel": {
      // Comes before the description, so it's in hand before anything can happen on it.
      const entry = opening.get(data.link);
      if (entry) entry.channel = data.channel;
      else data.channel.close();
      return;
    }
    case "described": {
      const entry = opening.get(data.link);
      opening.delete(data.link);
      if (entry?.channel) entry.resolve({ sdp: data.sdp, channel: entry.channel });
      else entry?.reject(new Error("the link has no data channel"));
      return;
    }
    case "failed": {
      const entry = opening.get(data.link);
      opening.delete(data.link);
      entry?.reject(new Error(data.error));
      return;
    }
    case "accepted": {
      const entry = accepting.get(data.link);
      accepting.delete(data.link);
      if (data.error === null) entry?.resolve();
      else entry?.reject(new Error(data.error));
      return;
    }
    case "closed":
      linkClosed(data.link);
      return;
    case "flush":
      core?.flush();
      await settled();
      return;
  }
};
