// The page's end of the core: starts the worker, makes the connections it asks for, and passes
// on what changed.

import * as rtc from "../media/links";
import type { Action, Changes, FromWorker, ToWorker } from "./types";

const worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module", name: "conclave-core" });
const post = (message: ToWorker, transfer: Transferable[] = []) => worker.postMessage(message, transfer);

/** `?debug` in the address logs every link as it's made. */
const debug = new URLSearchParams(location.search).has("debug");
/** The latest log lines, kept in debug mode, to read from the console as `conclaveLog`. */
const kept: string[] = [];
if (debug) Object.assign(globalThis, { conclaveLog: kept });
const keep = (line: string) => {
  kept.push(`${(performance.now() / 1000).toFixed(1)} ${line}`);
  if (kept.length > 2000) kept.splice(0, 1000);
};
const log = (...args: unknown[]) => {
  if (!debug) return;
  keep(`[rtc] ${args.join(" ")}`);
  console.info("[rtc]", ...args);
};

let listener: (changes: Changes) => void = () => {};
let onFatal: (error: string) => void = (error) => console.error("[core]", error);

/** Called with each batch of changes, in order. */
export function onChanges(handler: (changes: Changes) => void) {
  listener = handler;
}

export function onFailure(handler: (error: string) => void) {
  onFatal = handler;
}

let nextId = 1;
const waiting = new Map<number, { resolve: (value: unknown) => void; reject: (err: Error) => void }>();

/** Does what the person asked. Rejects with the core's own words when it can't. */
export function act<T = void>(action: Action): Promise<T> {
  const id = nextId++;
  return new Promise<T>((resolve, reject) => {
    waiting.set(id, { resolve: resolve as (value: unknown) => void, reject });
    post({ t: "act", id, action });
  });
}

worker.onmessage = ({ data }: MessageEvent<FromWorker>) => {
  switch (data.t) {
    case "changes":
      listener(JSON.parse(data.changes) as Changes);
      return;
    case "acted": {
      const entry = waiting.get(data.id);
      waiting.delete(data.id);
      if (data.error !== undefined) entry?.reject(new Error(data.error));
      else entry?.resolve(data.value);
      return;
    }
    case "openLink": {
      const { link } = data;
      log("open", link, data.offer ? "answering" : "offering");
      const handOver = (channel: RTCDataChannel) => post({ t: "channel", link, channel }, [channel as unknown as Transferable]);
      rtc
        .open(link, JSON.parse(data.ice), data.offer, handOver, () => post({ t: "closed", link }))
        .then((sdp) => {
          log("described", link, (sdp.match(/a=candidate/g) ?? []).length, "candidates");
          post({ t: "described", link, sdp });
        })
        .catch((err) => {
          log("failed", link, err);
          post({ t: "failed", link, error: String(err?.message ?? err) });
        });
      return;
    }
    case "acceptLink":
      log("accept", data.link);
      rtc
        .accept(data.link, data.sdp)
        .then(() => post({ t: "accepted", link: data.link, error: null }))
        .catch((err) => post({ t: "accepted", link: data.link, error: String(err?.message ?? err) }));
      return;
    case "closeLink":
      log("close", data.link);
      rtc.close(data.link);
      return;
    case "fatal":
      onFatal(data.error);
      return;
    case "log":
      keep(data.text);
      console[data.level]("[worker]", data.text);
      return;
  }
};

post({ t: "init", debug });

// Saves what's waiting when the window goes away or into the background.
const flush = () => post({ t: "flush" });
addEventListener("pagehide", flush);
document.addEventListener("visibilitychange", () => document.visibilityState === "hidden" && flush());
