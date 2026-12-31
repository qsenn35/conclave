// What the page shows: the core's latest views, merged in so that only what changed is redrawn.
// `reconcile` keeps every unchanged row the same object, so Solid's <For> leaves its DOM alone.

import { batch, createSignal } from "solid-js";
import { createStore, produce, reconcile } from "solid-js/store";
import { act, onChanges, onFailure } from "./core/client";
import type { Chat, CheckView, LinkView, Me, Media, Notice, ServerItem, ServerView, Settings, Voice } from "./core/types";
import * as call from "./media/call";

export interface State {
  /** False until the core has sent its first views. */
  loaded: boolean;
  me: Me | null;
  settings: Settings | null;
  servers: ServerItem[];
  server: ServerView | null;
  chat: Chat;
  voice: Voice | null;
  link: LinkView | null;
  check: CheckView | null;
}

const [state, setState] = createStore<State>({
  loaded: false,
  me: null,
  settings: null,
  servers: [],
  server: null,
  chat: { channel: "", more: false, messages: [] },
  voice: null,
  link: null,
  check: null,
});
export { state };

export interface Toast {
  id: number;
  notice: Notice;
}
const [toasts, setToasts] = createSignal<Toast[]>([]);
const [fatal, setFatal] = createSignal<string | null>(null);
export { fatal, toasts };

let nextToast = 1;
const TOAST_MS = 5000;

export function toast(notice: Notice) {
  const id = nextToast++;
  setToasts((list) => [...list.slice(-3), { id, notice }]);
  setTimeout(() => setToasts((list) => list.filter((t) => t.id !== id)), TOAST_MS);
}

/** Runs an action, showing why if it fails. */
export async function attempt<T>(run: () => Promise<T>): Promise<T | undefined> {
  try {
    return await run();
  } catch (err) {
    toast({ kind: "info", text: (err as Error).message });
    return undefined;
  }
}

const keyed = <T>(value: T) => reconcile(value, { key: "id", merge: true });

onChanges((changes) => {
  batch(() => {
    if (changes.me !== undefined) {
      setState("me", changes.me === null ? null : keyed(changes.me));
      call.setMe(changes.me?.userId ?? "");
    }
    if (changes.settings) setState("settings", reconcile(changes.settings));
    if (changes.servers) setState("servers", keyed(changes.servers));
    if (changes.server !== undefined) setState("server", changes.server === null ? null : keyed(changes.server));
    const chat = changes.chat;
    if (chat?.kind === "reset") {
      setState("chat", keyed({ channel: chat.channel, more: chat.more, messages: chat.messages }));
    } else if (chat?.kind === "added" && chat.channel === state.chat.channel) {
      setState("chat", "messages", produce((messages) => void messages.push(...chat.messages)));
    }
    if (changes.voice !== undefined) setState("voice", changes.voice === null ? null : reconcile(changes.voice));
    if (changes.link !== undefined) setState("link", changes.link === null ? null : reconcile(changes.link));
    if (changes.check !== undefined) setState("check", changes.check === null ? null : reconcile(changes.check));
    if (!state.loaded) setState("loaded", true);
  });
  if (changes.media) call.apply(changes.media as Media);
  for (const notice of changes.notices ?? []) toast(notice);
});

onFailure(setFatal);

// Sharing stopped from the browser's own bar or the shared window closing.
call.whenSharingEnds(() => void act({ type: "setSharing", sharing: false }));
