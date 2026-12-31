// The open text channel: its messages and the box to write in.

import { For, Show, createEffect, createMemo, on, onCleanup, onMount } from "solid-js";
import { act } from "../core/client";
import type { Message } from "../core/types";
import { attempt, state } from "../store";
import { Avatar, IconButton, mobile, when } from "./common";
import { Icon } from "./icons";
import { confirmDelete } from "./dialogs";

/** Messages by one person within this long of each other share a heading. */
const GROUP_MS = 5 * 60_000;
/** This close to the bottom counts as at the bottom, so new messages are followed. */
const NEAR_BOTTOM_PX = 80;
const URL_PATTERN = /\bhttps?:\/\/[^\s<>"]+/g;

/** Text with its links made clickable. Plain text nodes, so nothing in a message can be markup. */
function Text(props: { text: string }) {
  const parts = createMemo(() => {
    const out: (string | { url: string })[] = [];
    let last = 0;
    for (const match of props.text.matchAll(URL_PATTERN)) {
      out.push(props.text.slice(last, match.index), { url: match[0] });
      last = match.index! + match[0].length;
    }
    out.push(props.text.slice(last));
    return out;
  });
  return (
    <div class="text">
      <For each={parts()}>
        {(part) =>
          typeof part === "string" ? (
            part
          ) : (
            <a href={part.url} target="_blank" rel="noopener noreferrer">
              {part.url}
            </a>
          )
        }
      </For>
    </div>
  );
}

function Row(props: { message: Message; first: boolean }) {
  return (
    <div class="message" classList={{ first: props.first }}>
      <div class="gutter">
        <Show when={props.first}>
          <Avatar name={props.message.name} size={40} />
        </Show>
      </div>
      <div class="body">
        <Show when={props.first || state.settings?.compact}>
          <div class="who">
            <span class="name">{props.message.name}</span>
            <span class="time">{when(props.message.ts)}</span>
          </div>
        </Show>
        <Show when={!props.message.locked} fallback={<div class="text muted">A message you can't read yet.</div>}>
          <Text text={props.message.text} />
        </Show>
      </div>
      <Show when={props.message.canDelete}>
        <IconButton class="delete" icon="trash" label="Delete message" onClick={() => confirmDelete(props.message)} />
      </Show>
    </div>
  );
}

export function Chat(props: { name: string }) {
  let log!: HTMLDivElement;
  let box!: HTMLTextAreaElement;
  let atBottom = true;
  const messages = () => state.chat.messages;

  // Read on scroll (passive, so scrolling never waits on it), not after each change: measuring
  // then would force a layout in the middle of drawing.
  const onScroll = () => (atBottom = log.scrollHeight - log.scrollTop - log.clientHeight < NEAR_BOTTOM_PX);
  onMount(() => log.addEventListener("scroll", onScroll, { passive: true }));
  onCleanup(() => log.removeEventListener("scroll", onScroll));

  // A new channel starts at the bottom; new messages are followed if we were there.
  createEffect(on(() => state.chat.channel, () => (atBottom = true)));
  createEffect(
    on(
      () => messages().length,
      () => {
        if (atBottom) log.scrollTop = log.scrollHeight;
      },
    ),
  );

  // Seen once the newest message is on screen in a focused window.
  let read = 0;
  const markRead = () => {
    const last = messages().at(-1);
    if (!last || last.ts <= read || !atBottom || document.hidden || !document.hasFocus()) return;
    read = last.ts;
    void act({ type: "markRead", channel: state.chat.channel, ts: last.ts });
  };
  createEffect(on(() => messages().at(-1)?.id, markRead));
  onMount(() => {
    addEventListener("focus", markRead);
    log.addEventListener("scrollend", markRead, { passive: true });
  });
  onCleanup(() => removeEventListener("focus", markRead));

  const send = (box: HTMLTextAreaElement) => {
    const text = box.value.trim();
    if (!text) return;
    box.value = "";
    box.style.height = "";
    atBottom = true;
    void attempt(() => act({ type: "sendMessage", text }));
  };

  return (
    <div class="chat" classList={{ compact: state.settings?.compact }}>
      <div class="log" ref={log}>
        <Show
          when={state.chat.more}
          fallback={
            <div class="log-start">
              <div class="avatar" style={{ width: "56px", height: "56px", background: "var(--g3)", color: "var(--g7)" }}>
                <Icon name="hash" size={26} />
              </div>
              <h1>{props.name}</h1>
              <p class="muted">The start of #{props.name}.</p>
            </div>
          }
        >
          <div class="row" style={{ "justify-content": "center", padding: "8px" }}>
            <button class="button" onClick={() => void act({ type: "showEarlier" })}>
              Show earlier messages
            </button>
          </div>
        </Show>
        <For each={messages()}>
          {(message, i) => {
            const before = () => messages()[i() - 1];
            const first = () => {
              const b = before();
              return !b || b.author !== message.author || message.ts - b.ts > GROUP_MS;
            };
            return <Row message={message} first={first()} />;
          }}
        </For>
      </div>
      <div class="composer">
        <textarea
          ref={box}
          rows={1}
          placeholder={`Message #${props.name}`}
          maxLength={4000}
          // A phone keyboard has no Shift+Enter, so there Enter starts a new line and the button sends.
          enterkeyhint={mobile() ? "enter" : "send"}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey && !e.isComposing && !mobile()) {
              e.preventDefault();
              send(e.currentTarget);
            }
          }}
          onInput={(e) => {
            // Grows with what's typed, up to the limit in CSS.
            const box = e.currentTarget;
            box.style.height = "";
            box.style.height = `${box.scrollHeight + 2}px`;
          }}
        />
        <button
          class="icon-button send"
          title="Send"
          aria-label="Send"
          // Keeps the focus, and so the keyboard, in the box.
          onPointerDown={(e) => e.preventDefault()}
          onClick={() => send(box)}
        >
          <Icon name="send" />
        </button>
      </div>
    </div>
  );
}
