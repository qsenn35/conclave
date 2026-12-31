// A voice channel: who is in it, who is speaking, and the screen being watched.

import { For, Show, createEffect } from "solid-js";
import { act } from "../core/client";
import type { ChannelItem, ServerView } from "../core/types";
import * as call from "../media/call";
import { attempt, state } from "../store";
import { Avatar } from "./common";

/** Plays a stream in a muted <video>: the browser decodes it on its own, with no copies. */
function Video(props: { stream: MediaStream }) {
  let element!: HTMLVideoElement;
  createEffect(() => {
    element.srcObject = props.stream;
  });
  return <video ref={element} autoplay muted playsinline />;
}

export async function share() {
  if (await call.startSharing()) await attempt(() => act({ type: "setSharing", sharing: true }));
}

export function stopSharing() {
  call.stopSharing();
  void act({ type: "setSharing", sharing: false });
}

export function VoiceRoom(props: { server: ServerView; channel: ChannelItem }) {
  const here = () => state.voice?.server === props.server.index && state.voice?.channel === props.channel.id;
  const me = () => state.me?.userId;
  const watching = () => (here() ? state.voice?.watching : null);
  const watchedName = () => props.channel.voice.find((u) => u.user === watching())?.name;

  return (
    <div class="voice-room">
      <Show when={watching() ? call.watched() : null}>
        {(stream) => (
          <div class="screen">
            <Video stream={stream()} />
            <div class="row">
              <span class="grow muted">{watchedName()}'s screen</span>
              <button class="button" onClick={() => act({ type: "watch", user: null })}>
                Stop watching
              </button>
            </div>
          </div>
        )}
      </Show>
      <Show when={here() && state.voice?.sharing && call.shared()}>
        {(stream) => (
          <div class="screen" style={{ "max-width": "480px" }}>
            <Video stream={stream()} />
            <span class="muted small">Your screen, as others see it</span>
          </div>
        )}
      </Show>
      <div class="tiles">
        <For each={props.channel.voice}>
          {(user) => {
            const canWatch = () => here() && user.sharing && user.user !== me();
            return (
              <div
                class="tile"
                classList={{ speaking: here() && call.speaking().has(user.user), clickable: canWatch() }}
                onClick={() => canWatch() && act({ type: "watch", user: watching() === user.user ? null : user.user })}
                title={canWatch() ? (watching() === user.user ? "Stop watching" : `Watch ${user.name}'s screen`) : undefined}
              >
                <Show when={user.sharing}>
                  <span class="live">LIVE</span>
                </Show>
                <Avatar name={user.name} size={48} />
                <span class="ellipsis" style={{ "max-width": "160px" }}>
                  {user.name}
                  {user.muted ? " · muted" : ""}
                </span>
              </div>
            );
          }}
        </For>
      </div>
      <Show when={props.channel.voice.length === 0}>
        <p class="muted">Nobody is here yet.</p>
      </Show>
      <div class="row">
        <Show
          when={here()}
          fallback={
            <button class="button primary" onClick={() => act({ type: "joinVoice", index: props.server.index, channel: props.channel.id })}>
              Join voice
            </button>
          }
        >
          <button class="button" onClick={() => act({ type: "leaveVoice" })}>
            Leave voice
          </button>
          <Show when={call.canShare}>
            <button class="button" onClick={() => (state.voice?.sharing ? stopSharing() : share())}>
              {state.voice?.sharing ? "Stop sharing" : "Share screen"}
            </button>
            <Show when={state.voice?.sharing}>
              <button class="button" onClick={share}>
                Share something else
              </button>
            </Show>
          </Show>
        </Show>
      </div>
      <Show when={call.problem()}>
        <p class="danger-text small">{call.problem()}</p>
      </Show>
    </div>
  );
}
