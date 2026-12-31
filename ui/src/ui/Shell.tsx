// The signed-in app: servers down the left, then channels, then the open channel and its members.
// On a phone one pane shows at a time: the servers and channels, or the open channel.

import { For, Match, Show, Switch, createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import { act } from "../core/client";
import type { ChannelItem, ChannelKind, ServerView } from "../core/types";
import * as call from "../media/call";
import { state } from "../store";
import { Chat } from "./Chat";
import { Avatar, IconButton, mobile } from "./common";
import { createServer, editChannel, invite, joinServer, leaveServer, renameServer } from "./dialogs";
import { Icon } from "./icons";
import { Members } from "./Members";
import { openSettings } from "./Settings";
import { VoiceRoom, share, stopSharing } from "./VoiceRoom";

const select = (index: number | null, channel: string | null = null) => act({ type: "select", index, channel });

// Which pane a phone shows. Opening a channel adds a history entry, so the back gesture returns to the list.
type Pane = "nav" | "main";
const [pane, setPane] = createSignal<Pane>("nav");
const HISTORY_KEY = "conclavePane";

function showMain() {
  if (pane() === "main") return;
  setPane("main");
  if (mobile()) history.pushState({ [HISTORY_KEY]: "main" }, "");
}

function showNav() {
  if (pane() === "nav") return;
  if (history.state?.[HISTORY_KEY] === "main") history.back();
  else setPane("nav");
}

function Rail() {
  return (
    <nav class="rail" aria-label="Servers">
      <For each={state.servers}>
        {(server, i) => (
          <button
            class="server-icon"
            classList={{ selected: state.server?.index === i(), offline: !server.online }}
            title={server.name}
            onClick={() => select(i())}
          >
            <Show when={server.unread || state.server?.index === i()}>
              <span class="dot" />
            </Show>
            {server.name.trim().slice(0, 2)}
          </button>
        )}
      </For>
      <div class="rail-sep" />
      <IconButton icon="plus" label="Create a server" onClick={createServer} />
      <IconButton icon="enter" label="Join a server" onClick={joinServer} />
    </nav>
  );
}

function ChannelRow(props: { server: ServerView; channel: ChannelItem }) {
  const canEdit = () => props.server.can.includes("channels");
  const open = () => {
    void select(props.server.index, props.channel.id);
    showMain();
    if (props.channel.kind === "voice" && state.voice?.channel !== props.channel.id) {
      void act({ type: "joinVoice", index: props.server.index, channel: props.channel.id });
    }
  };
  return (
    <>
      <button
        class="channel"
        classList={{ selected: props.server.channel === props.channel.id, unread: props.channel.unread }}
        onClick={open}
      >
        <Icon name={props.channel.kind === "text" ? "hash" : "volume"} size={16} />
        <span class="grow ellipsis">{props.channel.name}</span>
        <Show when={canEdit()}>
          <IconButton class="edit" icon="gear" label="Edit channel" onClick={() => editChannel(props.channel.kind, props.channel)} />
        </Show>
      </button>
      <Show when={props.channel.voice.length}>
        <div class="voice-users">
          <For each={props.channel.voice}>
            {(user) => (
              <div class="voice-user">
                <Avatar name={user.name} size={20} speaking={call.speaking().has(user.user)} />
                <span class="grow ellipsis">{user.name}</span>
                <Show when={user.muted}>
                  <Icon name="micOff" size={13} />
                </Show>
                <Show when={user.sharing}>
                  <span class="live">LIVE</span>
                </Show>
              </div>
            )}
          </For>
        </div>
      </Show>
    </>
  );
}

function Channels(props: { server: ServerView }) {
  const section = (kind: ChannelKind, title: string) => {
    const list = createMemo(() => props.server.channels.filter((c) => c.kind === kind));
    return (
      <>
        <div class="section-title">
          {title}
          <Show when={props.server.can.includes("channels")}>
            <IconButton icon="plus" label={`New ${kind} channel`} onClick={() => editChannel(kind)} />
          </Show>
        </div>
        <For each={list()}>{(channel) => <ChannelRow server={props.server} channel={channel} />}</For>
      </>
    );
  };
  return (
    <div class="channels">
      {section("text", "Text channels")}
      {section("voice", "Voice channels")}
    </div>
  );
}

function VoiceBar() {
  return (
    <Show when={state.voice}>
      {(voice) => (
        <div class="voice-bar row">
          <div class="grow">
            <div class="small" style={{ color: "var(--speaking)", "font-weight": 700 }}>
              Voice connected
            </div>
            <div class="small muted ellipsis">
              {voice().channelName} / {voice().serverName}
            </div>
          </div>
          <IconButton
            icon={voice().muted ? "micOff" : "mic"}
            label={voice().muted ? "Unmute" : "Mute"}
            on={voice().muted}
            onClick={() => act({ type: "setMuted", muted: !voice().muted })}
          />
          <Show when={call.canShare}>
            <IconButton
              icon="screen"
              label={voice().sharing ? "Stop sharing" : "Share screen"}
              on={voice().sharing}
              onClick={() => (voice().sharing ? stopSharing() : share())}
            />
          </Show>
          <IconButton icon="exit" label="Leave voice" onClick={() => act({ type: "leaveVoice" })} />
        </div>
      )}
    </Show>
  );
}

function MeBar() {
  return (
    <div class="me-bar">
      <Avatar name={state.me?.name ?? "?"} online />
      <div class="grow">
        <div class="ellipsis" style={{ color: "var(--g8)", "font-weight": 600 }}>
          {state.me?.name}
        </div>
        <div class="small muted">{state.servers.some((s) => s.online) ? "Online" : "Connecting…"}</div>
      </div>
      <IconButton icon="gear" label="Settings" onClick={() => openSettings()} />
    </div>
  );
}

function NoServers() {
  return (
    <div class="empty">
      <div class="col">
        <h2>No servers yet</h2>
        <p class="muted">Create a server for your friends, or join one with an invite.</p>
        <div class="row wrap">
          <button class="button primary" onClick={createServer}>
            Create server
          </button>
          <button class="button" onClick={joinServer}>
            Join server
          </button>
        </div>
      </div>
    </div>
  );
}

function Sidebar() {
  return (
    <div class="sidebar">
      <Show
        when={state.server}
        fallback={
          <>
            <div class="sidebar-head">Conclave</div>
            {/* On a phone the main pane isn't beside the list, so its prompt shows here. */}
            <Show when={mobile()} fallback={<div class="grow" />}>
              <NoServers />
            </Show>
          </>
        }
      >
        {(server) => (
          <>
            <div class="sidebar-head">
              <span class="grow ellipsis">{server().name}</span>
              <Show when={server().access === "member"}>
                <IconButton icon="invite" label="Invite people" onClick={invite} />
              </Show>
              <Show when={server().owner}>
                <IconButton icon="pencil" label="Rename server" onClick={renameServer} />
              </Show>
              <IconButton icon="exit" label="Leave server" onClick={leaveServer} />
            </div>
            <Show when={server().access === "member" && !server().settled}>
              <div class="small muted" style={{ padding: "6px 12px" }} title="Until this device has synced with an owner or two members, what you send waits, so nobody can hide a ban from you.">
                Confirming membership… messages you send wait until then.
              </div>
            </Show>
            <Show
              when={server().access === "member"}
              fallback={
                <Show when={mobile()} fallback={<div class="grow" />}>
                  <Outside server={server()} />
                </Show>
              }
            >
              <Channels server={server()} />
            </Show>
          </>
        )}
      </Show>
      <VoiceBar />
      <MeBar />
    </div>
  );
}

/** What someone not (yet) let in sees. */
function Outside(props: { server: ServerView }) {
  const text = {
    searching: ["Looking for members…", "Someone already in the server needs to be online to let you in."],
    waiting: ["Waiting to be let in", "A member can see your request and let you in."],
    declined: ["Your request was turned down", "You can ask once more."],
    removed: ["You were removed from this server", "You can ask to be let back in."],
    banned: ["You're banned from this server", ""],
    member: ["", ""],
  }[props.server.access];
  return (
    <div class="empty">
      <div class="col">
        <h2>{text[0]}</h2>
        <p class="muted">{text[1]}</p>
        <Show when={props.server.access === "declined" || props.server.access === "removed"}>
          <button class="button" onClick={() => act({ type: "askAgain" })}>
            Ask to join again
          </button>
        </Show>
      </div>
    </div>
  );
}

function Main() {
  const [showMembers, setShowMembers] = createSignal(innerWidth > 1000);
  // On a phone the member list covers the channel, so going back to the list closes it.
  createEffect(() => mobile() && pane() === "nav" && setShowMembers(false));
  const channel = createMemo(() => state.server?.channels.find((c) => c.id === state.server?.channel));
  return (
    <main class="main">
      <Show when={state.server} fallback={<NoServers />}>
        {(server) => (
          <Show when={server().access === "member"} fallback={<Outside server={server()} />}>
            <div class="main-head">
              <Show when={mobile()}>
                <IconButton class="back" icon="back" label="Back to channels" onClick={showNav} />
              </Show>
              <Show when={channel()} fallback={<span class="grow" />}>
                {(c) => (
                  <>
                    <Icon name={c().kind === "text" ? "hash" : "volume"} />
                    <span class="grow ellipsis">{c().name}</span>
                  </>
                )}
              </Show>
              <IconButton
                icon="people"
                label={showMembers() ? "Hide members" : "Show members"}
                class={showMembers() ? "active" : ""}
                onClick={() => setShowMembers((v) => !v)}
              />
            </div>
            <div class="content">
              <Switch fallback={<div class="empty muted">No channels yet.</div>}>
                <Match when={channel()?.kind === "text" && channel()}>{(c) => <Chat name={c().name} />}</Match>
                <Match when={channel()?.kind === "voice" && channel()}>{(c) => <VoiceRoom server={server()} channel={c()} />}</Match>
              </Switch>
              <Show when={showMembers()}>
                <Members server={server()} />
              </Show>
            </div>
          </Show>
        )}
      </Show>
    </main>
  );
}

export function Shell() {
  const onPop = () => setPane("nav");
  addEventListener("popstate", onPop);
  onCleanup(() => removeEventListener("popstate", onPop));
  // Leaving the open server, or being put out of it, goes back to the list.
  createEffect(() => {
    if (pane() === "main" && state.server?.access !== "member") showNav();
  });
  return (
    <div class="shell" classList={{ mobile: mobile(), "pane-nav": pane() === "nav", "pane-main": pane() === "main" }}>
      <div class="nav">
        <Rail />
        <Sidebar />
      </div>
      <Main />
    </div>
  );
}
