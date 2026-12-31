// Who is in the open server, and who wants to be.

import { For, Show, createMemo } from "solid-js";
import { act } from "../core/client";
import type { Member, ServerView } from "../core/types";
import { Avatar, IconButton } from "./common";
import { describe, member } from "./dialogs";
import { Icon } from "./icons";

function Row(props: { m: Member }) {
  return (
    <button class="member" classList={{ offline: !props.m.online }} onClick={() => member(props.m.user)}>
      <Avatar name={props.m.name} online={props.m.online} />
      <div class="who grow">
        <div class="ellipsis" style={{ color: "var(--g8)", "font-weight": 600 }}>
          {props.m.name}
          <Show when={props.m.verified}>
            <span class="muted" title="You checked safety numbers"> ✓</span>
          </Show>
        </div>
        <Show when={props.m.bio}>
          <div class="ellipsis small muted">{props.m.bio}</div>
        </Show>
      </div>
      <Show when={props.m.status === "owner" || props.m.permissions.length > 0}>
        <span class="muted" title={props.m.founder ? "Founder" : props.m.status === "owner" ? "Owner" : describe(props.m.permissions)}>
          <Icon name={props.m.status === "owner" ? "star" : "bolt"} size={15} />
        </span>
      </Show>
    </button>
  );
}

function Section(props: { title: string; members: Member[] }) {
  return (
    <Show when={props.members.length}>
      <div class="section-title">
        {props.title} — {props.members.length}
      </div>
      <For each={props.members}>{(m) => <Row m={m} />}</For>
    </Show>
  );
}

export function Members(props: { server: ServerView }) {
  const by = (test: (m: Member) => boolean) => createMemo(() => props.server.members.filter(test));
  const here = (m: Member) => m.status === "owner" || m.status === "member";
  const online = by((m) => here(m) && m.online);
  const offline = by((m) => here(m) && !m.online);
  const out = by((m) => m.status === "removed" || m.status === "declined");
  const banned = by((m) => m.status === "banned");
  return (
    <aside class="members">
      <Show when={props.server.requests.length}>
        <div class="section-title">Requests to join — {props.server.requests.length}</div>
        <For each={props.server.requests}>
          {(r) => (
            <div class="request">
              <Avatar name={r.name} />
              <div class="grow">
                <div style={{ color: "var(--g8)", "font-weight": 600 }}>{r.name}</div>
                <div class="small" classList={{ muted: !r.copycat }} style={{ "font-weight": r.copycat ? 600 : 400 }}>
                  {r.copycat ? `Not the ${r.name} you know · ${r.user.slice(0, 8)}` : `New profile · ${r.user.slice(0, 8)}`}
                </div>
              </div>
              <IconButton icon="check" label={`Accept ${r.name}`} onClick={() => act({ type: "decide", user: r.user, approved: true })} />
              <IconButton icon="cross" label={`Decline ${r.name}`} onClick={() => act({ type: "decide", user: r.user, approved: false })} />
            </div>
          )}
        </For>
      </Show>
      <Section title="Online" members={online()} />
      <Section title="Offline" members={offline()} />
      <Section title="Not allowed in" members={out()} />
      <Section title="Banned" members={banned()} />
    </aside>
  );
}
