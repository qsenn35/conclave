// Dialogs for servers, channels, members and messages.

import { For, Show, createResource, createSignal } from "solid-js";
import { act } from "../core/client";
import type { ChannelItem, ChannelKind, Member, Message, Permission } from "../core/types";
import { attempt, state } from "../store";
import { Dialog, FormDialog, closeDialog, copy, openDialog, shareable } from "./common";

const NAME_MAX = 40;

const PERMISSIONS: [Permission, string][] = [
  ["approve", "Accept new members"],
  ["ban", "Ban members"],
  ["channels", "Manage channels"],
  ["messages", "Delete messages"],
];

/** "Can accept new members and ban members". */
export function describe(permissions: Permission[]): string {
  const words = permissions.map((p) => PERMISSIONS.find(([q]) => q === p)![1].toLowerCase());
  const list = words.length > 1 ? `${words.slice(0, -1).join(", ")} and ${words.at(-1)}` : (words[0] ?? "");
  return `Can ${list}`;
}

export function createServer() {
  let name!: HTMLInputElement;
  openDialog(() => (
    <FormDialog title="Create a server" submit="Create" onSubmit={() => act({ type: "createServer", name: name.value.trim() })}>
      <label class="field">
        Server name
        <input ref={name} maxLength={NAME_MAX} required autofocus />
      </label>
    </FormDialog>
  ));
}

export function joinServer() {
  let invite!: HTMLInputElement;
  openDialog(() => (
    <FormDialog title="Join a server" submit="Join" onSubmit={() => act({ type: "joinServer", invite: invite.value })}>
      <label class="field">
        Invite
        <input ref={invite} required autofocus placeholder="Paste an invite or its link" />
      </label>
    </FormDialog>
  ));
}

const DAY = 86_400_000;

export function invite() {
  const server = state.server;
  if (!server) return;
  openDialog(() => {
    const [code, setCode] = createSignal(server.invite);
    const text = () => (code() ? shareable(`join=${code()}`) : "");
    const [qr] = createResource(text, (t) => act<string>({ type: "qr", text: t }));
    const [copied, setCopied] = createSignal(false);
    let expires!: HTMLSelectElement;
    let uses!: HTMLSelectElement;
    const make = async () => {
      const days = Number(expires.value);
      const count = Number(uses.value);
      const made = await attempt(() =>
        act<string>({ type: "createInvite", expires: days ? Date.now() + days * DAY : null, uses: count || null }),
      );
      if (made) {
        setCode(made);
        setCopied(false);
      }
    };
    return (
    <Dialog title={`Invite people to ${server.name}`}>
      <p class="muted">Anyone with this invite can ask to join. Someone already in the server lets them in.</p>
      <Show when={code()} fallback={<p class="muted">You have no invite for this server yet. Make one below.</p>}>
        <Show when={qr()}>{(svg) => <div class="qr" innerHTML={svg()} />}</Show>
        <div class="code">{text()}</div>
      </Show>
      <Show when={server.can.includes("approve") || server.owner}>
        <div class="row" style={{ "align-items": "end" }}>
          <label class="field grow">
            Expires
            <select ref={expires}>
              <option value="1">After a day</option>
              <option value="7" selected>
                After a week
              </option>
              <option value="30">After 30 days</option>
              <option value="0">Never</option>
            </select>
          </label>
          <label class="field grow">
            Uses
            <select ref={uses}>
              <option value="1">1</option>
              <option value="5">5</option>
              <option value="25">25</option>
              <option value="0" selected>
                No limit
              </option>
            </select>
          </label>
          <button class="button" onClick={make}>
            New invite
          </button>
        </div>
        <Show when={state.server?.invites.length}>
          <span class="section-title" style={{ padding: 0 }}>
            Live invites
          </span>
          <For each={state.server?.invites ?? []}>
            {(i) => (
              <div class="row small" style={{ "align-items": "center" }}>
                <span class="grow">
                  By {i.by} · used {i.used}
                  {i.uses ? ` of ${i.uses}` : ""}
                  {i.expires ? ` · until ${new Date(i.expires).toLocaleDateString()}` : ""}
                </span>
                <Show when={i.canRevoke}>
                  <button
                    class="button danger"
                    onClick={() => {
                      if (i.code === code()) setCode("");
                      void attempt(() => act({ type: "revokeInvite", id: i.id }));
                    }}
                  >
                    Revoke
                  </button>
                </Show>
              </div>
            )}
          </For>
        </Show>
      </Show>
      <div class="actions">
        <button class="button" onClick={closeDialog}>
          Close
        </button>
        <button class="button primary" disabled={!code()} onClick={() => copy(text()).then(() => setCopied(true))}>
          {copied() ? "Copied" : "Copy invite"}
        </button>
      </div>
    </Dialog>
    );
  });
}

export function renameServer() {
  const server = state.server;
  if (!server) return;
  let name!: HTMLInputElement;
  openDialog(() => (
    <FormDialog title="Rename server" submit="Save" onSubmit={() => act({ type: "renameServer", name: name.value.trim() })}>
      <label class="field">
        Server name
        <input ref={name} value={server.name} maxLength={NAME_MAX} required autofocus />
      </label>
    </FormDialog>
  ));
}

export function leaveServer() {
  const server = state.server;
  if (!server) return;
  openDialog(() => (
    <FormDialog title={`Leave ${server.name}?`} submit="Leave" danger onSubmit={() => act({ type: "leaveServer", index: server.index })}>
      <p class="muted">Its messages are removed from this device. You can join again with an invite.</p>
    </FormDialog>
  ));
}

export function editChannel(kind: ChannelKind, channel?: ChannelItem) {
  let name!: HTMLInputElement;
  const save = (deleted: boolean) =>
    act({ type: "saveChannel", id: channel?.id ?? null, name: name.value.trim() || channel?.name || "", kind, deleted });
  openDialog(() => (
    <FormDialog
      title={channel ? `Edit #${channel.name}` : kind === "text" ? "New text channel" : "New voice channel"}
      submit={channel ? "Save" : "Create"}
      onSubmit={() => save(false)}
    >
      <label class="field">
        Channel name
        <input ref={name} value={channel?.name ?? ""} maxLength={NAME_MAX} required autofocus />
      </label>
      <Show when={channel}>
        <button type="button" class="button danger" onClick={() => save(true).then(closeDialog)}>
          Delete channel
        </button>
      </Show>
    </FormDialog>
  ));
}

export function confirmDelete(message: Message) {
  openDialog(() => (
    <FormDialog title="Delete message?" submit="Delete" danger onSubmit={() => act({ type: "deleteMessage", id: message.id })}>
      <p class="muted" style={{ "white-space": "pre-wrap", "max-height": "30vh", overflow: "auto" }}>
        {message.text}
      </p>
    </FormDialog>
  ));
}

export function member(user: string) {
  const find = (): Member | undefined => state.server?.members.find((m) => m.user === user);
  if (!find()) return;
  openDialog(() => {
    const m = () => find()!;
    const owner = () => state.server?.owner ?? false;
    const [chosen, setChosen] = createSignal<Permission[]>([...m().permissions]);
    const toggle = (p: Permission, on: boolean) => setChosen((list) => (on ? [...list, p] : list.filter((q) => q !== p)));
    return (
      <Dialog title={m().name}>
        <Show when={m().bio}>
          <p>{m().bio}</p>
        </Show>
        <p class="muted small">
          {m().founder ? "Founder" : m().status === "owner" ? "Owner" : m().permissions.length ? describe(m().permissions) : "Member"} ·{" "}
          {user.slice(0, 8)}
          {m().verified ? " · verified" : ""}
        </p>
        <Show when={user !== state.me?.userId}>
          <button class="button" onClick={() => verify(m())}>
            {m().verified ? "Safety number" : "Verify"}
          </button>
        </Show>
        <Show when={m().canMakeOwner}>
          <button class="button" onClick={() => act({ type: "setOwner", user, owner: m().status !== "owner" }).then(closeDialog)}>
            {m().status === "owner" ? "Remove as owner" : "Make owner"}
          </button>
        </Show>
        <Show when={owner() && m().status === "member"}>
          <div class="col">
            <span class="section-title" style={{ padding: 0 }}>
              Permissions
            </span>
            <For each={PERMISSIONS}>
              {([p, label]) => (
                <label class="check">
                  <input type="checkbox" checked={chosen().includes(p)} onChange={(e) => toggle(p, e.currentTarget.checked)} />
                  {label}
                </label>
              )}
            </For>
            <button class="button" onClick={() => act({ type: "setPermissions", user, permissions: chosen() }).then(closeDialog)}>
              Save permissions
            </button>
          </div>
        </Show>
        <div class="actions">
          <Show when={m().canReadmit && (m().status === "removed" || m().status === "declined")}>
            <button class="button" onClick={() => act({ type: "decide", user, approved: true }).then(closeDialog)}>
              Let back in
            </button>
          </Show>
          <Show when={m().canUnban}>
            <button class="button" onClick={() => act({ type: "unban", user }).then(closeDialog)}>
              Lift ban
            </button>
          </Show>
          <Show when={m().canBan && m().status !== "banned"}>
            <button class="button danger" onClick={() => ban(m())}>
              Ban
            </button>
          </Show>
          <button class="button" onClick={closeDialog}>
            Close
          </button>
        </div>
      </Dialog>
    );
  });
}

/** Compare safety numbers in person or on a call, to know it's really them. */
function verify(m: Member) {
  openDialog(() => {
    const [number] = createResource(() => act<string>({ type: "safetyNumber", user: m.user }));
    return (
      <Dialog title={`Verify ${m.name}`}>
        <p class="muted">
          Compare this number with {m.name}, in person or on a call. If they see the same one, you have each other's real profiles, and
          nobody can pass as either of you here.
        </p>
        <div class="big-number" style={{ "font-size": "1.4em", "word-spacing": "0.4em" }}>
          {number()}
        </div>
        <div class="actions">
          <Show
            when={m.verified}
            fallback={
              <button class="button primary" onClick={() => act({ type: "setVerified", user: m.user, verified: true }).then(closeDialog)}>
                They match
              </button>
            }
          >
            <button class="button" onClick={() => act({ type: "setVerified", user: m.user, verified: false }).then(closeDialog)}>
              Unverify
            </button>
          </Show>
          <button class="button" onClick={closeDialog}>
            Close
          </button>
        </div>
      </Dialog>
    );
  });
}

function ban(m: Member) {
  let hide!: HTMLInputElement;
  openDialog(() => (
    <FormDialog title={`Ban ${m.name}?`} submit="Ban" danger onSubmit={() => act({ type: "ban", user: m.user, hide: hide.checked })}>
      <p class="muted">They can't come back in, whoever invites them.</p>
      <label class="check">
        <input ref={hide} type="checkbox" />
        Also hide their messages
      </label>
    </FormDialog>
  ));
}
