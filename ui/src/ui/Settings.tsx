// Settings: the profile, how the app looks, how it connects, and this device's data.

import { For, Match, Show, Switch, createSignal, onCleanup } from "solid-js";
import { unwrap } from "solid-js/store";
import { act } from "../core/client";
import type { Settings as Prefs, TextSize, Theme } from "../core/types";
import { attempt, state } from "../store";
import { Dialog, FormDialog, closeDialog, openDialog } from "./common";
import { showLink } from "./Linking";

type Tab = "profile" | "appearance" | "connection" | "data";
const TABS: [Tab, string][] = [
  ["profile", "Profile"],
  ["appearance", "Appearance"],
  ["connection", "Connection"],
  ["data", "Devices and data"],
];

const change = (edit: (s: Prefs) => Prefs) => {
  if (state.settings) void attempt(() => act({ type: "changeSettings", settings: edit(structuredClone(unwrap(state.settings!))) }));
};

function Profile() {
  let name!: HTMLInputElement;
  let bio!: HTMLTextAreaElement;
  const [saved, setSaved] = createSignal(false);
  return (
    <form
      class="col"
      onSubmit={(e) => {
        e.preventDefault();
        void attempt(() => act({ type: "updateProfile", name: name.value.trim(), bio: bio.value.trim() })).then(() => setSaved(true));
      }}
    >
      <label class="field">
        Name
        <input ref={name} value={state.me?.name ?? ""} maxLength={40} required />
      </label>
      <label class="field">
        About you
        <textarea ref={bio} rows={3} maxLength={200}>
          {state.me?.bio ?? ""}
        </textarea>
      </label>
      <div class="actions">
        <button class="button primary" type="submit">
          {saved() ? "Saved" : "Save"}
        </button>
      </div>
    </form>
  );
}

function Choice<T extends string>(props: { label: string; value: T; options: [T, string][]; onChange: (value: T) => void }) {
  return (
    <div class="col" style={{ gap: "6px" }}>
      <span class="field">{props.label}</span>
      <div class="row">
        <For each={props.options}>
          {([value, label]) => (
            <button class="button" classList={{ primary: props.value === value }} onClick={() => props.onChange(value)}>
              {label}
            </button>
          )}
        </For>
      </div>
    </div>
  );
}

function Appearance() {
  return (
    <div class="col">
      <Choice<Theme>
        label="Theme"
        value={state.settings!.theme}
        options={[
          ["dark", "Dark"],
          ["light", "Light"],
        ]}
        onChange={(theme) => change((s) => ({ ...s, theme }))}
      />
      <Choice<TextSize>
        label="Message text"
        value={state.settings!.text_size}
        options={[
          ["small", "Small"],
          ["normal", "Normal"],
          ["large", "Large"],
        ]}
        onChange={(text_size) => change((s) => ({ ...s, text_size }))}
      />
      <label class="check">
        <input type="checkbox" checked={state.settings!.compact} onChange={(e) => change((s) => ({ ...s, compact: e.currentTarget.checked }))} />
        Compact messages
      </label>
    </div>
  );
}

const lines = (text: string) =>
  text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);

function Connection() {
  let trackers!: HTMLTextAreaElement;
  let stun!: HTMLTextAreaElement;
  let relayUrl!: HTMLInputElement;
  let relayUser!: HTMLInputElement;
  let relayPass!: HTMLInputElement;
  const s = state.settings!;
  onCleanup(() => void act({ type: "stopCheck" }));
  const save = () =>
    change((current) => ({
      ...current,
      trackers: lines(trackers.value),
      stun: lines(stun.value),
      relay: relayUrl.value.trim() ? { url: relayUrl.value.trim(), username: relayUser.value, password: relayPass.value } : null,
    }));
  return (
    <div class="col">
      <label class="field">
        Trackers, one per line
        <textarea ref={trackers} rows={3}>
          {s.trackers.join("\n")}
        </textarea>
      </label>
      <label class="field">
        STUN servers, one per line
        <textarea ref={stun} rows={2}>
          {s.stun.join("\n")}
        </textarea>
      </label>
      <label class="field">
        Relay (TURN), for networks where direct links fail
        <input ref={relayUrl} value={s.relay?.url ?? ""} placeholder="turn:relay.example.com:3478" />
      </label>
      <div class="row">
        <input ref={relayUser} value={s.relay?.username ?? ""} placeholder="Username" />
        <input ref={relayPass} type="password" value={s.relay?.password ?? ""} placeholder="Password" />
      </div>
      <div class="actions">
        <button class="button" onClick={() => act({ type: "startCheck" })} disabled={state.check?.verdict === null}>
          Test connection
        </button>
        <button class="button primary" onClick={save}>
          Save
        </button>
      </div>
      <Show when={state.check}>
        {(check) => (
          <div class="col" style={{ gap: "8px" }}>
            <For each={check().steps}>
              {(step) => (
                <div class="step">
                  <span class={`mark ${step.outcome}`}>
                    {{ running: "…", pass: "✓", warn: "!", fail: "✗", skipped: "–" }[step.outcome]}
                  </span>
                  <div class="grow">
                    <div>{step.title}</div>
                    <div class="small muted">{step.detail}</div>
                  </div>
                </div>
              )}
            </For>
            <Show when={check().verdict}>{(verdict) => <p class={`mark ${verdict()[0]}`}>{verdict()[1]}</p>}</Show>
          </div>
        )}
      </Show>
    </div>
  );
}

function Devices() {
  return (
    <div class="col" style={{ gap: "6px" }}>
      <span class="section-title" style={{ padding: 0 }}>
        Your devices
      </span>
      <For each={state.me?.devices ?? []}>
        {(d) => (
          <div class="row" style={{ "align-items": "center" }}>
            <span class="grow">
              {d.name || "Unnamed device"}
              <Show when={d.this}>
                <span class="muted small"> · this device</span>
              </Show>
            </span>
            <Show when={!d.this}>
              <button
                class="button danger"
                onClick={() =>
                  openDialog(() => (
                    <FormDialog title={`Sign out ${d.name}?`} submit="Sign it out" danger onSubmit={() => act({ type: "removeDevice", id: d.id })}>
                      <p class="muted">What it sent before now still counts. Anything it signs from now on doesn't, and it can't find your other devices.</p>
                    </FormDialog>
                  ))
                }
              >
                Sign out
              </button>
            </Show>
          </div>
        )}
      </For>
    </div>
  );
}

function Data() {
  const [copied, setCopied] = createSignal(false);
  const backup = async () => {
    const text = await act<string>({ type: "backup" });
    const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: "conclave-backup.json" });
    a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div class="col">
      <Devices />
      <button class="button" onClick={showLink}>
        Sign in on another device
      </button>
      <p class="muted small">A backup is locked with your recovery code. Without the code it's useless, so keep the two apart.</p>
      <div class="row">
        <button class="button" onClick={backup}>
          Save backup file
        </button>
        <button class="button" onClick={() => act<string>({ type: "backup" }).then((t) => navigator.clipboard.writeText(t)).then(() => setCopied(true))}>
          {copied() ? "Copied" : "Copy backup"}
        </button>
      </div>
      <button
        class="button danger"
        onClick={() =>
          openDialog(() => (
            <FormDialog title="Sign out?" submit="Sign out and erase" danger onSubmit={() => act({ type: "signOut" })}>
              <p class="muted">Everything on this device is erased: your profile, servers and messages. Make a backup first if you want to come back.</p>
            </FormDialog>
          ))
        }
      >
        Sign out
      </button>
    </div>
  );
}

export function openSettings(start: Tab = "profile") {
  openDialog(() => {
    const [tab, setTab] = createSignal<Tab>(start);
    return (
      <Dialog title="Settings" wide>
        <div class="tabs">
          <For each={TABS}>
            {([id, label]) => (
              <button class="tab" classList={{ selected: tab() === id }} onClick={() => setTab(id)}>
                {label}
              </button>
            )}
          </For>
        </div>
        <Switch>
          <Match when={tab() === "profile"}>
            <Profile />
          </Match>
          <Match when={tab() === "appearance"}>
            <Appearance />
          </Match>
          <Match when={tab() === "connection"}>
            <Connection />
          </Match>
          <Match when={tab() === "data"}>
            <Data />
          </Match>
        </Switch>
        <div class="actions">
          <button class="button" onClick={closeDialog}>
            Close
          </button>
        </div>
      </Dialog>
    );
  });
}
