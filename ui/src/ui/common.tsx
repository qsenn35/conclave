// Small pieces used throughout: avatars, icon buttons, dialogs.

import { type JSX, Show, createSignal, onMount } from "solid-js";
import { Portal } from "solid-js/web";
import { Icon, type IconName } from "./icons";

/** True on a narrow screen, where one pane shows at a time. Keep in step with the breakpoint in styles.css. */
const narrow = matchMedia("(max-width: 760px)");
const [mobile, setMobile] = createSignal(narrow.matches);
narrow.addEventListener("change", (e) => setMobile(e.matches));
export { mobile };

/** A steady colour per name, so people are easy to tell apart. */
function hue(text: string): number {
  let h = 0;
  for (let i = 0; i < text.length; i++) h = (h * 31 + text.charCodeAt(i)) % 360;
  return h;
}

export function Avatar(props: { name: string; size?: number; online?: boolean; speaking?: boolean }) {
  const size = () => props.size ?? 32;
  return (
    <div
      class="avatar"
      classList={{ speaking: props.speaking }}
      style={{
        width: `${size()}px`,
        height: `${size()}px`,
        "font-size": `${size() * 0.42}px`,
        background: `hsl(${hue(props.name)} 45% 42%)`,
      }}
    >
      {(props.name.trim()[0] ?? "?").toUpperCase()}
      <Show when={props.online !== undefined}>
        <span class="status" classList={{ online: props.online }} />
      </Show>
    </div>
  );
}

export function IconButton(props: { icon: IconName; label: string; onClick: (e: MouseEvent) => void; class?: string; on?: boolean }) {
  return (
    <button
      class={`icon-button ${props.class ?? ""}`}
      classList={{ on: props.on }}
      title={props.label}
      aria-label={props.label}
      onClick={(e) => {
        e.stopPropagation();
        props.onClick(e);
      }}
    >
      <Icon name={props.icon} />
    </button>
  );
}

/* ---------- Dialogs ---------- */

const [current, setCurrent] = createSignal<(() => JSX.Element) | null>(null);

/** Shows one dialog, in place of any other. */
export function openDialog(render: () => JSX.Element) {
  setCurrent(() => render);
}

export function closeDialog() {
  setCurrent(null);
}

/** Where the open dialog is drawn. A native <dialog>: the browser handles focus, Escape and stacking. */
export function DialogHost() {
  return (
    <Show when={current()} keyed>
      {(render) => <Portal>{render()}</Portal>}
    </Show>
  );
}

export function Dialog(props: { title: string; wide?: boolean; children: JSX.Element; onClose?: () => void }) {
  let element!: HTMLDialogElement;
  onMount(() => element.showModal());
  const close = () => {
    props.onClose?.();
    closeDialog();
  };
  return (
    <dialog
      ref={element}
      classList={{ wide: props.wide }}
      onClose={close}
      onClick={(e) => e.target === element && element.close()}
    >
      <div class="col">
        <h2>{props.title}</h2>
        {props.children}
      </div>
    </dialog>
  );
}

/** A dialog with fields and a button that runs `submit`; it closes when that succeeds. */
export function FormDialog(props: {
  title: string;
  submit: string;
  danger?: boolean;
  children?: JSX.Element;
  onSubmit: () => Promise<unknown> | void;
}) {
  const [error, setError] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  return (
    <Dialog title={props.title}>
      <form
        class="col"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          try {
            await props.onSubmit();
            closeDialog();
          } catch (err) {
            setError((err as Error).message);
          } finally {
            setBusy(false);
          }
        }}
      >
        {props.children}
        <Show when={error()}>
          <p class="danger-text small">{error()}</p>
        </Show>
        <div class="actions">
          <button type="button" class="button" onClick={closeDialog}>
            Cancel
          </button>
          <button type="submit" class="button" classList={{ primary: !props.danger, danger: props.danger }} disabled={busy()}>
            {props.submit}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

const time = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });
const date = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });

/** "14:05" today, "Mar 3, 14:05" before. */
export function when(ts: number): string {
  const at = new Date(ts);
  return at.toDateString() === new Date().toDateString() ? time.format(at) : date.format(at);
}

/** An address others can open, where this page has one; in the desktop app, just the code. */
export function shareable(fragment: string): string {
  const web = location.protocol === "https:" && !location.hostname.endsWith("localhost");
  return web ? `${location.origin}${location.pathname}#${fragment}` : fragment.split("=")[1];
}

export async function copy(text: string) {
  await navigator.clipboard.writeText(text);
}

/** A name for this device, for the account's list of devices. */
export function deviceName(): string {
  const ua = navigator.userAgent;
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iPhone" : /Mac/.test(ua) ? "Mac" : /Linux/.test(ua) ? "Linux" : "Device";
  const app = "__TAURI_INTERNALS__" in window ? "app" : "browser";
  return `${os} ${app}`;
}
