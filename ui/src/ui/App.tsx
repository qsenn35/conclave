import { For, Match, Switch, createEffect, on } from "solid-js";
import { act } from "../core/client";
import { attempt, fatal, state, toasts } from "../store";
import { DialogHost, copy } from "./common";
import { enterLink } from "./Linking";
import { Onboarding } from "./Onboarding";
import { Shell } from "./Shell";

/** Opening the app with `#join=…` or `#link=…` (a web address someone shared) acts on it. */
function followHash() {
  const hash = location.hash;
  if (!hash.includes("=")) return;
  history.replaceState(null, "", location.pathname + location.search);
  if (hash.startsWith("#join=") && state.me) void attempt(() => act({ type: "joinServer", invite: hash }));
  if (hash.startsWith("#link=") && !state.me) enterLink(hash);
}

/** A new account's recovery code, shown once. */
function Recovery(props: { code: string }) {
  return (
    <div class="onboarding">
      <div class="card col">
        <h1>Your recovery code</h1>
        <p class="muted">
          Write this down and keep it somewhere safe. With it and a backup, you can get your profile back if you lose every device, and
          sign out a stolen one. Conclave can't show it again.
        </p>
        <div class="code" style={{ "font-size": "1.2em", "letter-spacing": "0.05em" }}>
          {props.code}
        </div>
        <div class="row">
          <button class="button grow" onClick={() => copy(props.code)}>
            Copy
          </button>
          <button class="button primary grow" onClick={() => act({ type: "savedRecovery" })}>
            I've saved it
          </button>
        </div>
      </div>
    </div>
  );
}

export function App() {
  // The theme and text size go on the root, so CSS variables do the rest.
  createEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = state.settings?.theme ?? "dark";
    root.dataset.size = state.settings?.text_size ?? "normal";
    // The phone's status bar and the installed app's title bar match the theme (--g0).
    document.querySelector('meta[name="theme-color"]')?.setAttribute("content", root.dataset.theme === "light" ? "#e3e3e3" : "#0f0f0f");
  });
  createEffect(on(() => state.loaded, (loaded) => loaded && followHash()));

  return (
    <>
      <Switch>
        <Match when={fatal()}>
          <div class="empty">
            <div class="col">
              <h2>Conclave couldn't start</h2>
              <p class="muted">{fatal()}</p>
            </div>
          </div>
        </Match>
        <Match when={!state.loaded}>{null}</Match>
        <Match when={!state.me}>
          <Onboarding />
        </Match>
        <Match when={state.me?.recoveryCode}>
          {(code) => <Recovery code={code()} />}
        </Match>
        <Match when={state.me}>
          <Shell />
        </Match>
      </Switch>
      <DialogHost />
      <div class="toasts" aria-live="polite">
        <For each={toasts()}>
          {(t) => (
            <div class="toast">
              {t.notice.kind === "message" ? (
                <>
                  <b>{t.notice.author}</b> in {t.notice.server}: {t.notice.text.slice(0, 140)}
                </>
              ) : (
                t.notice.text
              )}
            </div>
          )}
        </For>
      </div>
    </>
  );
}
