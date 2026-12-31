// The first screen: make a profile, bring one from another device, or restore a backup.

import { Show, createSignal } from "solid-js";
import { act } from "../core/client";
import { enterLink } from "./Linking";
import { deviceName } from "./common";

export function Onboarding() {
  let name!: HTMLInputElement;
  let bio!: HTMLTextAreaElement;
  let file!: HTMLInputElement;
  let code!: HTMLInputElement;
  const [error, setError] = createSignal("");
  const [backup, setBackup] = createSignal<string | null>(null);

  const chosen = async () => {
    const picked = file.files?.[0];
    if (picked) setBackup(await picked.text());
  };
  const restore = async () => {
    try {
      await act({ type: "restore", text: backup()!, code: code.value, device: deviceName() });
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div class="onboarding">
      <div class="card col">
        <h1>Welcome to Conclave</h1>
        <p class="muted">Chat and talk with people you invite, directly between your devices. Nothing is stored on a server.</p>
        <form
          class="col"
          onSubmit={(e) => {
            e.preventDefault();
            void act({ type: "createProfile", name: name.value.trim(), bio: bio.value.trim(), device: deviceName() });
          }}
        >
          <label class="field">
            Your name
            <input ref={name} maxLength={40} required autofocus />
          </label>
          <label class="field">
            About you (optional)
            <textarea ref={bio} rows={2} maxLength={200} />
          </label>
          <button class="button primary" type="submit">
            Get started
          </button>
        </form>
        <div class="row">
          <button class="button grow" onClick={() => enterLink()}>
            Sign in with another device
          </button>
          <button class="button grow" onClick={() => file.click()}>
            Restore a backup
          </button>
          <input ref={file} type="file" accept=".json,application/json" hidden onChange={chosen} />
        </div>
        <Show when={backup()}>
          <form
            class="col"
            onSubmit={(e) => {
              e.preventDefault();
              void restore();
            }}
          >
            <label class="field">
              Recovery code
              <input ref={code} required autofocus placeholder="XXXX-XXXX-…" spellcheck={false} autocomplete="off" />
            </label>
            <button class="button primary" type="submit">
              Restore
            </button>
          </form>
        </Show>
        <Show when={error()}>
          <p class="danger-text small">{error()}</p>
        </Show>
      </div>
    </div>
  );
}
