// Signing in on another device, from either end: the signed-in device shows a code, the new one
// enters it, both show a number, and the profile moves once the person says the numbers match.

import { Match, Show, Switch, createResource } from "solid-js";
import { act } from "../core/client";
import { attempt, state } from "../store";
import { Dialog, closeDialog, copy, deviceName, openDialog, shareable } from "./common";

function Code(props: { code: string }) {
  const text = () => shareable(props.code.slice(1));
  const [qr] = createResource(text, (t) => act<string>({ type: "qr", text: t }));
  return (
    <>
      <p class="muted">On the other device, choose "Sign in with another device" and enter this code. It works once, for 5 minutes.</p>
      <Show when={qr()}>{(svg) => <div class="qr" innerHTML={svg()} />}</Show>
      <div class="code">{text()}</div>
      <button class="button" onClick={() => copy(text())}>
        Copy code
      </button>
    </>
  );
}

function Body() {
  return (
    <Switch>
      <Match when={state.link?.state === "waiting" && state.link}>
        {(link) => (
          <Show when={link().sender} fallback={<p class="muted">Looking for the other device…</p>}>
            <Code code={link().code} />
          </Show>
        )}
      </Match>
      <Match when={state.link?.state === "number" && state.link}>
        {(link) => (
          <>
            <p class="muted">Check that the other device shows the same number.</p>
            <div class="big-number">{link().number}</div>
            <Show when={link().sender} fallback={<p class="muted">Confirm on the other device to continue.</p>}>
              <div class="actions">
                <button class="button" onClick={() => act({ type: "cancelLink" })}>
                  They don't match
                </button>
                <button class="button primary" onClick={() => attempt(() => act({ type: "approveLink" }))}>
                  They match
                </button>
              </div>
            </Show>
          </>
        )}
      </Match>
      <Match when={state.link?.state === "sending"}>
        <p class="muted">Sending your profile…</p>
      </Match>
      <Match when={state.link?.state === "offer" && state.link}>
        {(link) => (
          <>
            <p>
              Use the profile <b>{link().name}</b> on this device? Only continue if you started this on your own device.
            </p>
            <div class="actions">
              <button class="button" onClick={() => act({ type: "declineLink" })}>
                No
              </button>
              <button class="button primary" onClick={() => attempt(() => act({ type: "acceptLink" })).then(closeDialog)}>
                Use this profile
              </button>
            </div>
          </>
        )}
      </Match>
      <Match when={state.link?.state === "done"}>
        <p>Done. This profile is on both devices now.</p>
      </Match>
      <Match when={state.link?.state === "failed" && state.link}>{(link) => <p class="danger-text">{link().reason}</p>}</Match>
    </Switch>
  );
}

/** On a signed-in device: show a code for a new one. */
export function showLink() {
  void act({ type: "showLink" });
  openDialog(() => (
    <Dialog title="Sign in on another device" onClose={() => void act({ type: "cancelLink" })}>
      <Body />
    </Dialog>
  ));
}

/** On a new device: enter the code a signed-in one shows, or open with one already. */
export function enterLink(code?: string) {
  if (code) void attempt(() => act({ type: "answerLink", text: code, device: deviceName() }));
  let input!: HTMLInputElement;
  openDialog(() => (
    <Dialog title="Sign in with another device" onClose={() => void act({ type: "cancelLink" })}>
      <Show
        when={state.link}
        fallback={
          <form
            class="col"
            onSubmit={(e) => {
              e.preventDefault();
              void attempt(() => act({ type: "answerLink", text: input.value, device: deviceName() }));
            }}
          >
            <p class="muted">On a device you're signed in on, open Settings, then "Sign in on another device".</p>
            <label class="field">
              Code
              <input ref={input} required autofocus placeholder="Paste the code or its link" />
            </label>
            <div class="actions">
              <button type="submit" class="button primary">
                Connect
              </button>
            </div>
          </form>
        }
      >
        <Body />
      </Show>
    </Dialog>
  ));
}
