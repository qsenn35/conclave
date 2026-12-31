# Conclave

Chat, voice and screen sharing with people you invite, directly between your devices. Nothing is
hosted: apps find each other through public WebTorrent trackers and then talk over direct WebRTC.

One web app runs in the browser and, inside [Tauri](https://tauri.app), as the desktop app.

| Folder     | What it is |
|------------|------------|
| `core/`    | The Rust core (`conclave-core`): accounts, servers, permissions, the signed event log, sync, encryption, tracker signalling. Compiled to wasm, it runs in a Web Worker, so none of it ever blocks the page. |
| `ui/`      | The page: SolidJS. It owns only what a worker can't: each link's `RTCPeerConnection` (whose data channel goes straight to the worker), the microphone, screen capture and playback. |
| `desktop/` | The Tauri window around `ui/dist` (WebView2 on Windows, WebKit on macOS and Linux). |
| `scripts/` | `publish.ps1` pushes this folder to a GitHub repo; `setup-git-ssh.ps1` sets up Git first. |

## Build and run

Needs Rust with the `wasm32-unknown-unknown` target, `wasm-bindgen-cli` 0.2.127 and Node 20+:

```powershell
cd ui; npm install; npm run build
```

`npm run dev` serves it with hot reload at http://localhost:5173. To try two people at once, open it
as both `localhost` and `127.0.0.1`: each origin has its own storage. Add `?debug` to the address
to log the network; the lines are kept in `conclaveLog` in the console.

Desktop app, after `npm run build` (the page is built into the program, so rebuild after UI changes):

```powershell
cd desktop; cargo build --release; ./target/release/conclave.exe
```

To run two people on one computer, give each copy its own WebView2 folder:

```powershell
$env:WEBVIEW2_USER_DATA_FOLDER = "$PWD\target\profiles\alice"; ./target/release/conclave.exe
```

Tests: `cargo test -p conclave-core`. Install [binaryen](https://github.com/WebAssembly/binaryen) to
have `wasm-opt` shrink the core further.

## How it fits together

- The worker holds the trackers' WebSockets and every data channel. The page only sees the parts of
  the view that changed, diffed in Rust and merged with Solid's `reconcile`; chat arrives as new
  messages only.
- Voice and screens are real browser media tracks: echo cancellation, noise suppression, Opus with
  DTX, and H.264 screens (hardware encoding where the GPU has it). Each link has its audio and video
  slots from the start, so joining a call or sharing never renegotiates. Your sound and screen only
  go to members you may share with.
- Saved data lives in the origin's private file system (OPFS), written from the worker.

## Identity and security

- **Accounts.** An account is a signed log of devices. Each device has its own signing and box keys
  (P-256), and private keys never leave it. A recovery code, shown once, restores the account from a
  backup and can undo a thief's changes. Backups are sealed with the recovery code.
- **Other devices.** "Sign in on another device" shows a one-time code. Both devices show a 6-digit
  number that covers the new device's keys and both ends of the link between them; once it matches,
  the new device is signed into the account. No private key is ever sent. Devices of one account
  keep the profile and server list in step in a room only they can find.
- **Servers.** A server's id is the id of its first, signed event. Invites are separate events that
  can expire, have a use limit and be revoked. The founder can name co-owners.
- **Links.** Each side of a link proves who it is by signing a fresh challenge together with both
  ends' DTLS fingerprints, so a proof can't be passed to another link.
- **Messages.** Messages are sealed with content keys, boxed to each member device and replaced
  whenever someone is banned or removed. They show in the order they reached each device, so nobody
  can date a message into an old conversation. A ban or removal stops a person's later messages from
  counting.
- **New devices** hold back what they post until they've synced with an owner or two members, so a
  single peer can't hide a ban from them.
- **Verifying people.** Each member has a safety number to compare in person; look-alike names are
  flagged using Unicode's confusable check.

Still open: online members' IP addresses are visible to peers and trackers, and saved data isn't
encrypted on the disk.

## Layout

* `core/src/core`: accounts and devices, keys and sealing, events, membership and permissions,
  server state and the sync protocol, invites, settings and storage.
* `core/src/net`: trackers and WebRTC signalling, and the connection check in Settings.
* `core/src/devices.rs`: signing in on another device, and keeping devices in step.
* `core/src/app.rs`: the app's model, with no UI. `view.rs` turns it into what the page shows, and
  `api.rs` is what the page calls.
* `ui/src/core`: the worker and the page's side of it. `ui/src/media`: links, voice and screens.
  `ui/src/ui`: the SolidJS views.
