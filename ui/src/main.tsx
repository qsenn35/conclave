import { render } from "solid-js/web";
import "./styles.css";
import { App } from "./ui/App";

render(() => <App />, document.getElementById("root")!);

// On the web, a service worker makes the app installable to a home screen and lets it open offline.
// Not in the desktop app, which has its files already, nor in development, where it would serve stale code.
if (import.meta.env.PROD && "serviceWorker" in navigator && !("__TAURI_INTERNALS__" in window)) {
  addEventListener("load", () => void navigator.serviceWorker.register("./sw.js").catch(() => {}));
}
