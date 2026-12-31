import { render } from "solid-js/web";
import "./styles.css";
import { App } from "./ui/App";

// Opened from an iPhone's home screen, the app fills the whole screen, but iOS can report a viewport
// shorter than it, which left a blank strip under the bottom bar. There, size to the screen itself.
// (`navigator.standalone` exists only on iOS.)
if ((navigator as { standalone?: boolean }).standalone) {
  const root = document.documentElement;
  root.classList.add("ios-app");
  const fit = () => {
    const landscape = innerWidth > innerHeight;
    // iOS reports the screen's size in portrait whichever way it's held.
    const screenHeight = landscape ? Math.min(screen.width, screen.height) : Math.max(screen.width, screen.height);
    root.style.setProperty("--app-height", `${Math.max(innerHeight, screenHeight)}px`);
  };
  fit();
  addEventListener("resize", fit);
  addEventListener("orientationchange", () => setTimeout(fit, 300));
}

render(() => <App />, document.getElementById("root")!);

// On the web, a service worker makes the app installable to a home screen and lets it open offline.
// Not in the desktop app, which has its files already, nor in development, where it would serve stale code.
if (import.meta.env.PROD && "serviceWorker" in navigator && !("__TAURI_INTERNALS__" in window)) {
  addEventListener("load", () => void navigator.serviceWorker.register("./sw.js").catch(() => {}));
}
