// Voice and screens. The core says which links carry what (`Media`); the browser does the rest
// on its own threads: Opus with echo cancellation and a jitter buffer for voice, a hardware
// encoder and congestion control for screens. No sample or frame passes through JavaScript.

import { createSignal } from "solid-js";
import type { Media } from "../core/types";
import { links, whenClosed } from "./links";

/** Screens go out at up to 1080p60 and 8 Mbit/s, as much as a desktop app would send. */
const MAX_BITRATE = 8_000_000;
const MAX_FPS = 60;
/** How often who's speaking is looked at, while in a call. */
const SPEAKING_EVERY_MS = 150;
/** A level this loud (0 to 1) counts as speaking. */
const LOUD = 0.04;

const [speaking, setSpeaking] = createSignal<ReadonlySet<string>>(new Set());
const [problem, setProblem] = createSignal<string | null>(null);
const [shared, setShared] = createSignal<MediaStream | null>(null);
const [watched, setWatched] = createSignal<MediaStream | null>(null);
export { problem, shared, speaking, watched };

let media: Media = { call: null, watchers: [], watching: null };
let me = "";
let mic: MediaStream | null = null;
let micAsked = false;
/** One element per link we hear, playing its audio track. */
const players = new Map<number, HTMLAudioElement>();

/** Who we are, to show ourselves speaking. */
export function setMe(userId: string) {
  me = userId;
}

/* ---------- The microphone ---------- */

async function openMic() {
  micAsked = true;
  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 },
      video: false,
    });
    if (!media.call) return stream.getTracks().forEach((t) => t.stop());
    mic = stream;
    meter.watch(stream);
    route();
  } catch (err) {
    const name = (err as DOMException)?.name;
    setProblem(
      name === "NotAllowedError" || name === "SecurityError"
        ? "Conclave isn't allowed to use your microphone, so others can't hear you."
        : name === "NotFoundError" || name === "OverconstrainedError"
          ? "No microphone was found, so others can't hear you."
          : name === "NotReadableError"
            ? "Your microphone is busy in another app, so others can't hear you."
            : `Can't use your microphone: ${(err as Error)?.message ?? err}`,
    );
  }
}

function closeMic() {
  mic?.getTracks().forEach((t) => t.stop());
  mic = null;
  micAsked = false;
  meter.stop();
}

/** Our own level, from the microphone, read only while in a call. */
const meter = {
  ctx: null as AudioContext | null,
  analyser: null as AnalyserNode | null,
  samples: new Float32Array(512),
  watch(stream: MediaStream) {
    this.ctx = new AudioContext();
    this.analyser = this.ctx.createAnalyser();
    this.analyser.fftSize = this.samples.length;
    this.ctx.createMediaStreamSource(stream).connect(this.analyser);
  },
  level(): number {
    if (!this.analyser) return 0;
    this.analyser.getFloatTimeDomainData(this.samples);
    let sum = 0;
    for (const s of this.samples) sum += s * s;
    return Math.sqrt(sum / this.samples.length);
  },
  stop() {
    void this.ctx?.close();
    this.ctx = this.analyser = null;
  },
};

/* ---------- Routing ---------- */

/** Takes the core's latest routing and applies it to every link. */
export function apply(next: Media) {
  media = next;
  if (media.call && !mic && !micAsked) void openMic();
  if (!media.call) {
    // Out of voice: nothing of ours is captured any more.
    closeMic();
    shared()?.getTracks().forEach((t) => t.stop());
    setShared(null);
    setProblem(null);
  }
  route();
  setSpeakingLoop(media.call !== null);
}

function route() {
  const call = media.call;
  const inCall = new Set(call?.peers.map((p) => p.link));
  const micTrack = mic?.getAudioTracks()[0] ?? null;
  if (micTrack) micTrack.enabled = !call?.muted;
  const screen = shared()?.getVideoTracks()[0] ?? null;

  for (const [id, link] of links) {
    swap(link.audio.sender, inCall.has(id) ? micTrack : null);
    swap(link.video.sender, media.watchers.includes(id) ? screen : null, true);
    const player = players.get(id);
    if (inCall.has(id) && !player) {
      const element = new Audio();
      element.autoplay = true;
      element.srcObject = new MediaStream([link.audio.receiver.track]);
      players.set(id, element);
    } else if (!inCall.has(id) && player) {
      stopPlayer(id);
    }
  }
  for (const id of players.keys()) if (!links.has(id)) stopPlayer(id);

  const watching = media.watching === null ? null : links.get(media.watching);
  const track = watching?.video.receiver.track ?? null;
  if (watched()?.getVideoTracks()[0] !== track) setWatched(track ? new MediaStream([track]) : null);
}

function stopPlayer(id: number) {
  const player = players.get(id);
  if (!player) return;
  player.srcObject = null;
  players.delete(id);
}

/** Sends `track` (or nothing) on `sender`, if it isn't already. */
function swap(sender: RTCRtpSender, track: MediaStreamTrack | null, screen = false) {
  if (sender.track === track) return;
  sender
    .replaceTrack(track)
    .then(() => track && screen && tuneScreen(sender))
    .catch((err) => console.debug("[media] couldn't change what a link sends:", err));
}

/** Lets a shared screen use as much as a desktop app's would, keeping text sharp first. */
function tuneScreen(sender: RTCRtpSender) {
  const params = sender.getParameters();
  if (!params.encodings?.length) return;
  for (const encoding of params.encodings) {
    encoding.maxBitrate = MAX_BITRATE;
    encoding.maxFramerate = MAX_FPS;
  }
  (params as RTCRtpSendParameters & { degradationPreference?: string }).degradationPreference = "maintain-resolution";
  sender.setParameters(params).catch((err) => console.debug("[media] couldn't raise the bitrate:", err));
}

whenClosed((id) => {
  stopPlayer(id);
  if (media.watching === id) setWatched(null);
});

/* ---------- Who's speaking ---------- */

let speakingTimer: ReturnType<typeof setInterval> | null = null;

function setSpeakingLoop(on: boolean) {
  if (on && !speakingTimer) speakingTimer = setInterval(checkSpeaking, SPEAKING_EVERY_MS);
  if (!on && speakingTimer) {
    clearInterval(speakingTimer);
    speakingTimer = null;
    setSpeaking(new Set<string>());
  }
}

function checkSpeaking() {
  const call = media.call;
  if (!call) return;
  const now = performance.now();
  const loud = new Set<string>();
  if (!call.muted && meter.level() > LOUD / 2) loud.add(me);
  for (const peer of call.peers) {
    const receiver = links.get(peer.link)?.audio.receiver;
    // Levels the browser already measures for every packet: nothing to decode or analyse here.
    const source = receiver?.getSynchronizationSources()[0];
    if (source && (source.audioLevel ?? 0) > LOUD && now - source.timestamp < 500) loud.add(peer.user);
  }
  const before = speaking();
  if (loud.size !== before.size || [...loud].some((u) => !before.has(u))) setSpeaking(loud);
}

/* ---------- Sharing ---------- */

/** Asks the browser what to share. Must run while handling a click. Resolves to whether it started. */
export async function startSharing(): Promise<boolean> {
  try {
    const stream = await navigator.mediaDevices.getDisplayMedia({
      video: { frameRate: { ideal: MAX_FPS, max: MAX_FPS }, width: { max: 1920 }, height: { max: 1080 } },
      audio: false,
    });
    const track = stream.getVideoTracks()[0];
    // Text on a screen matters more than smooth motion.
    track.contentHint = "detail";
    stopSharing();
    track.addEventListener("ended", () => {
      if (shared() === stream) {
        setShared(null);
        onSharingEnded?.();
      }
    });
    setShared(stream);
    route();
    return true;
  } catch (err) {
    // Cancelled in the browser's picker: whatever was shared before still is.
    if ((err as DOMException)?.name !== "NotAllowedError") setProblem(`Can't share your screen: ${(err as Error)?.message ?? err}`);
    return false;
  }
}

export function stopSharing() {
  shared()?.getTracks().forEach((t) => t.stop());
  setShared(null);
  route();
}

let onSharingEnded: (() => void) | null = null;
/** Told when sharing stops from the browser's own controls. */
export function whenSharingEnds(listener: () => void) {
  onSharingEnded = listener;
}

export const canShare = typeof navigator.mediaDevices?.getDisplayMedia === "function";
