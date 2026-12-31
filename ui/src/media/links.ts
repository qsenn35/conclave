// The page's side of every link: the RTCPeerConnection (workers can't make one), and the media
// tracks on it. The data channel is handed to the worker the moment it exists; chat never comes
// through here.
//
// Every connection is made with an audio and a video track each way from the start, so joining
// voice or sharing a screen only swaps what a sender sends (`replaceTrack`) and never needs a new
// offer, which trackers couldn't carry.

export interface Link {
  pc: RTCPeerConnection;
  audio: RTCRtpTransceiver;
  video: RTCRtpTransceiver;
}

export const links = new Map<number, Link>();

/** Trackers carry one message each way, so the SDP must hold every candidate. */
const GATHER_TIMEOUT_MS = 3000;

/** H.264 first: every browser has it, most with a hardware encoder, so sharing costs little CPU. */
function preferH264(transceiver: RTCRtpTransceiver) {
  const codecs = RTCRtpReceiver.getCapabilities("video")?.codecs;
  if (!codecs || !transceiver.setCodecPreferences) return;
  const rank = (c: RTCRtpCodec) => {
    const h264 = c.mimeType.toLowerCase() === "video/h264" && (c.sdpFmtpLine ?? "").includes("packetization-mode=1");
    return h264 ? 0 : 1;
  };
  try {
    transceiver.setCodecPreferences([...codecs].sort((a, b) => rank(a) - rank(b)));
  } catch (err) {
    console.debug("[rtc] couldn't put H.264 first:", err);
  }
}

/** Opus with DTX: silence is sent as almost nothing, so a quiet call costs next to no bandwidth. */
function withDtx(sdp: string): string {
  return sdp.replace(/(a=fmtp:\d+ [^\r\n]*useinbandfec=1)(?![^\r\n]*usedtx)/g, "$1;usedtx=1");
}

function gathered(pc: RTCPeerConnection): Promise<void> {
  if (pc.iceGatheringState === "complete") return Promise.resolve();
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer);
      pc.removeEventListener("icegatheringstatechange", check);
      resolve();
    };
    const check = () => pc.iceGatheringState === "complete" && done();
    const timer = setTimeout(done, GATHER_TIMEOUT_MS);
    pc.addEventListener("icegatheringstatechange", check);
  });
}

/**
 * Makes a connection and its data channel, and gives the channel to `handOver` before anything
 * can happen on it. Resolves to our offer, or with `offer`, our answer.
 */
export async function open(
  id: number,
  ice: RTCIceServer[],
  offer: string | null,
  handOver: (channel: RTCDataChannel) => void,
  onClosed: () => void,
): Promise<string> {
  const pc = new RTCPeerConnection({ iceServers: ice, bundlePolicy: "max-bundle", rtcpMuxPolicy: "require" });
  handOver(pc.createDataChannel("room", { negotiated: true, id: 0 }));
  pc.onconnectionstatechange = () => {
    if (new URLSearchParams(location.search).has("debug")) console.info("[rtc]", id, pc.connectionState);
    if (pc.connectionState === "failed" || pc.connectionState === "closed") {
      close(id);
      onClosed();
    }
  };
  try {
    let audio: RTCRtpTransceiver | undefined;
    let video: RTCRtpTransceiver | undefined;
    if (offer === null) {
      audio = pc.addTransceiver("audio", { direction: "sendrecv" });
      video = pc.addTransceiver("video", { direction: "sendrecv" });
    } else {
      await pc.setRemoteDescription({ type: "offer", sdp: offer });
      for (const t of pc.getTransceivers()) {
        if (t.receiver.track.kind === "audio") audio ??= t;
        if (t.receiver.track.kind === "video") video ??= t;
      }
      if (!audio || !video) throw new Error("the offer has no audio and video");
      audio.direction = "sendrecv";
      video.direction = "sendrecv";
    }
    preferH264(video);
    links.set(id, { pc, audio, video });
    const description = offer === null ? await pc.createOffer() : await pc.createAnswer();
    await pc.setLocalDescription({ type: description.type, sdp: withDtx(description.sdp ?? "") });
    await gathered(pc);
    const sdp = pc.localDescription?.sdp;
    if (!sdp) throw new Error("no local description");
    return sdp;
  } catch (err) {
    close(id);
    throw err;
  }
}

export async function accept(id: number, answer: string): Promise<void> {
  const link = links.get(id);
  if (!link) throw new Error("the link is gone");
  await link.pc.setRemoteDescription({ type: "answer", sdp: answer });
}

export function close(id: number) {
  const link = links.get(id);
  if (!link) return;
  links.delete(id);
  link.pc.onconnectionstatechange = null;
  link.pc.close();
  onLinkClosed?.(id);
}

/** Told when a link goes, so media routed over it can let go of it. */
let onLinkClosed: ((id: number) => void) | null = null;
export function whenClosed(listener: (id: number) => void) {
  onLinkClosed = listener;
}
