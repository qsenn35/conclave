// What the Rust core sends (core/src/view.rs) and takes (core/src/api.rs), as TypeScript.

export type Permission = "approve" | "ban" | "channels" | "messages";
export type ChannelKind = "text" | "voice";
export type Theme = "dark" | "light";
export type TextSize = "small" | "normal" | "large";

export interface DeviceView {
  id: string;
  name: string;
  this: boolean;
}

export interface Me {
  userId: string;
  name: string;
  bio: string;
  recoveryCode: string | null;
  devices: DeviceView[];
}

export interface InviteView {
  id: string;
  code: string | null;
  by: string;
  expires: number | null;
  uses: number | null;
  used: number;
  usable: boolean;
  canRevoke: boolean;
}

export interface Relay {
  url: string;
  username: string;
  password: string;
}

export interface Settings {
  theme: Theme;
  text_size: TextSize;
  compact: boolean;
  trackers: string[];
  stun: string[];
  relay: Relay | null;
}

export interface ServerItem {
  id: string;
  name: string;
  online: boolean;
  unread: boolean;
}

export interface VoiceUser {
  user: string;
  name: string;
  muted: boolean;
  sharing: boolean;
}

export interface ChannelItem {
  id: string;
  name: string;
  kind: ChannelKind;
  unread: boolean;
  voice: VoiceUser[];
}

export interface Request {
  user: string;
  name: string;
  copycat: boolean;
}

export type MemberStatus = "owner" | "member" | "banned" | "removed" | "declined";

export interface Member {
  user: string;
  name: string;
  bio: string;
  online: boolean;
  status: MemberStatus;
  founder: boolean;
  verified: boolean;
  permissions: Permission[];
  canMakeOwner: boolean;
  canBan: boolean;
  canUnban: boolean;
  canReadmit: boolean;
}

export type Access = "member" | "banned" | "removed" | "declined" | "waiting" | "searching";

export interface ServerView {
  index: number;
  id: string;
  name: string;
  invite: string;
  access: Access;
  owner: boolean;
  founder: boolean;
  settled: boolean;
  invites: InviteView[];
  can: Permission[];
  channels: ChannelItem[];
  requests: Request[];
  members: Member[];
  channel: string | null;
}

export interface Message {
  id: string;
  author: string;
  name: string;
  ts: number;
  text: string;
  locked: boolean;
  canDelete: boolean;
}

export interface Chat {
  channel: string;
  more: boolean;
  messages: Message[];
}

export type ChatChange =
  | ({ kind: "reset" } & Chat)
  | { kind: "added"; channel: string; messages: Message[] };

export interface Voice {
  server: number;
  serverName: string;
  channel: string;
  channelName: string;
  muted: boolean;
  sharing: boolean;
  watching: string | null;
}

export interface CallPeer {
  link: number;
  user: string;
}

export interface Media {
  call: { muted: boolean; peers: CallPeer[] } | null;
  watchers: number[];
  watching: number | null;
}

export type LinkView =
  | { state: "waiting"; code: string; sender: boolean }
  | { state: "number"; code: string; sender: boolean; number: string }
  | { state: "sending"; number: string }
  | { state: "offer"; name: string; bio: string }
  | { state: "done" }
  | { state: "failed"; reason: string };

export type Outcome = "running" | "pass" | "warn" | "fail" | "skipped";

export interface CheckView {
  steps: { title: string; outcome: Outcome; detail: string }[];
  verdict: [Outcome, string] | null;
}

export type Notice = { kind: "info"; text: string } | { kind: "message"; server: string; author: string; text: string };

/** Only the sections that changed. `null` means gone. */
export interface Changes {
  me?: Me | null;
  settings?: Settings;
  servers?: ServerItem[];
  server?: ServerView | null;
  chat?: ChatChange;
  voice?: Voice | null;
  media?: Media;
  link?: LinkView | null;
  check?: CheckView | null;
  notices?: Notice[];
}

export type Action =
  | { type: "createProfile"; name: string; bio: string; device: string }
  | { type: "updateProfile"; name: string; bio: string }
  | { type: "restore"; text: string; code: string; device: string }
  | { type: "backup" }
  | { type: "savedRecovery" }
  | { type: "removeDevice"; id: string }
  | { type: "setOwner"; user: string; owner: boolean }
  | { type: "createInvite"; expires: number | null; uses: number | null }
  | { type: "revokeInvite"; id: string }
  | { type: "safetyNumber"; user: string }
  | { type: "setVerified"; user: string; verified: boolean }
  | { type: "signOut" }
  | { type: "createServer"; name: string }
  | { type: "joinServer"; invite: string }
  | { type: "leaveServer"; index: number }
  | { type: "renameServer"; name: string }
  | { type: "askAgain" }
  | { type: "select"; index: number | null; channel: string | null }
  | { type: "markRead"; channel: string; ts: number }
  | { type: "showEarlier" }
  | { type: "sendMessage"; text: string }
  | { type: "deleteMessage"; id: string }
  | { type: "saveChannel"; id: string | null; name: string; kind: ChannelKind; deleted: boolean }
  | { type: "decide"; user: string; approved: boolean }
  | { type: "ban"; user: string; hide: boolean }
  | { type: "unban"; user: string }
  | { type: "setPermissions"; user: string; permissions: Permission[] }
  | { type: "joinVoice"; index: number; channel: string }
  | { type: "leaveVoice" }
  | { type: "setMuted"; muted: boolean }
  | { type: "setSharing"; sharing: boolean }
  | { type: "watch"; user: string | null }
  | { type: "changeSettings"; settings: Settings }
  | { type: "startCheck" }
  | { type: "stopCheck" }
  | { type: "showLink" }
  | { type: "answerLink"; text: string; device: string }
  | { type: "approveLink" }
  | { type: "acceptLink" }
  | { type: "declineLink" }
  | { type: "cancelLink" }
  | { type: "qr"; text: string };

/** Page → worker. */
export type ToWorker =
  | { t: "init"; debug: boolean }
  | { t: "act"; id: number; action: Action }
  | { t: "channel"; link: number; channel: RTCDataChannel }
  | { t: "described"; link: number; sdp: string }
  | { t: "failed"; link: number; error: string }
  | { t: "accepted"; link: number; error: string | null }
  | { t: "closed"; link: number }
  | { t: "flush" };

/** Worker → page. */
export type FromWorker =
  /** `Changes`, as JSON. */
  | { t: "changes"; changes: string }
  | { t: "acted"; id: number; value?: unknown; error?: string }
  | { t: "openLink"; link: number; ice: string; offer: string | null }
  | { t: "acceptLink"; link: number; sdp: string }
  | { t: "closeLink"; link: number }
  | { t: "fatal"; error: string }
  | { t: "log"; level: "log" | "debug" | "info" | "warn" | "error"; text: string };
