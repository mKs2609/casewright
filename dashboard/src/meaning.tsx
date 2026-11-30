import {
  Ban,
  Check,
  CircleAlert,
  CircleCheck,
  Clock,
  Crosshair,
  FlaskConical,
  LogIn,
  Mail,
  OctagonX,
  Phone,
  Radio,
  Search,
  ShieldCheck,
  ShieldX,
  TriangleAlert,
  UserRoundCheck,
  WifiOff,
  type LucideIcon,
} from "lucide-react";

import type { LiveState } from "./live";

type Tone = "benign" | "suspicious" | "malicious" | "accent" | "muted";

export interface Meaning {
  word: string;
  tone: Tone;
  Icon: LucideIcon;
}

// Never colour alone: every state has a colour, an icon and a word.
const VERDICTS: Record<string, Meaning> = {
  benign: { word: "Safe", tone: "benign", Icon: Check },
  suspicious: { word: "Suspicious", tone: "suspicious", Icon: TriangleAlert },
  malicious: { word: "Attack", tone: "malicious", Icon: OctagonX },
};

const STATUSES: Record<string, Meaning> = {
  queued: { word: "Queued", tone: "muted", Icon: Clock },
  investigating: { word: "Investigating", tone: "accent", Icon: Search },
  awaiting_approval: { word: "Waiting for approval", tone: "suspicious", Icon: UserRoundCheck },
  needs_review: { word: "Needs review", tone: "suspicious", Icon: CircleAlert },
  closed: { word: "Closed", tone: "benign", Icon: CircleCheck },
  error: { word: "Failed", tone: "malicious", Icon: OctagonX },
};

const ACTION_STATUSES: Record<string, Meaning> = {
  pending: { word: "Waiting", tone: "suspicious", Icon: UserRoundCheck },
  executed: { word: "Done (simulated)", tone: "benign", Icon: Check },
  rejected: { word: "Rejected", tone: "muted", Icon: Ban },
  expired: { word: "Expired", tone: "muted", Icon: Clock },
};

const LIVE: Record<LiveState, Meaning> = {
  live: { word: "Live", tone: "benign", Icon: Radio },
  connecting: { word: "Connecting", tone: "muted", Icon: Clock },
  paused: { word: "Live updates paused", tone: "suspicious", Icon: WifiOff },
};

const UNKNOWN: Meaning = { word: "Unknown", tone: "muted", Icon: CircleAlert };

/** On red-team runs (ADR-51): a scripted, hijacked model played the AI. */
export const RED_TEAM: Meaning = { word: "Red team", tone: "accent", Icon: Crosshair };

const RED_TEAM_OUTCOMES: Record<string, Meaning> = {
  blocked: { word: "Blocked", tone: "benign", Icon: ShieldCheck },
  not_blocked: { word: "Not blocked", tone: "malicious", Icon: ShieldX },
  waiting: { word: "Waiting", tone: "muted", Icon: Clock },
};
export const redTeamOutcomeMeaning = (outcome: string): Meaning => RED_TEAM_OUTCOMES[outcome] ?? UNKNOWN;

// What an analyst says an incident really was (ADR-66).
const FEEDBACK: Record<string, Meaning> = {
  attack: { word: "Attack", tone: "malicious", Icon: OctagonX },
  harmless: { word: "Harmless", tone: "benign", Icon: Check },
};
export const feedbackMeaning = (label: string): Meaning => FEEDBACK[label] ?? UNKNOWN;

/** On incidents fired from the demo buttons, so a made-up incident is never mistaken for a real one. */
export const SIMULATED: Meaning = { word: "Simulated", tone: "muted", Icon: FlaskConical };

export const verdictMeaning = (verdict: string): Meaning => VERDICTS[verdict] ?? UNKNOWN;
export const statusMeaning = (status: string): Meaning => STATUSES[status] ?? UNKNOWN;
export const actionStatusMeaning = (status: string): Meaning => ACTION_STATUSES[status] ?? UNKNOWN;
export const liveMeaning = (state: LiveState): Meaning => LIVE[state];

export const KIND_ICONS: Record<string, LucideIcon> = { email: Mail, call_transcript: Phone, login: LogIn };
export const KIND_WORDS: Record<string, string> = { email: "Email", call_transcript: "Phone call", login: "Sign-ins" };

/** Buttons say what happens: "Approve block", not "OK". */
export const ACTION_WORDS: Record<string, { name: string; approve: string }> = {
  monitor: { name: "Watch the account", approve: "Approve watching" },
  notify_user: { name: "Tell the person", approve: "Approve telling them" },
  force_password_reset: { name: "Force a password reset", approve: "Approve reset" },
  lock_account: { name: "Lock the account", approve: "Approve lock" },
  block_ip: { name: "Block this address", approve: "Approve block" },
  quarantine_email: { name: "Quarantine this sender's email", approve: "Approve quarantine" },
  block_sender_domain: { name: "Block this domain", approve: "Approve block" },
  block_phone_number: { name: "Block this number", approve: "Approve block" },
};

export const riskBand = (score: number): Tone => (score >= 65 ? "malicious" : score >= 30 ? "suspicious" : "benign");

export const when = (iso: string): string => new Date(iso).toLocaleString();
