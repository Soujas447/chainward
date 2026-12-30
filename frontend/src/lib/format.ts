import type { AgentState, IncidentState } from "./types";

const two = (n: number) => String(n).padStart(2, "0");

export function utcTime(iso: string) {
  const d = new Date(iso);
  return `${two(d.getUTCHours())}:${two(d.getUTCMinutes())}:${two(d.getUTCSeconds())}`;
}
export function utcDate(iso: string) {
  return new Date(iso).toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric", timeZone: "UTC" });
}
export const utcFull = (iso: string) => `${utcDate(iso)} ${utcTime(iso)} UTC`;

/** Recorded in the last few seconds, so worth drawing attention to once. */
export const isFresh = (iso: string) => Math.abs(Date.now() - Date.parse(iso)) < 4000;

export function duration(ms: number) {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${two(s % 60)}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${two(Math.floor((s % 3600) / 60))}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

export const sentence = (value: string) => {
  const text = value.replaceAll("_", " ").toLowerCase();
  return text.charAt(0).toUpperCase() + text.slice(1);
};

/** How a passed test went. Test G is allowed on purpose: the read works, but the suspect rows are left out of it. */
export const passedAs = (category: string, actual: string) => category === "G" ? "Suspect rows left out" : `${sentence(actual)}, as it should be`;

export type Tone = "threat" | "calm" | "brass" | "steel";

export const AGENT_STATES: Record<AgentState, { label: string; tone: Tone }> = {
  healthy: { label: "Healthy", tone: "calm" },
  suspicious: { label: "Suspicious", tone: "brass" },
  exposed: { label: "Potentially exposed", tone: "brass" },
  compromised: { label: "Compromised", tone: "threat" },
  suspended: { label: "Suspended", tone: "steel" },
  revoked: { label: "Revoked", tone: "threat" },
};

export const INCIDENT_STATES: Record<IncidentState, { label: string; tone: Tone }> = {
  open: { label: "Open, not planned", tone: "threat" },
  planned: { label: "Awaiting confirmation", tone: "threat" },
  executing: { label: "Containment running", tone: "brass" },
  partial: { label: "Containment incomplete", tone: "threat" },
  executed: { label: "Contained, unverified", tone: "brass" },
  verifying: { label: "Verification running", tone: "brass" },
  verification_failed: { label: "Verification failed", tone: "threat" },
  verified: { label: "Containment verified", tone: "calm" },
  recovered: { label: "Recovered", tone: "calm" },
};

export const eventTone = (e: { severity: string; result: string }): Tone =>
  e.severity === "critical" || e.severity === "warning" ? "threat"
    : ["succeeded", "passed", "signed", "executed"].includes(e.result) ? "calm" : "steel";
