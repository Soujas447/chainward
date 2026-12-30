"use client";

import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import useSWR, { mutate } from "swr";

export class ApiError extends Error {
  constructor(message: string, public status: number) { super(message); }
}

/** FastAPI returns a string for our own errors and a list for validation errors. */
export function errorMessage(body: unknown, status: number): string {
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail[0]?.msg) {
    const field = (detail[0].loc as unknown[] | undefined)?.at(-1);
    return `${field ? `${String(field).replaceAll("_", " ")}: ` : ""}${detail[0].msg}`;
  }
  return status >= 500 ? "The control plane is not responding. Check that the backend is running." : `Request failed (${status}).`;
}

export async function request<T>(path: string, init?: { method: string; body?: unknown }): Promise<T> {
  const headers: Record<string, string> = {};
  if (init) {
    headers["X-Chainward"] = "1";  // forces a CORS preflight, so no other site can submit this
    if (init.body !== undefined) headers["Content-Type"] = "application/json";
  }
  let response: Response;
  try {
    response = await fetch(`/api${path}`, { method: init?.method, headers, cache: "no-store",
      body: init?.body === undefined ? undefined : JSON.stringify(init.body) });
  } catch {
    throw new ApiError("Cannot reach the control plane.", 0);
  }
  const body = await response.json().catch(() => null);
  // The session ended or the demo workspace expired: ask who we are again, which shows the entry screen.
  if (response.status === 401 && path !== "/auth/login") void mutate("/auth/me");
  if (!response.ok) throw new ApiError(errorMessage(body, response.status), response.status);
  return body as T;
}

export const useApi = <T,>(path: string | null) =>
  useSWR<T, ApiError>(path, request, { keepPreviousData: true, revalidateOnFocus: false, dedupingInterval: 50 });

const refreshAll = () => mutate((key) => typeof key === "string" && key.startsWith("/"));

/** One connection per tab: refetch whenever the backend commits a change. */
export function useLiveUpdates() {
  const [connected, setConnected] = useState(true);
  useEffect(() => {
    const source = new EventSource("/api/stream");
    source.onmessage = () => { setConnected(true); void refreshAll(); };
    source.onerror = () => setConnected(false);
    // Covers a stream blocked by an intermediary.
    const poll = setInterval(refreshAll, 10_000);
    return () => { source.close(); clearInterval(poll); };
  }, []);
  return connected;
}

/** Run a mutation once at a time and report its actual outcome. */
export function useAction() {
  const [busy, setBusy] = useState<string | null>(null);
  const run = useCallback(async <T,>(name: string, work: () => Promise<T>, done?: (result: T) => string | void) => {
    setBusy(name);
    try {
      const result = await work();
      const message = done?.(result);
      if (message) toast(message);
      return result;
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "The action failed.");
      return undefined;
    } finally {
      setBusy(null);
      void refreshAll();
    }
  }, []);
  return { busy, run };
}

export function download(name: string, data: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const link = Object.assign(document.createElement("a"), { href: url, download: name });
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
