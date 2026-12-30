"use client";

import { createContext, useContext } from "react";
import type { Me, Role } from "./types";

export const SessionContext = createContext<Me | null>(null);
const RANK: Record<Role, number> = { viewer: 0, responder: 1, admin: 2 };

/** For showing what a person can do. The server enforces the same roles on every request. */
export function useSession() {
  const me = useContext(SessionContext);
  return { me, can: (role: Role) => !!me && RANK[me.role] >= RANK[role] };
}
