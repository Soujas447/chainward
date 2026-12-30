import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/500.css";
import "@fontsource-variable/figtree";
import "./globals.css";
import type { Metadata } from "next";
import type { ReactNode } from "react";
import { Shell } from "@/components/shell";

export const metadata: Metadata = {
  title: { default: "CHAINWARD", template: "%s · CHAINWARD" },
  description: "Control the chain. Contain the threat. Prove recovery.",
};

export default function Layout({ children }: { children: ReactNode }) {
  return <html lang="en"><body><Shell>{children}</Shell></body></html>;
}
