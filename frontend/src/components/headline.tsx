import clsx from "clsx";
import type { ReactNode } from "react";
import type { story } from "@/lib/story";

const DOT = { threat: "bg-threat", brass: "bg-brass", calm: "bg-calm" };

export function Headline({ story: s, label, children }: { story: ReturnType<typeof story>; label?: ReactNode; children?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-x-10 gap-y-4 bg-panel px-5 py-6 xl:px-8">
      <div className="min-w-0 flex-1 basis-96" aria-live="polite">
        {label && <p className="mb-1 text-ink-2">{label}</p>}
        <h1 className="flex items-baseline gap-3.5 text-[34px] leading-10 text-balance max-sm:text-[26px] max-sm:leading-8"><span aria-hidden className={clsx("size-4 shrink-0 rounded-full max-sm:size-3", DOT[s.tone])} />{s.title}</h1>
        <p className="mt-1.5 max-w-[72ch] text-base text-ink-2">{s.body}</p>
      </div>
      {children && <div className="flex flex-wrap items-center gap-2">{children}</div>}
    </div>
  );
}
