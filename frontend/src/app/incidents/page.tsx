"use client";

import { useRouter } from "next/navigation";
import { AttackButton } from "@/components/controls";
import { Empty, Loading, Mono, Panel, Since, Tag } from "@/components/ui";
import { useApi } from "@/lib/api";
import { INCIDENT_STATES, sentence, utcFull } from "@/lib/format";
import type { IncidentSummary, Overview } from "@/lib/types";

export default function Incidents() {
  const { data, error, mutate } = useApi<IncidentSummary[]>("/incidents");
  const { data: overview } = useApi<Overview>("/overview");
  const router = useRouter();
  if (!data || !overview) return <Loading error={error} retry={() => mutate()} />;
  return (
    <div className="p-5 xl:px-8 xl:pt-3 xl:pb-10">
      <Panel title="All incidents" note="Including those archived by a reset" flush>
        {!data.length ? <Empty title="No incidents recorded" action={<AttackButton overview={overview} />}>An incident opens when two different detection rules match the same agent within ten minutes.</Empty> : (
          <div className="overflow-x-auto"><table className="table">
            <thead><tr><th>Incident</th><th className="max-md:hidden">Severity</th><th className="max-md:hidden">Root agent</th><th className="w-full max-md:hidden">What it did</th><th className="max-md:hidden">Exposed</th><th className="max-md:hidden">Detected</th><th className="max-md:hidden">Detected to proven</th><th className="max-md:hidden">Tests</th><th>State</th></tr></thead>
            <tbody>{data.map((i) => (
              <tr key={i.id} className="cursor-pointer hover:bg-raised" onClick={() => router.push(`/incidents/${i.id}`)}>
                <td><a href={`/incidents/${i.id}`} onClick={(e) => { e.preventDefault(); e.stopPropagation(); router.push(`/incidents/${i.id}`); }} className="inline-block py-0.5 font-mono whitespace-nowrap text-harbour underline underline-offset-4">{i.id}</a><span className="block text-ink-2 md:hidden">{i.root_agent_id} {i.root_agent_name}</span></td>
                <td className="max-md:hidden"><Tag tone="threat">{sentence(i.severity)}</Tag></td><td className="whitespace-nowrap max-md:hidden">{i.root_agent_id} {i.root_agent_name}</td><td className="min-w-56 max-md:hidden">{i.classification}</td>
                <td className="whitespace-nowrap max-md:hidden"><Mono>{i.exposed.join(", ") || "None"}</Mono></td><td className="whitespace-nowrap max-md:hidden"><Mono>{utcFull(i.detected_at)}</Mono></td>
                <td className="max-md:hidden">{i.closed_at || !i.archived ? <span className="whitespace-nowrap"><Since iso={i.detected_at} until={i.closed_at} />{!i.closed_at && <span className="text-ink-2"> so far</span>}</span> : <span className="text-ink-2">Archived</span>}</td>
                <td className="max-md:hidden"><Mono>{i.tests_total ? `${i.tests_passed}/${i.tests_total}` : "None"}</Mono></td>
                <td><Tag tone={INCIDENT_STATES[i.state].tone}>{INCIDENT_STATES[i.state].label}</Tag>{i.archived && <span className="block text-xs text-ink-2">Archived, run {i.run_id}</span>}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </Panel>
    </div>
  );
}
