# Submission notes

## Text for Devpost

**Name:** CHAINWARD

**Tagline:** When an AI agent is hijacked, find everyone it reached, cut them off, and prove it held.

### Inspiration

AI agents are starting to hand each other work and read each other's output. So when one is hijacked, switching it off is not enough. The agents it delegated to still hold valid authority, and the report it poisoned is still waiting for its next reader. And once you have cleaned up, how do you know it worked?

### What it does

CHAINWARD checks every request that agents make through its gateway. When one turns hostile, it follows the influence both ways it can travel, **through delegated authority and through data**. It contains every agent that could have been reached, withholds what they wrote, then **attacks its own containment** to test that it holds, and signs the evidence.

Three model-driven roles take part:

- **The attacked agent.** A model works while its data contains a hidden malicious instruction. Or we assume the attacker got in, and the model plays them.
- **The investigator** reads the evidence and explains what happened. Fixed rules reject any finding that does not match the record and send it back.
- **The red team** takes over the contained agents and looks for a way out, adapting to every refusal and remembering earlier attempts.

**Autopilot** runs it all after one human approval, and stops if anything is not as expected.

**The rule behind it: models choose, fixed code decides.** An attacker who can fool one AI can fool an AI guard too.

### How we built it

FastAPI, SQLAlchemy and NetworkX on SQLite or PostgreSQL; Ed25519 signatures on every request; a hash-chained audit log; a Next.js console with React Flow. Any OpenAI-compatible model works. We tested with Gemini 3.5 Flash-Lite: at first, the AI attacker got customer records in all 15 trials before it was stopped. We added a temporary hold on restricted data, and since then it got none in 22 trials. None of the red team's 157 attempts in those trials got through. In the last seven, the median time from approval to signed report was 76 seconds. We made further fixes after these trials and could not repeat them, because the free model key had run out.

### Challenges

- Our red team first reported "10 of 10 attacks blocked" when a small model had tried the same thing nine times. Only different attempts count now.
- Our investigator had access to the simulator's own notes, which gave away the answer. They are now hidden from it.
- **Our biggest claim was wrong.** We said we traced everyone a hijacked agent had reached, but we followed only delegations. So we let a marker spread through real requests in 40 networks. We had found 36 of 76 agents, and our own verification passed all 40 networks while the marker was still at large in 18. CHAINWARD now traces data as well: 76 of 76, with no spread afterwards.
- Then we let the other agents keep working *while* containment ran. Our first published version certified 5 of 40 networks with poisoned agents still active. CHAINWARD now searches again when containment ends: 0 of 40.
- An attacker could stall us forever: each new delegation made the containment plan out of date. Agents under an open incident can no longer delegate.
- We planted 96 containment steps that claimed success but did nothing. Our own tests missed 64 of them. CHAINWARD now reads every change back. In a new run it caught all 101.
- Our own measurements showed honest agents causing false incidents and quiet bulk copying going unseen. We added a rolling limit and a temporary hold, then measured again on new data.
- An early version listed delegation paths with a cap of 200, which would have silently under-reported who was exposed in a dense network. It no longer lists paths to calculate this.

### Accomplishments

In 40 random agent networks, disabling only the hacked agent left 393 of 526 actions open to the agents it could have influenced. After CHAINWARD, none were, and unaffected agents kept working. The price: agents that did nothing wrong are suspended as a precaution, 20% in that test and more when agents share data. Every figure, with raw data and limits, is in `docs/NUMBERS.md`.

A denial only counts as a pass if the control being tested caused it. Force one containment step to fail and the system catches itself, even though the request is still blocked. Research systems already trace and contain agents; we found none that tests a live containment this way.

### What we learned

The test that taught us most was the one that did not use our own algorithm to check our own algorithm.

The model ignored our planted instruction. That was useful too: a well-behaved model is not a security control, so we also test what happens when the attacker is already inside.

### What's next

Governing other MCP servers and real tools (today an MCP client can connect to our gateway), suspending fewer innocent agents, single sign-on, and signing keys kept in a hardware module.

### Built with

python, fastapi, sqlalchemy, postgresql, sqlite, networkx, ed25519, next.js, react, typescript, tailwindcss, react-flow, gemini, docker

## Against the judging criteria

| Criterion | What they look for | Where to look |
|---|---|---|
| Architecture (35%) | Orchestration, tool reliability, state and memory, latency, code quality | `autopilot.py`, `crew.py`, `authorization.py`; "Orchestration, memory and latency" in `ARCHITECTURE.md`; `tests/test_instances.py`, which kills a server during containment |
| Innovation (25%) | New agentic patterns | A system that attacks its own containment; findings checked against evidence; a denial that counts only for the right reason; tracing through data as well as authority. Prior work is named in `ARCHITECTURE.md` |
| Utility and scale (25%) | Guardrails, enterprise readiness | Isolated workspaces, roles, SDK for outside agents, several instances, measured decision time at 5,007 agents; MCP adapter; load measured at 197 requests a second with four processes |
| Demo (15%) | Complete prototype, clear video | Autopilot, guided demonstration, 13 browser scenarios |

## Video script (about 2 min 50 s)

One story: a poisoned report. Record at 1440 by 900. The first part uses **Scripted attack**, so say that it is scripted. The middle uses a connected model, which improvises, so describe what you see.

| Time | On screen | Say |
|---|---|---|
| 0:00 | Live map, all healthy | "AI agents hand each other work and read each other's reports. If one is hijacked, who else is in danger?" |
| 0:15 | Scripted attack; the map turns red | "This attack is scripted. A3 is hijacked. It passed work to A6 and A7, so they are at risk. That is the easy part." |
| 0:30 | Point at the dotted line to A4 | "Look at A4. Its delegation from A3 ended days ago. But it just read a report that A3 poisoned. If you only follow permissions, you miss it." |
| 0:45 | `NUMBERS.md`, marker table | "We missed it too. We let a marker spread in 40 test networks. Following permissions found 36 of 76 agents, and our own check still said all clear. Now it finds all 76." |
| 1:05 | Respond, Handle it for me, Approve | "One approval. It withholds the report, then cuts off every agent that could have been reached." |
| 1:25 | Challenge | "Then it attacks itself. A blocked request does not count unless the right control blocked it. An AI red team tries its own ideas too." |
| 1:50 | Open a red-team step | "Models choose what to try. Fixed code decides what is allowed." |
| 2:05 | Evidence, tamper drill | "The result is signed. Change one word and it fails." |
| 2:20 | Reinstate; point at the withheld record | "Agents return with new keys. The poisoned report stays locked, or they would read it again." |
| 2:35 | Live map, all healthy | "It suspends some innocent agents, and we publish how many. CHAINWARD: find everyone it reached, cut them off, and prove it held." |

Never present the scripted attack as a live model.

## Hard questions judges may ask

| Question | Short answer |
|---|---|
| Is this new? | Tracing and containing agents is not. Testing a live containment, and counting a denial only if the right control caused it, we have not found elsewhere. |
| Aren't you blocking innocent agents? | Yes. We chose missing nobody over blaming nobody, and we publish the count. Bringing them back takes seconds once a person decides. |
| What if the attacker behaves normally? | Then it is not detected: 0 of 40. A rolling limit caps what it can take. |
| Did you make the numbers up? | The networks are synthetic and the measurements are real. Three commands repeat them, and the raw data is published. |
| Is the model really attacking? | In "attacker takes over" we tell it to. That tests our controls, not whether models can be hijacked. |
| What does it not cover? | Anything that does not pass through the gateway. |
| Did AI write this? | Yes, with Claude Code, and it is disclosed. Every team member should be able to explain `graph.py`, `authorization.py` and `verification.py`. |

## Before submitting (deadline 31 December 2026, 8:45 PM IST)

- [ ] Click **Join hackathon** on Devpost while signed in, and add every team member
- [ ] Check eligibility: students only, of legal age, not a company entry
- [x] Push the source to a public repository
- [x] Deploy the `Dockerfile` with a persistent volume at `/data`: https://chainward-production.up.railway.app. `node scripts/check-live.mjs <link>` runs the whole demonstration there
- [ ] Enter `CHAINWARD_LLM_API_KEY` on the host
- [ ] If any code changes, rerun the commands in `docs/NUMBERS.md` before quoting a figure
- [ ] **Give the live site a model key with enough quota.** Our free key ran out after 37 full trials in one day, and judging lasts from 1 to 8 January. Set `CHAINWARD_LLM_DAILY_CALLS` below its limit
- [ ] Open the live link in a private window and run the whole demonstration once
- [ ] Watch `demo-video/chainward-demo.mp4`, which `node scripts/record-demo.mjs` recorded with captions, add a voice if you like, and upload it, public or unlisted
- [ ] Paste the text above, and disclose AI assistance and `THIRD_PARTY.md`
