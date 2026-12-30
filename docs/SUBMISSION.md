# Submission notes

## Text for Devpost

**Name:** CHAINWARD

**Tagline:** When an AI agent is hijacked, find everyone it reached, cut them off, and prove it held.

### Inspiration

Imagine an office where one worker is secretly working for a thief. You fire them. Are you safe? No. They gave jobs to others. They left a forged note on a desk, and a colleague has already read it.

AI agents now work like that office. They hand each other tasks and read what the others write. If one is hijacked, switching it off is not enough. **Who else did it reach? And how do you know the danger is really over?**

### What it does

CHAINWARD stands between AI agents and everything they can touch. When one is hijacked, it:

1. **Finds everyone it reached.** Not only the agents that took orders from it, but also those that read something it wrote.
2. **Cuts them off.** Old keys stop working, waiting jobs are cancelled, and the poisoned files are locked away. Healthy agents keep working.
3. **Attacks its own work.** It tries the old keys and permits again, for real. Every attempt must fail, and for the right reason.
4. **Signs the proof.** Change one word of the report and the signature breaks.

A person approves the response once, and only a person can bring agents back.

**Try it in one minute:** open the live link, choose *Open a demo workspace*, start the attack, press *Respond*, then *Handle it for me*. No account is needed.

### Where the AI is

Three roles are played by a language model:

- **The agent under attack** gets a task, and a malicious instruction is hidden in its data. In a second test, the model plays the attacker.
- **The investigator** reads the evidence and explains what happened. Claims that do not match the record are rejected.
- **The red team** controls the agents we cut off and looks for a way out.

**The models choose what to try. Fixed code decides what is allowed.** If one AI can be fooled, an AI guard can be fooled too.

### How we built it

The control plane is Python with FastAPI, on SQLite or PostgreSQL. Every request is signed with the agent's own key (Ed25519), and every event goes into a log that shows if anyone changed it. The console is Next.js, and any OpenAI-compatible model can be connected. We used Gemini 3.5 Flash-Lite.

### Challenges we ran into

**Our biggest claim was wrong, and we proved it ourselves.** We said we found everyone a hijacked agent had reached. So we let a harmless marker spread through 40 test networks. We had found 36 of 76 agents, because we followed orders but not files. Worse, our own check had passed all 40. Now it finds 76 of 76.

**The attacker does not wait.** We then let the other agents keep working while we cut them off. Our first published version passed 5 of 40 networks with poisoned agents still active. Now it searches again at the end: 0 of 40.

**Some steps lie.** We planted 96 steps that said *done* but did nothing. Our tests missed 64. Now every change is read back, and a new run caught all 101.

### Accomplishments that we're proud of

- **It does not take its own word for it.** A blocked request counts only if the right control blocked it. Research systems already trace and contain agents; we found none that tests a live containment this way.
- **A real AI attacker.** At first, Gemini got customer records in 15 of 15 trials before it was stopped. We added a temporary hold on sensitive data. After that it got none in 22. None of the red team's 157 attempts in those trials got through.
- **We publish what is bad.** Some innocent agents are paused as a precaution: 20% in one test. An attacker who behaves exactly like the real agent is not noticed. The networks and data are synthetic. We made further fixes after the Gemini trials and have not repeated them, because our free model quota ran out.

Every number, with the raw data and its limits, is in [docs/NUMBERS.md](https://github.com/Soujas447/chainward/blob/main/docs/NUMBERS.md).

### What we learned

The test that taught us most did not use our own method to check our own method.

Gemini also ignored our hidden instruction. That was good news, and a trap: a well-behaved model is not a lock on the door. So we also test what happens when the attacker is already inside.

### What's next for CHAINWARD

Protecting more kinds of real tools, pausing fewer innocent agents, company sign-in, and keeping the signing key in special hardware.

### Disclosures

Built with AI assistance (Claude Code). The seven demo agents are simulated, their attack is scripted unless a model is connected, and all data is synthetic. The keys, checks, blocking, tests and signatures are real. Third-party components are listed in [THIRD_PARTY.md](https://github.com/Soujas447/chainward/blob/main/THIRD_PARTY.md).

### Built with

python, fastapi, sqlalchemy, postgresql, sqlite, networkx, ed25519, next.js, react, typescript, tailwindcss, react-flow, gemini, docker

**Links:** https://chainward-production.up.railway.app and https://github.com/Soujas447/chainward

**Video:** https://youtu.be/VlQBml1a58c

## Against the judging criteria

| Criterion | What they look for | Where to look |
|---|---|---|
| Architecture (35%) | Orchestration, tool reliability, state and memory, latency, code quality | `autopilot.py`, `crew.py`, `authorization.py`; "Orchestration, memory and latency" in `ARCHITECTURE.md`; `tests/test_instances.py`, which kills a server during containment |
| Innovation (25%) | New agentic patterns | A system that attacks its own containment; findings checked against evidence; a denial that counts only for the right reason; tracing through data as well as authority. Prior work is named in `ARCHITECTURE.md` |
| Utility and scale (25%) | Guardrails, enterprise readiness | Isolated workspaces, roles, SDK for outside agents, several instances, measured decision time at 5,007 agents; MCP adapter; load measured at 197 requests a second with four processes |
| Demo (15%) | Complete prototype, clear video | Autopilot, guided demonstration, 14 browser scenarios |

## Video

`frontend/scripts/record-demo.mjs` records the real product and writes the captions, so the words and the pictures cannot drift apart. The attack in it is the scripted one, and a caption says so. Never present it as a live model.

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
- [ ] Enter `CHAINWARD_LLM_API_KEY` on the host again: Google refuses the value there now. Paste only the key, with no name, quotes or spaces
- [ ] If any code changes, rerun the commands in `docs/NUMBERS.md` before quoting a figure
- [ ] **Give the live site a model key with enough quota.** Our free key ran out after 37 full trials in one day, and judging lasts from 1 to 8 January. Set `CHAINWARD_LLM_DAILY_CALLS` below its limit
- [x] Run the whole demonstration on the live link as a new visitor (`node scripts/check-live.mjs`)
- [x] Record the video with `node scripts/record-demo.mjs` and upload it, unlisted: https://youtu.be/VlQBml1a58c
- [ ] Paste the text above, and disclose AI assistance and `THIRD_PARTY.md`
