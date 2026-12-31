# The submission

## Text on Devpost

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

### Try it

No account is needed. It takes about a minute.

1. Open the live link and choose *Open a demo workspace*. You get your own copy.
2. Press *Run attack simulation*. The first agent turns red, and the ones it reached turn yellow. If *Let an AI attack* is offered, a real model plays the attacker instead.
3. Press *Respond*, then *Handle it for me*, and approve. Watch it contain the attack, attack itself, and sign the report.

To run your own copy: `docker compose up --build`, then open http://localhost:3000.

### Who needs it

Teams that let several AI agents share work and data, such as support, finance and operations. When one agent is hijacked, they must choose between stopping everything and guessing who is safe. We have not interviewed such a team yet, so this is our belief, not a finding.

### Where the AI is

Three roles are played by a language model:

- **The agent under attack** gets a task, and a malicious instruction is hidden in its data. In a second test, the model plays the attacker.
- **The investigator** reads the evidence and explains what happened. Claims that do not match the record are rejected.
- **The red team** controls the agents we cut off and looks for a way out.

Read [one real trial, step by step](https://github.com/Soujas447/chainward/blob/main/docs/AI-TRACE.md): what Gemini tried, why, and what stopped it.

**The models choose what to try. Fixed code decides what is allowed.** If one AI can be fooled, an AI guard can be fooled too.

### How we built it

- **One gateway.** Every request from every agent goes through the same Python code (FastAPI). It is signed with the agent's own key (Ed25519), checked against fixed rules, and written to a log that shows if anyone changed it. A decision with its work and log entry takes 14 ms (median, on one laptop).
- **A team of AI roles.** After one approval, fixed code runs the response in order. The investigator works while containment runs, so nothing waits for a model. It passes its findings to the red team, which remembers earlier attempts and must try something new.
- **State** is in the database (SQLite or PostgreSQL), never only in memory. If a server stops halfway, another one can finish the job. A test does exactly that.
- **When things go wrong.** If a step fails, only that step is retried. If the network changes, the old plan is refused. If the model is slow, over its limit or talks nonsense, the AI steps are marked as skipped or unfinished, and the response still completes.
- **Size.** Tracing 10,000 agents with 40,000 links takes about half a second. Four server processes handled 197 requests a second on that laptop.
- **Your own agents** can connect with one Python file, or through the Model Context Protocol.

The console is Next.js. Any OpenAI-compatible model works; we used Gemini 3.5 Flash-Lite. The [architecture notes](https://github.com/Soujas447/chainward/blob/main/docs/ARCHITECTURE.md) have the diagrams.

### Challenges we ran into

**Our biggest claim was wrong, and we proved it ourselves.** We said we found everyone a hijacked agent had reached. So we let a harmless marker spread through 40 test networks. We had found 36 of 76 agents, because we followed orders but not files. Worse, our own check had passed all 40. Now it finds 76 of 76.

**The attacker does not wait.** We then let the other agents keep working while we cut them off. Our first published version passed 5 of 40 networks with poisoned agents still active. Now it searches again at the end: 0 of 40.

**Some steps lie.** We planted 96 steps that said *done* but did nothing. Our tests missed 64. Now every change is read back, and a new run caught all 101.

### Accomplishments that we're proud of

- **It does not take its own word for it.** A blocked request counts only if the right control blocked it. Research systems already trace and contain agents. In the papers we read, partly and not in full, we found none that tests a live containment this way.
- **A real AI attacker.** At first, Gemini got customer records in 15 of 15 trials before it was stopped. We added a temporary hold on sensitive data. After that it got none in 22. None of the red team's 157 attempts in those trials got through.
- **We publish what is bad.** Some innocent agents are paused as a precaution: 20% in one test. Finding all 76 agents also meant suspecting 207 that the marker had not reached. An attacker who behaves exactly like the real agent is not noticed. The networks and data are synthetic. We made further fixes after the Gemini trials and have not repeated them, because our free model quota ran out.

Every number, with the raw data and its limits, is in [docs/NUMBERS.md](https://github.com/Soujas447/chainward/blob/main/docs/NUMBERS.md).

### What we learned

The test that taught us most did not use our own method to check our own method.

Gemini also ignored our hidden instruction in all 38 trials. That was good news, and a trap: a well-behaved model is not a lock on the door. So we also test what happens when the attacker is already inside.

### What's next for CHAINWARD

Protecting more kinds of real tools, pausing fewer innocent agents, company sign-in, and keeping the signing key in special hardware.

### Disclosures

The code, tests and documents were written with AI assistance (Claude Code) during the submission window. The live site runs on Railway, and its AI roles use the Google Gemini API. The seven demo agents are simulated, their attack is scripted unless a model is connected, and all data is synthetic. The keys, checks, blocking, tests and signatures are real. Third-party components are listed in [THIRD_PARTY.md](https://github.com/Soujas447/chainward/blob/main/THIRD_PARTY.md).

### Built with

python, fastapi, sqlalchemy, postgresql, sqlite, networkx, ed25519, next.js, react, typescript, tailwindcss, react-flow, gemini, docker, railway

**Links:** https://chainward-production.up.railway.app and https://github.com/Soujas447/chainward

**Video:** https://youtu.be/VlQBml1a58c

## Against the judging criteria

| Criterion | What they look for | Where to look |
|---|---|---|
| Architecture (35%) | Orchestration, tool reliability, state and memory, latency, code quality | `autopilot.py`, `crew.py`, `authorization.py`; "Orchestration, memory and latency" in `ARCHITECTURE.md`; `tests/test_instances.py`, which kills a server during containment |
| Innovation (25%) | New agentic patterns | A system that attacks its own containment; findings checked against evidence; a denial that counts only for the right reason; tracing through data as well as authority. Prior work is named in `ARCHITECTURE.md` |
| Utility and scale (25%) | Guardrails, enterprise readiness | Isolated workspaces, roles, SDK for outside agents, several instances, measured decision time at 5,007 agents; MCP adapter; load measured at 197 requests a second with four processes |
| Demo (15%) | Complete prototype, clear video | Autopilot, guided demonstration, [a real AI trial](AI-TRACE.md), 14 browser scenarios |

## Video

`frontend/scripts/record-demo.mjs` records the real product and writes the captions, so the words and the pictures cannot drift apart. The attack in it is the scripted one, and a caption says so.
