# 100 complaints about the submission

Imagined by the AI assistant that built the project. No real person is quoted. This round went through the text, the video, the live site and the repository as a judge would, with the official rules beside them.

| Outcome | Meaning | Count |
|---|---|---|
| **Fixed** | Right, and changed | 30 |
| Answered | We disagree, or it was already done | 36 |
| Still true | Right, and not solved | 34 |

**The worst one.** The main button on the live site led to an error, because the AI service refused our key. Our own check had missed it by pressing a different button.

## First minute on the live site

| # | Complaint | Outcome | Our answer |
|---|---|---|---|
| 1 | I pressed the biggest button and got "the model service refused the request". | **Fixed** | Our worst fault. The key on the live site is refused, and the main button depended on it. The server now notices and offers the scripted attack instead |
| 2 | Your own live check said everything worked. | **Fixed** | It pressed the other button. It now says which attack a visitor is offered |
| 3 | The AI attack ended with "the model ignored it". Nothing to see. | **Fixed** | The main button now starts with the attacker already inside. The hidden instruction is still offered in Missions |
| 4 | Autopilot waits for an AI that will not answer. | **Fixed** | It skips the AI steps at once, says why, and finishes the response |
| 5 | One bad reply could switch AI off for everybody. | **Fixed** | A single odd refusal only triggers a plain question to the model. AI is hidden only if that fails too, or the limit is reached |
| 6 | It says no model is connected, when one is but refuses. | **Fixed** | Missions gives the real reason, and says that we ask again every ten minutes |
| 7 | Do I need an account? | Answered | No. One button opens a private copy |
| 8 | Can another visitor break my demo? | Answered | No. Each workspace has its own database |
| 9 | Which button do I press first? | **Fixed** | The submission now lists three steps |
| 10 | The live site could stop during judging. | Still true | It runs on a trial plan. The credit should last, but nobody is on call |
| 11 | The live AI depends on a free key with a daily limit. | Still true | When it is used up, the scripted attack takes over by itself |
| 12 | Is the scripted attack fake? | Answered | The attacker's moves are fixed. Every answer from the gateway is worked out live |

## What the rules ask for

| # | Complaint | Outcome | Our answer |
|---|---|---|---|
| 13 | The rules ask how errors are handled. The text did not say. | **Fixed** | We lost it while making the text simpler. *When things go wrong* is back |
| 14 | The rules ask how to run it. The text did not say. | **Fixed** | One Docker command and an address |
| 15 | The rules ask for state and memory. | **Fixed** | Both are described: the database, and what the red team remembers |
| 16 | The rules ask for orchestration. You said "three roles" and stopped. | **Fixed** | The order, what runs in parallel and who hands what to whom are now stated |
| 17 | Latency is a criterion. No figure. | **Fixed** | 14 ms median, with the machine named |
| 18 | Scale is a criterion. No figure. | **Fixed** | 10,000 agents, and 197 requests a second on one laptop |
| 19 | Judges look at agent traces. Where is one? | **Fixed** | A real one is now a page: [AI-TRACE.md](AI-TRACE.md). Before, it was buried in a data file |
| 20 | External services must be disclosed. You wrote "none by default". | **Fixed** | Gemini, Qwen, Railway and YouTube are now named in THIRD_PARTY.md |
| 21 | Was it built inside the window? | Answered | Yes, during December 2026, and THIRD_PARTY.md says so |
| 22 | Are all team members listed? | Still true | Only the team can add them on Devpost |
| 23 | Is it an entry at all if nobody presses submit? | Still true | Only the team can. It must happen before 8:45 PM IST on 31 December |
| 24 | Is the video long enough? | Answered | 2 minutes and 44 seconds |
| 25 | Where is the architecture diagram? | **Fixed** | One is now in the README. The detailed ones were already in ARCHITECTURE.md |

## Is it true?

| # | Complaint | Outcome | Our answer |
|---|---|---|---|
| 26 | The README says "the final code" was tested with Gemini. It was not. | **Fixed** | True when written, false after later fixes. It now says which version, and why it was not repeated |
| 27 | Your architecture page says late readers are not contained. The product contains them. | **Fixed** | The page was out of date. Corrected |
| 28 | "We found none that does this." Did you read them all? | **Fixed** | No. The text now says that we read the papers partly |
| 29 | You celebrate finding 76 and hide the 207 you wrongly suspected. | **Fixed** | It was in the README, not in the submission. Now it is in both |
| 30 | How many times did the model resist the hidden instruction? | **Fixed** | Now stated: all 38 trials |
| 31 | 0 of 22 is not a guarantee. | Answered | Right. The interval is in NUMBERS.md |
| 32 | Why only 7 trials in the last series? | Answered | The free quota ran out. All 15 rows are published, including the empty ones |
| 33 | Did you pick the prettiest trace? | Answered | No. It is the first trial of the last series, and the rest are beside it |
| 34 | The trace gives a reason for a refusal that the data does not contain. | **Fixed** | We noticed while writing it. The page now says that this reason comes from the rules, not the recording |
| 35 | You wrote the benchmark you pass. | Still true | Yes. The code and raw data are published so that others can check |
| 36 | Nobody outside has repeated the numbers. | Still true | Not yet |
| 37 | The networks are invented. | Still true | Yes, and it is said beside the figures |
| 38 | Did you measure again after today's changes? | Answered | The tests, yes. The experiments, no: today's changes concern when AI is offered, not how agents are judged |
| 39 | "Prove" is too strong. | Answered | The report proves what was tested and that nobody altered it. It lists the risks that remain |
| 40 | Is the report signature real? | Answered | Yes. `verify_report.py` checks it without our server |

## Is it new, and is it AI?

| # | Complaint | Outcome | Our answer |
|---|---|---|---|
| 41 | This is a firewall with a story. | Answered | A firewall does not trace who read what, or test whether its own response worked |
| 42 | Tracing agents has been done. | Answered | Yes, and we name seven papers that do parts of this |
| 43 | So what is new, in one line? | Answered | After a live containment it attacks itself, and a refusal counts only if the right control caused it |
| 44 | If fixed code decides, where is the agent? | Answered | In the choices: the attacker, the investigator and the red team pick every step themselves |
| 45 | A real agent project lets the AI decide. | Answered | Here that would be the weakness. A guard that can be talked round is no guard |
| 46 | Is it a thin wrapper around an API? | Answered | Unplug the model, and the tracing, containment, tests and report still work |
| 47 | The red team is told what to try next. | Answered | Only which kind of attack. Left alone, a model repeats its favourite |
| 48 | Two sentences by the investigator repeat each other. | Still true | Visible in the trace. A small model writes small thoughts |
| 49 | Only one model was measured. | Still true | Yes. A stronger attacker might find something |
| 50 | Why not use a large model? | Still true | Cost. We used a free plan |
| 51 | Do the AI roles talk to each other? | Answered | Yes. The investigator hands its findings to the red team |

## Who would use it?

| # | Complaint | Outcome | Our answer |
|---|---|---|---|
| 52 | Who is this for? The text never said. | **Fixed** | A section now says who, and that it is our belief |
| 53 | Have you spoken to a customer? | Still true | No. The text says so |
| 54 | What does it cost to run? | Still true | We have not measured it |
| 55 | Must I rewrite my agents? | Answered | One Python file, or the Model Context Protocol. Their requests must go through the gateway |
| 56 | Does it work with my real database? | Still true | Not yet. The systems behind the gateway are a sandbox |
| 57 | My agents talk in a chat channel. You see nothing. | Still true | Right. Only what passes the gateway is traced |
| 58 | You stopped my innocent agent. | Still true | It happens: 20% in one test. A person brings it back |
| 59 | Does it work with a company sign-in? | Still true | Not yet. It is listed as a next step |
| 60 | What if the gateway stops? | Answered | Requests are refused, not waved through. Several servers can share the work |
| 61 | Would a business pay for this? | Still true | We think so, and cannot show it |
| 62 | One busy workspace is a bottleneck. | Still true | About 57 requests a second in one workspace. It is in NUMBERS.md |

## The video

| # | Complaint | Outcome | Our answer |
|---|---|---|---|
| 63 | No voice. | Still true | Captions only. The only voices on hand were robotic. A team member can still record one |
| 64 | The video shows a script, not an AI. | Still true | A caption says so. The free quota was used up when we recorded |
| 65 | Can I trust it as a real recording? | Answered | Yes. A script in the repository operates the real product and records it |
| 66 | The captions go by quickly. | Answered | About three words a second, plus a pause |
| 67 | No people, no faces. | Still true | It is about the product |
| 68 | The first 20 seconds show one still page. | Still true | They set up the problem. The drawing on the page shows the answer |
| 69 | The numbers in the video, are they the same as in the text? | Answered | Yes: 36 and 76 of 76, 15 of 15, 0 of 22, 21 tests and 20% |
| 70 | The product has changed since the video. | Still true | One button label on the live site, and only when AI is offered |
| 71 | The links under the video cannot be clicked. | Still true | YouTube asks the owner of the channel to verify first |
| 72 | It is unlisted. Can judges open it? | Answered | Yes, with the link. Checked without signing in |
| 73 | The end card is too short to read. | Answered | Six seconds, and the same links are in the submission |

## The writing

| # | Complaint | Outcome | Our answer |
|---|---|---|---|
| 74 | "Control plane" means nothing to me. | **Fixed** | Removed from the submission |
| 75 | "0 did" is not a sentence. | **Fixed** | Two rows in the README table are rewritten |
| 76 | Your public page has a list of answers for judges. It looks rehearsed. | **Fixed** | Moved out of the repository, to a private file for the team |
| 77 | Your to-do list was public, with "Google refuses the key" in it. | **Fixed** | Moved as well |
| 78 | The office story is childish. | Answered | It explains two kinds of spread in four sentences |
| 79 | The README is long. | Still true | About seven minutes. The first screen is enough to understand the idea |
| 80 | "100 complaints" sounds like 100 people. | **Fixed** | The README now says that an AI assistant imagined them |
| 81 | Three lists of 100 imagined critics is a gimmick. | Still true | Fair. What counts is the faults they led to. Skip the lists if you like |
| 82 | The sharing text said "Control the chain. Contain the threat." | **Fixed** | A slogan. It now says what the product does |
| 83 | Too many bold words. | Still true | Some help a fast reader |
| 84 | Where is the honest part? | Answered | *We publish what is bad*, and *Disclosures* |
| 85 | Do all the links work? | Answered | All were opened by a script today |
| 86 | Was the text written by AI? | Answered | Yes, with AI assistance, and it says so |

## The repository

| # | Complaint | Outcome | Our answer |
|---|---|---|---|
| 87 | There is no licence, so may I use it? | Still true | Not without asking. The team has to choose one |
| 88 | Only a handful of commits for a month of work? | Still true | The code was published late, in a few large steps |
| 89 | Do the tests pass for anyone but you? | Answered | Yes, on GitHub after every push, on two databases |
| 90 | Is a test without a network of any use for the AI part? | Answered | It checks our side. The model's behaviour is measured separately |
| 91 | Did you test the fault you just found? | **Fixed** | Yes. A new test makes the model refuse, and checks every step that follows |
| 92 | Are there secrets in the repository? | Answered | The changes are searched before each push. Keys live in a file that git ignores |
| 93 | Is the key sent to the browser? | Answered | No. Only the server uses it |
| 94 | Can a visitor burn your AI quota? | Answered | Each workspace and the whole server have daily limits |
| 95 | Can the team explain the code? | Still true | They must be able to. AI wrote much of it |
| 96 | Does it start on an empty computer? | Answered | GitHub builds and starts the image on every push |
| 97 | Security tools need a security review. | Still true | There was none from outside. Do not protect real systems with it yet |
| 98 | Who maintains it after January? | Still true | Not decided |
| 99 | These critics are you. | Still true | Yes: the assistant that built the project. Real critics would find other things |
| 100 | Is it perfect now? | Still true | No. It is checked, and what is wrong with it is written down |
