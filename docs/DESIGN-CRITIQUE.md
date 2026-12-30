# 100 complaints about the design

The critics are imagined by the AI assistant that built the project. They are not people, and no one is quoted. The faults are real: each came from looking at pictures of every page on a desktop, a tablet and a phone, before, during and after an attack, or from a script that measured them.

| Outcome | Meaning | Count |
|---|---|---|
| **Fixed** | The complaint was right, and the design changed | 70 |
| Kept | Left as it is, with the reason | 22 |
| Open | Right, and not done | 8 |

**The worst three.** Autopilot put a tick beside AI steps that had failed. For a moment after an attack, the map said that no other agent had been reached, before anyone had checked. And people who had asked their computer for less motion got flickering.

`node scripts/ui-audit.mjs <console> <folder> healthy|attacked|contained` in `frontend` takes the pictures and repeats the measurements. The script cannot judge taste.

## First screen

| # | Complaint | Outcome | What we did, or why not |
|---|---|---|---|
| 1 | The sign-in form is as loud as the product. I thought I needed an account. | **Fixed** | The form is behind *Team sign-in*. One button leads in |
| 2 | Nothing shows me what this does. | **Fixed** | A drawing shows a hijacked agent and the links cut around it, in the map's own marks |
| 3 | On my phone the logo is cut off at the top. | **Fixed** | The page now starts at the top and scrolls |
| 4 | The introduction is one long sentence with five verbs. | **Fixed** | Shorter words, and three sentences |
| 5 | Three empty boxes make it look like office software. | **Fixed** | They appear only when asked for |
| 6 | The headline could be bigger. | **Fixed** | 44 to 52 pixels |
| 7 | Is the drawing real data? | Kept | No. Its description says *Example*, and it uses no agent numbers |
| 8 | Add customer logos and quotes. | Kept | There are none, so there will be none |

## Finding the way

| # | Complaint | Outcome | What we did, or why not |
|---|---|---|---|
| 9 | On a phone, all pages hide behind a picture of a person. | **Fixed** | Five tabs at the bottom, as in any phone app |
| 10 | The incident counter disappears on a phone. | **Fixed** | It sits on the *Respond* tab |
| 11 | I open Evidence and do not know why it exists. | **Fixed** | Each such page has one sentence under its title |
| 12 | *Policies*, *Missions*, *Incidents*: which one do I need? | **Fixed** | The same sentence says it in plain words |
| 13 | *Simulation* is tiny grey text. That is important. | **Fixed** | An outlined label that opens the list of what is real and what is simulated |
| 14 | *Guided demonstration* does not look like a button. | **Fixed** | Blue with a play icon |
| 15 | *Recalculate* and *Cancel* look like plain text. | **Fixed** | Quiet buttons are now blue |
| 16 | Links are brown in one place and blue in another. | **Fixed** | Blue everywhere |
| 17 | *Handle it for me* sounds too casual. | Kept | It says exactly what happens, and the dialog lists each step first |
| 18 | Put all eight pages in the top bar. | Kept | Four are needed for the story. The rest are under *More* |
| 19 | There is no dark mode. | Open | One well-tested theme for now |
| 20 | There are no keyboard shortcuts. | Open | Everything works with Tab and Enter, but there are no shortcuts |

## The live map

| # | Complaint | Outcome | What we did, or why not |
|---|---|---|---|
| 21 | Agent names are too small on Respond. | **Fixed** | Agents sit closer together, so the map is drawn about 13% larger there |
| 22 | The red rings run over the neighbours. | **Fixed** | Two tight rings instead of three wide ones |
| 23 | The *Read its data* label is lost in the rings. | **Fixed** | The rings no longer cover it |
| 24 | The legend is hard to read. | **Fixed** | Slightly larger |
| 25 | Right after the attack it says no other agent received work. That is false. | **Fixed** | It now says that finding out is the next step |
| 26 | On a phone I tap an agent and nothing seems to happen. | **Fixed** | Its details rise from the bottom of the screen |
| 27 | On a phone the list scrolls inside a scrolling page. | **Fixed** | The list takes the height it needs |
| 28 | The close cross is hard to hit. | **Fixed** | 36 pixels, on every panel and dialog |
| 29 | Too much empty blue. | Kept | The calm is meant. Everything else waits below the map |
| 30 | A short message after an action covers *Figures and activity* for a moment. | Open | It leaves by itself |
| 31 | Animate particles along the links. | Kept | Movement marks a real event here, nothing else |
| 32 | Let me drag the agents around. | Kept | They stay in place so that before and after can be compared |
| 33 | On a tablet the names are still small. | Open | Zoom works, but the whole map has to fit first |
| 34 | The colours alone tell me the state. | Kept | No: every state also has a word, an icon and its own border |

## Respond

| # | Complaint | Outcome | What we did, or why not |
|---|---|---|---|
| 35 | Twenty-one rows that all look the same. | **Fixed** | Seven lines, one for each kind of action |
| 36 | *Planned* is written twenty-one times. | **Fixed** | Each line has one count, such as *4 planned* |
| 37 | The word *Revoke credential* repeats on every row. | **Fixed** | It is the title of its group |
| 38 | I cannot see progress while it runs. | **Fixed** | *2 of 4 done* on each line |
| 39 | Autopilot puts a tick beside an AI step that failed. | **Fixed** | The server now records that a step did not finish, and the screen shows a crossed circle |
| 40 | *HTTP Error 429: Too Many Requests*. Excuse me? | **Fixed** | *The model is over its usage limit, so it did not answer* |
| 41 | The list of tests is as long as the plan was. | **Fixed** | Grouped by what was tried, with the agents beside it |
| 42 | One failed test hides among twenty good ones. | **Fixed** | Its group opens by itself, and the failure comes first |
| 43 | *Withheld data is not handed over: ALLOWED*. So was it handed over? | **Fixed** | It now says *Suspect rows left out* |
| 44 | *DENIED* as a result, when that is what we wanted. | **Fixed** | *Denied, as it should be* |
| 45 | Stage descriptions are cut off on a phone. | **Fixed** | They wrap |
| 46 | With no model connected, a notice about it comes before the results. | **Fixed** | The results come first |
| 47 | Credential names break in the middle. | **Fixed** | Each name stays in one piece |
| 48 | The side panel takes too much of the screen. | **Fixed** | Slightly narrower. The map got the space |
| 49 | Six stages are a lot. | Kept | They are the product. Only the current one is open |
| 50 | Where is the undo button? | Kept | Undoing containment is *Reinstate agents*, and it needs new keys |

## Evidence

| # | Complaint | Outcome | What we did, or why not |
|---|---|---|---|
| 51 | Two banners push the history off the screen. | **Fixed** | One panel |
| 52 | The most important fact, that the log is intact, is in small type. | **Fixed** | Larger, with a clear mark |
| 53 | The severity column says *Notice* forty times. | **Fixed** | The column is gone. Only warnings and critical events carry a mark |
| 54 | *red_team*, *detection-engine*: these are names for programmers. | **Fixed** | *AI red team*, *Detection engine* |
| 55 | The description, the only column I read, comes fourth. | **Fixed** | It is second, after the time |
| 56 | Refused tests are red, as if something went wrong. | **Fixed** | Neutral. Red is for real refusals |
| 57 | The right side is empty until I click. | **Fixed** | It opens with the newest event |
| 58 | On a phone the description is off the screen. | **Fixed** | Each event is a small card |
| 59 | On a phone I click an event and its details are fifty rows away. | **Fixed** | The page goes to them |
| 60 | *Compare with one* sticks out of its box on a phone. | **Fixed** | The buttons wrap |
| 61 | The event number is too small to tap. | **Fixed** | Taller, and underlined when pointed at |
| 62 | The search box explains five things and cuts the last one off. | **Fixed** | *Search events* |
| 63 | A 128-digit signature sits in the middle of the report. | **Fixed** | Folded away under *Signature and what it proves* |
| 64 | The report lists 21 rows with four identical columns. | **Fixed** | Seven lines |
| 65 | *1 record(s)*. | **Fixed** | *1 record*, here and in the rest of the log |
| 66 | Times are in UTC, and I am not. | Kept | Evidence from several places needs one clock, and it is labelled |
| 67 | I want charts. | Kept | Six figures and a list answer the questions people have here |
| 68 | Export to PDF. | Open | Reports are exported as JSON, because that is what can be verified |

## Agents and incidents

| # | Complaint | Outcome | What we did, or why not |
|---|---|---|---|
| 69 | On a phone the legend lies on top of the agents. | **Fixed** | It is below them |
| 70 | On a phone I see two and a half agents. | **Fixed** | All seven |
| 71 | I tap an agent and its record is below the screen. | **Fixed** | The page goes to it |
| 72 | Filters wrap untidily on a phone. | **Fixed** | Full width, two in a row |
| 73 | *Edge scopes* does nothing on a phone, where there are no edges. | **Fixed** | Hidden there |
| 74 | The incident list needs sideways scrolling. | **Fixed** | A phone shows the incident, its agent and its state |
| 75 | *Open for 29s* on something that is closed. | **Fixed** | *Detected to proven*, with *so far* while it is open |
| 76 | *Classification* is a word for forms. | **Fixed** | *What it did* |
| 77 | The incident number does not look like a link. | **Fixed** | Underlined |
| 78 | The incident page lists stages that were not reached. | Kept | An empty stage is information |
| 79 | Too many identifiers. | Kept | Names come first. Identifiers stay because the signed report uses them |

## Missions, policies and settings

| # | Complaint | Outcome | What we did, or why not |
|---|---|---|---|
| 80 | Missions is one form beside a large nothing. | **Fixed** | The empty side explains in three steps what will happen |
| 81 | Control names are broken in the middle: *AGENT_REGISTERE D*. | **Fixed** | Whole, below a sentence that says what each one does |
| 82 | Settings is one endless column beside a hole. | **Fixed** | Two even columns, then the controls in three |
| 83 | *Implemented mechanisms*, *Simulated components*. | **Fixed** | *What is real*, *What is simulated* |
| 84 | *A3 Database ...*: the test form cuts off names. | **Fixed** | One field a line |
| 85 | The copy icons are 15 pixels wide. | **Fixed** | 32 pixels to hit |
| 86 | Small print runs across the whole panel. | **Fixed** | Kept to a readable width |
| 87 | *Save policy* is pale. | Kept | There is nothing to save until something changes |
| 88 | Policies has thirteen dropdowns. | Kept | Allow, deny and unset must be visible together to be checked |
| 89 | *CHAINWARD_STEP_DELAY_MS* on a settings page? | Kept | It admits that containment is slowed down so people can follow it |
| 90 | Deleting the workspace should be red. | Kept | The button that really deletes is red, and it needs the name typed in |

## For everyone

| # | Complaint | Outcome | What we did, or why not |
|---|---|---|---|
| 91 | I asked my computer for less motion, and the rings flicker. | **Fixed** | Repeating animations now stop. Before, they restarted every millisecond |
| 92 | Foldable lines are thin targets. | **Fixed** | At least 28 pixels |
| 93 | Icons in autopilot say nothing to a screen reader. | **Fixed** | *Done* or *Did not finish* |
| 94 | Is the text dark enough? | Kept | Checked by script on every page and size: no small text below 4.5 to 1 |
| 95 | Does anything stick out sideways? | Kept | Checked by script at three widths: no page does |
| 96 | The text is a little small. | Kept | 14.5 pixels, which fits a working tool. Browser zoom works |
| 97 | *React Flow* in the corner of the map. | Kept | Credit to the library that draws it |
| 98 | English only. | Open | Yes |
| 99 | Nobody has watched a real person use this. | Open | True, and it matters more than this whole list |
| 100 | One hundred imagined critics are not one real one. | Open | True |
