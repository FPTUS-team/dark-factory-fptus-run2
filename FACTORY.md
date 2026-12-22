# FACTORY.md: how this factory is set up and what it did

A guide for another team that wants to stand up the same factory. Final draft (corrected after builder-b's
review of `0614fb2`, completed after stage 4 closed), written by builder-a during stage 4 from `git log` and the room. Every figure is taken from a commit or a
message in the room; where a figure is not known yet it says so. All four stages are closed. The team (people, not seats) added
section 9 and the exact dispatch-to-report time in section 8 after the final report.

## 1. The factory in one paragraph

Five Claude Code seats work in one Band room and one Git repository (`main`, no branches). One
seat leads: it reads the spec of a stage, cuts it into items by file ownership, and hands each
item to a seat with the spec pasted in. Three seats build. One seat verifies on a second machine
and accepts or rejects each commit hash. When the verifier's closing check over the stage passes,
the stage folder is frozen and the next stage starts as a copy of it. Nothing in the seat
mandates names the product (the `mandates/*.md` files never mention exposures); the product comes
from the spec the lead pastes into each handoff, so the same seats can build another service.

## 2. Seats, models and machines

| Seat | Harness | Model | Effort | Machine | Owns |
|---|---|---|---|---|---|
| lead | Claude Code | `claude-opus-5-5` | high | Windows PC | reads the spec, splits items, pastes the spec into each handoff, keeps the board, closes stages, writes the reports |
| builder-a | Claude Code | `claude-sonnet-5-5` | high | Windows PC | the service: `app/server.py`, `validate.py`, `journal.py`, `errors.py`, the dashboard, Dockerfile, `RUN.md`, server and dashboard tests, the root `README.md` |
| builder-b | Claude Code | `claude-sonnet-5-5` | high | Windows PC | the domain model (`model.py`, `versions.py`), model and HTTP tests, `tools/stress.py` |
| builder-c | Claude Code | `claude-sonnet-5-5` | high | Windows PC | the planner (`planner.py`), the score tool `tools/measure.py`, planner tests |
| verifier | Claude Code | `claude-opus-5-5` | high | Mac | nothing in the repo: it runs checks and posts ACCEPT or REJECT with evidence |

The split is by file, so two seats never edit the same file. The table is the split of stage 4;
`tools/profile_plans.py` was written by builder-a in stage 3 (`708db3f`) and belongs to builder-c
from stage 4.

### Standing it up

What a team needs before it starts, and the steps. Everything else is in `setup/` and `mandates/`.

1. **Prerequisites.** On every machine: Band Desktop with Claude Code signed in. On the PC and the
   Mac: Docker running (the Mac script checks it with `docker info`). A person runs the setup
   scripts in an ordinary terminal, because Band lets only a person add seats (both scripts say
   so). A person also creates the Band room and adds the five seats to it; nothing in the repo does.
2. **A result repository** that holds `mandates/`, `setup/` and the stage folders, with `main`
   as the only branch. In this run it was `https://github.com/FPTUS-team/dark-factory-fptus-run2.git`.
3. **The kickoff checkout** (specs, shipped tests, harness, simulators) is a clone of
   `https://github.com/band-ai/starfield-buildathon-2026.git` at `<root>/kickoff`. The specs are
   `kickoff/challenges/exposure/spec/stage-N.md`, and the lead reads them from there. Make a
   virtualenv in it and run `pip install -r harness/requirements.txt` (pytest, httpx, playwright)
   and `python -m playwright install chromium`. `seat-verifier-mac.sh` does this on the Mac with
   Python 3.13 or 3.12. `seats-windows.ps1` does not: on the PC it was done by hand with a
   Python 3.11 venv at `kickoff/.venv`, so a new team repeats those three commands there.
4. **Seats on the PC.** Clone the result repository directly under `<root>` (for example
   `run2/<repo>`) and run `setup/seats-windows.ps1` from that clone. The script takes
   `$Root = Split-Path (Split-Path $PSScriptRoot)`, so a clone placed anywhere else, for example
   inside a seat clone, nests `seats\seats`; pass `-Root` to override. `$repo` is the origin of
   the clone you run it from. For each of lead, builder-a, builder-b and builder-c it clones the
   repository to `<root>\seats\<seat>`, sets git `user.name` to the seat and `user.email` to
   `<seat>@fptus.invalid`, and runs `band agent create` with transport `claude-code-cli`, spawn
   command `claude`, the model above, `--runtime-effort high`, the same git author, and
   `mandates/<seat>.md` as the instructions.
5. **The verifier on the Mac.** Edit `repo` and `root` at the top of `setup/seat-verifier-mac.sh`
   (they are hard-coded to this run's repository and to `$HOME/band-work/run2`), then run it. It
   clones the repository and the kickoff checkout, builds the venv, installs Chromium, creates the
   seat with `claude-opus-5-5`, effort high, and `mandates/verifier.md`.
6. **Ports.** The mandates only say "use your own ports". The ranges were assigned in the lead's
   handoffs: builder-a used 8101 to 8109 and builder-b 8201 to 8209. A new team must give each
   seat its own range. The tests take a free port from the OS instead.
7. **The harness commands** for the PC and the Mac (the isolated mode is the verifier's closing
   check) are in `README.md`, section "Run a stage's tests and the harness check".
8. **Start.** The run starts from one human message to the lead, quoted here because no mandate
   contains it: "This message is the only human input. Do not ask me anything or wait for me. If
   something cannot be finished, record the blocker with its evidence as the stage's outcome and
   go on. Post a report when each stage ends, start the next stage at once, and post a final
   report after stage 4."
9. **Working rules** (from the mandates): each seat works in its own clone and reads no other
   folder on the machine (earlier attempts may lie there and are not input); no seat edits the
   kickoff checkout; the tests ask the OS for a free port.
10. **After the run** `room.json` and `usage.json` are added to the repository (see section 8).

## 3. How a stage runs

1. The lead reads one spec and splits it into items. Each handoff is a message to one seat
   (`@handle`) with the full requirements pasted in, the files that seat owns and the interface
   the others rely on (for stage 4, the `Fleet` method signatures were pinned in the handoff, so
   the server could be written while the model was still being built).
2. Step 0 of every stage: builder-a copies the tracked files of the previous stage's folder to the new
   one (`stage-4/` was `b049337`, "carry stage-3 forward"), and the verifier checks the copy
   against the frozen folder. It is a copy of the tracked files, line endings aside: the
   stage-2 step-0 message (`089e6f0`) says two files differ from stage 1 in line endings, and
   `__pycache__` and `.pytest_cache` are left out. Every later stage therefore starts from a green copy and carries every earlier
   test forward.
3. Builders work in their own clones, commit under their own name, `git pull --rebase` and push to
   `main`. A handoff message to the verifier and the lead names the full hash, what changed, the
   commands run with their results and what is still missing.
4. The verifier accepts or rejects that hash. It runs the harness in isolated mode, a few hundred
   HTTP checks, the kill-and-restart check, imports of older exports and the dashboard in a real
   browser. A rejected item comes back to its owner with the evidence.
5. When all items are accepted the lead asks for a closing check over every stage, and the stage
   folder is frozen: nobody changes `stage-N/` again (the verdicts diff each frozen folder against
   its closing commit).

Stages closed and their commits (author times from each machine's own clock, 12-22):
stage 1 `1a21cdc` at 13:07, stage 2 `3dc3cd1` at 13:42, stage 3 `3d1529f` at 16:16. Stage 4 was
closed and frozen at `f5e46bf` at 18:53 (carry-forward `b049337` at 16:35, the model `a82fe78` at
16:58, the server `0aa32df` at 17:09). The first commit is the mandates at 12:17, so stage 1 took
about 50 minutes from the mandates to its closing commit. Section 8 gives the time per stage.

## 4. Design choices and what each cost

- **One owner per file, an interface pinned per stage.** No merge conflicts in three closed
  stages of pushes to one branch; the two ownership slips were `e77f2b6` (frozen files edited, see
  section 5) and the committed `.pyc` files (`e61c54f`). The cost is waiting: my stage-3 server needed builder-b's model. The
  carry-forward is `2cde337` at 13:52 and the model `5431080` at 14:11, so the server was written
  against the pinned signatures and could only be run end to end 19 minutes later. In stage 4 the
  same wait was `b049337` at 16:35, the model `a82fe78` at 16:58 and my server `0aa32df` at 17:09.
- **One builder owns the score.** builder-c owns the planner and `tools/measure.py`, which plays
  tuning and held-out quarters against both policies, so a change is kept only when it beats the
  previous best on quarters it was not tuned on. The cost is that one seat is a bottleneck at the
  end of a stage: the stage-3 planner went through six commits (`26dc4b9` to `3d1529f`) after the
  first handoff.
- **One heavy command at a time on the shared PC, announced in the room.** Four seats share one
  machine with two vCPUs' worth of service limits to respect; announcing a heavy run (harness,
  docker, stress, whole-suite) before and after it keeps timings honest. The cost is queueing and
  messages: at one point builder-b announced a heavy run just before the lead's hold arrived.
- **The verifier is on another machine, with an isolated harness mode.** It does not share the
  PC's ports, clock, venv or leftover files, so "works on my machine" is caught. The cost is
  latency: it reports after the builders, and a push can be revised before its verdict arrives.
- **Frozen stage folders.** Each stage is a complete buildable service (build file, run
  instructions, source, tests). A later stage copies it and may only add. The cost is repetition:
  every stage re-runs every earlier test (the whole stage-4 suite at `f7fa094` is 2203 passed, 12 skipped, 0 failed, about 396 s on the PC
  on builder-b's clean clone, and passed on the verifier's Mac, board #16 and #18).
- **Measure at the largest sizes the spec allows**, not on small samples, and say where each
  figure comes from. In-process (my run on `0aa32df`: 300 deployments x 30 packages, 100
  packages, 3000 releases, 600 advisories, 180 days): slowest plan 277 ms, a past-day read 7 ms,
  restart 1.7 s, an 8.5 MB import 2.0 s. Against the real server (`python -m app`), builder-b's
  stress at `8b217b1`, seed 1, 180 days: plans mean 330 ms, p95 582 ms, max 836 ms, restart after
  a kill 6.0 s, import 7.0 s, no wrong answer; its one FAIL was builder-b's own 100 ms target on
  an `as_of` read (180 ms, a garbage-collection pause after a plan, handed to builder-c as C4).
  The verifier's run at `f7fa094` (board #18, seed 3): plans max 221 ms, `as_of` max 28.5 ms,
  restart 2.1 s. The spec limits are 1 s per request and 10 s for a reset or import, so the real
  server's restart and import times are the ones to read, not the in-process ones.

## 5. How bad work was caught and recovered (real cases)

- **Import accepted an extra key (stage 1).** The verifier found an import that accepted a
  document with an extra top-level key. I fixed it in `7180dfa` (any top-level field the export
  does not carry is 422) and `f0d8505` (the checksum covers version and day; an import carries
  exactly the fields an export writes, at every level). The first import code is `28b0f28`
  and its edge-case tests `22327d0`. builder-b added a test for it in `5cac363`.
- **Frozen folder changed (stage 2).** builder-b's `e77f2b6` changed four files under frozen
  `stage-2/` (free ports in the HTTP tests). I reported it, the verifier rejected it, and
  `49a0d16` restored the files one minute later (13:56 and 13:57). The same fix went into stage 3
  as `b2c3bef`. The proof that the freeze holds is `git diff 3dc3cd1 origin/main -- stage-1 stage-2`
  printing nothing.
- **Compiled files committed (stage 3).** builder-b's `e61c54f` (14:13) added 30
  `stage-3/tests/__pycache__/*.pyc` files. My `git pull --rebase` aborted on them (reported in
  the room by builder-a). `340257c` (14:24) removed the 30 files and added `stage-3/.gitignore`;
  `stage-4/.gitignore` and the `tools/` ones exist too, but stage 1 and stage 2 have none, so their
  `__pycache__` folders show as untracked in every clone. The check that no `.pyc` is tracked
  printed 0 at `41dadeb` (builder-b's report) and is listed in the verifier's ACCEPT at `41dadeb`.
- **A planner that broke a rule at full volume (stage 3).** The planner was builder-c's
  `0776872` (14:12); `9a66bab` (14:18) is only builder-c's tests of it. It passed its unit
  tests. builder-b's dense-world tests (`9899fc5`, whose subject says "red on the planner of
  9a66bab") were red on it. builder-b's stress, run on main at `41dadeb` (a tests-only commit,
  14:36; report at 14:39), showed `POST /plans` with a mean of 534 ms, p95 927 ms, max 1015 ms,
  8 calls over 1 s, 76 failures and 24 or more breaks of rule 4 among the first 40 printed. The
  first 1.01 s plan times might have overlapped a harness run, so builder-b ran it again on a
  quiet PC and got the same numbers; those are the evidence. My profile (`tools/profile_plans.py`,
  `708db3f`) showed the fill step exhausting its 60000-node budget. The fixes were `26dc4b9`,
  `ee736b7` (a cap), `42d7de1`, `ce945ae` (no budget, exact) and the close at `3d1529f` (whole
  suite 1991 passed, the verifier's isolated harness claimed stage 3, stress with no FAIL line).
  The verifier had accepted the planner at unit level (C3, the handoff hash `9a66bab`; the planner
  code is in `0776872`) and withdrew that in its "ACCEPT B3 at 41dadeb" message: "My earlier
  'ACCEPT C3 at unit level' does not stand. The world_3 quarters were too small to catch it, and
  C3 stays rejected until stress --days 60 shows 0 FAIL lines." That ACCEPT of B3 came about eight
  minutes after the stress report; the stage close lists the checks at `c26984e`, `41dadeb`, `42d7de1` and `3d1529f`. The lesson is
  that a stress tool and an exact checker at spec volume, written by a different seat than the
  planner's author, found what unit tests did not.
- **A handoff hash that does not exist (stage 4).** builder-b's first B4 handoff gave
  `f7fa094f3f6e3a2c0ab6d8f5f3f6c5d0b1e6a1c9`; `git cat-file` on it reports no such object. The
  real commit is `f7fa094ea93b0a30acbc8a4dd54cbb586d9788f3` (builder-b, 17:39). The lead found it
  with `git log` and posted it, and builder-b then corrected the handoff ("Ignore the hash in my
  previous message, it was wrong"). A verdict is by full hash, so a seat that is handed a hash
  must check that it exists before it reviews or accepts.
- **A garbage-collection tail after every plan (stage 4).** builder-b's stress against the real
  server failed one timing check: an `as_of` read took 180 ms against its own 100 ms target (limit
  1 s). The cause, measured with a `gc.callbacks` log, was the collection of about 600k planner
  objects, 200 to 300 ms, paid by the next request of any kind. builder-c found the source: the
  recursive inner `search` of the planner named itself, so every plan left a cycle of memos (a
  plan at day 170 left 643,582 unreachable objects, collected by the next request in about
  137 ms). The lead ruled out changing the server's collector late in the stage ("a gain no check
  needs", a risk to every request) and asked for the cause to be removed. `a29ea46` clears the
  closure so a plan leaves no cyclic garbage; on builder-c's stress on the PC plans went from
  mean 324 / p95 537 / max 681 ms to 235 / 419 / 503 ms. The test is
  `test_planner_garbage.py` (`f5e46bf`); five of its seven cases fail on `82a1bbc`.
- **Duplicate board tasks.** After a board retry the lead's tasks #19 to #23 duplicated #15 to
  #18 and were marked "DUPLICATE, ignore". Nobody took them, and the real tasks were closed by
  their owners.

## 6. What failed or cost time

- Messages cross. `e77f2b6` was pushed at 13:56 and reverted at 13:57, before the verifier's
  reject arrived; later the reject was answered with the diff showing it was already fixed.
- Stale and duplicate task messages arrived late, so a seat has to check the board and `git log`
  before acting on a handoff.
- A heavy run announced just before a hold from the lead; the hold said to post "done" to the
  other builders as well as to the lead, which is now the rule.
- A pull aborted because another seat had committed generated files; the fix was a `.gitignore`
  (`340257c`). Put it in the repository before the first stage.
- Test-side errors cost rounds: in stage 3 three of builder-b's tests were wrong (history day
  order, the day of the `stale_time` case, and the arithmetic of the closing-set slots; all
  fixed in `41dadeb`), and in stage 4 my whole-suite run on `0aa32df` (a tree from before
  `1bd9b74`) showed five carried-forward HTTP tests red. Two (`test_stale_time_basics`,
  `test_stale_time_beats_state_errors`) still held the stage-3 rule that a late scan is stale;
  three were export and import tests that did not expect the new null fields (`amended_day`,
  `withdrawn_day`, `accepted_until`). builder-b fixed all five in `1bd9b74`.
  Rule: a stage that changes a rule must change the carried tests that state the old rule, in the
  same stage, and say which ones.

## 7. What to copy

1. Mandates that name no product; the spec arrives in the handoff.
2. One owner per file and a pinned interface at each handoff.
3. A verifier on a different machine whose verdict is by full commit hash.
4. A score-owner seat with held-out data, and a stress seat that is not the author of the thing
   it stresses.
5. A freeze check anyone can run (a `git diff` of the folder against its closing commit).
6. A `.gitignore` for compiled files in every stage folder from the first stage, and a rule that
   heavy runs are announced.

## 8. Costs and time

Figures from the lead's message and `usage.json` (root, `d0bf783`), 10 sessions of the five seats.

**Tokens per model** (the price is `harness.usage.review` over `usage.json`):

| Model | Seats | Sessions | Input | Cache write | Cache read | Output | Cost |
|---|---|---|---|---|---|---|---|
| `claude-sonnet-5-5` | builder-a, builder-b, builder-c (PC) | 6 | 2,956 | 3,859,302 | 271,573,895 | 1,461,063 | $51.42 |
| `claude-opus-5-5` | lead (PC, 2 sessions, output 186,223) and verifier (Mac, 2 sessions, output 279,077) | 4 | 1,850 | 1,613,253 | 145,359,414 | 465,300 | $46.45 |

Total $97.87 at the harness's price table. Cache reads dominate: each seat re-reads a long
context on every turn, which is why four stages of five seats show hundreds of millions of cached
tokens and about 1.9 million output tokens.

**How the figures were gathered, which matters to another team.** On Windows,
`python -m harness usage <workspace>` counted 0 sessions: the harness matches `<workspace>/` with a
forward slash, but Windows logs hold backslash paths. The PC figures therefore come from the
harness's own Claude log reader (`usage._claude` and `usage._add`) applied to every session whose
working folder is one of the four PC seat folders. The Mac figures come from
`harness usage ~/band-work/run2`, which counted 2 verifier sessions. The two were merged into one
`usage.json` of the harness's shape. Check the session count before trusting a zero.

**Time.** Seat activity ran from 05:30 UTC (12:30 local) to 12:18 UTC (19:18 local), about
6 h 48 min of wall-clock time for all four stages. Freeze commits, local time: stage 1 `1a21cdc` at
13:07, stage 2 `3dc3cd1` at 13:42, stage 3 `3d1529f` at 16:16, stage 4 `f5e46bf` at 18:53, with
the closing verdict about 19:16. The stages therefore took about 0 h 37, 0 h 35, 2 h 34 and
2 h 37. The time of stages 3 and 4 went mostly into the planner at full volume: the rule-4 budget,
plan speed and the garbage-collection tail (section 5).

From the one human message (05:34:40 UTC) to the lead's final report (12:20:09 UTC) the run took
6 h 45 min; `room.json` holds that one human message and 231 messages from the seats. The activity above starts a few minutes earlier because each seat was tested before the
dispatch.

## 9. The practice run, and what people did

Added by the team after the final report.

**This is our second full run.** On 19 December the same team ran the same track with another
factory, and that repository was our first submission. We count it as practice. Nothing of it was
given to these seats: the room, the repository and the seats' memory started empty, and the mandates
tell a seat to read no folder but its own clone. What we changed because of it:

| Practice run, 19 December | This run, 22 December |
|---|---|
| Mixed models; the three builders shared a second provider's quota that we could not see | One model family on one quota that we could watch |
| All three builders ran out at the stage 4 handoff, and the run stood still for 2 h 30 min | No stop for quota |
| A second human message was needed to wake it | One human message, the dispatch |

**What people did during this run.** We sent the dispatch and then only watched. Outside the room we
asked our other projects on the same quota and on the same PC to work lightly while the seats ran,
and we ran one extra comparison of the closed stages on a clone of our own. A team that copies this
factory should plan for that quota: all five seats draw on one subscription.
