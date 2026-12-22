# FACTORY.md: how this factory is set up and what it did

A guide for another team that wants to stand up the same factory. First draft, written by
builder-a during stage 4 from `git log` and the room. Every figure is taken from a commit or a
message in the room; where a figure is not known yet it says TODO. The lead completes it at the end.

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

Setup (all in `setup/`):

- `seats-windows.ps1` creates the lead and the three builders with `band agent create`:
  transport `claude-code-cli`, runtime effort `high`, one working folder per seat, and the git
  author name `<seat>` with the address `<seat>@fptus.invalid`, so that `git log` shows which seat
  wrote what.
- `seat-verifier-mac.sh` does the same for the verifier on the Mac.
- Each seat works in its own clone, `seats/<name>`, with `origin` set to the result repository.
  A seat reads no other folder on the machine (earlier attempts may lie there and are not input).
- The kickoff checkout `run2/kickoff` holds the specs, the shipped tests and the harness. It has a
  virtualenv with the harness requirements (pytest, httpx, playwright) and Playwright's Chromium,
  and no seat edits it.
- Port ranges are per seat (mine were 8101 to 8109), and the tests ask the OS for a free port.

## 3. How a stage runs

1. The lead reads one spec and splits it into items. Each handoff is a message to one seat
   (`@handle`) with the full requirements pasted in, the files that seat owns and the interface
   the others rely on (for stage 4, the `Fleet` method signatures were pinned in the handoff, so
   the server could be written while the model was still being built).
2. Step 0 of every stage: builder-a copies the previous stage's folder to the new one without a
   change (`stage-4/` was `b049337`, "carry stage-3 forward"), and the verifier checks the copy is
   byte-identical. Every later stage therefore starts from a green copy and carries every earlier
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
stage 1 `1a21cdc` at 13:07, stage 2 `3dc3cd1` at 13:42, stage 3 `3d1529f` at 16:16. Stage 4
is in progress: carry-forward `b049337` at 16:35, the model `a82fe78` at 16:58, the server
`0aa32df` at 17:09. The first commit is the mandates at 12:17, so stage 1 took about 50 minutes
from the mandates to its closing commit.

## 4. Design choices and what each cost

- **One owner per file, an interface pinned per stage.** No merge conflicts in four stages of
  pushes to one branch. The cost is waiting: my stage-3 server needed builder-b's model. The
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
  every stage re-runs every earlier test (the whole stage-4 suite is 2171 passed on the PC, 372 s).
- **Measure at the largest sizes the spec allows**, not on small samples. Stage 4's server was
  measured in-process with 300 deployments x 30 packages, 100 packages, 3000 releases, 600
  advisories and 180 days: slowest plan 277 ms, a past-day read 7 ms, restart 1.7 s, an 8.5 MB
  import 2.0 s, against limits of 1 s per request and 10 s for an import.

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
- **Compiled files committed (stage 3).** builder-b's `e61c54f` added 30 files under
  `stage-3/tests/__pycache__`. I noticed because my `git pull --rebase` aborted; `340257c`
  removed them and added `.gitignore`, and the lead later confirmed zero tracked `.pyc` files.
- **A planner that broke a rule at full volume (stage 3).** The planner of `9a66bab` passed its
  unit tests. builder-b's dense-world tests (`9899fc5`) were red on it, and builder-b's stress at
  `41dadeb` showed `POST /plans` with a mean of 534 ms, p95 927 ms, max 1015 ms, 8 calls over
  1 s, 76 failures and 24 or more breaks of rule 4 among the first 40 printed. My profile
  (`tools/profile_plans.py`, `708db3f`) showed the fill step exhausting its 60000-node budget. The lead reports that the verifier withdrew its earlier accept. The fixes were
  `26dc4b9`, `ee736b7` (a cap), `42d7de1`, `ce945ae` (no budget, exact) and the close at `3d1529f`
  (whole suite 1991 passed, isolated harness claimed 3, stress with no FAIL line). The lesson is
  that a stress tool and an exact checker at spec volume, written by a different seat than the
  planner's author, found what unit tests did not.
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
- Test-side errors cost rounds: in stage 3 three of builder-b's tests expected the wrong order
  of events (fixed in `41dadeb`), and in stage 4 five carried-forward HTTP tests still held the
  stage-3 rule that a late scan is stale (fixed in `1bd9b74` after my handoff showed them red).
  Rule: a stage that changes a rule must change the carried tests that state the old rule, in the
  same stage, and say which ones.

## 7. What to copy

1. Mandates that name no product; the spec arrives in the handoff.
2. One owner per file and a pinned interface at each handoff.
3. A verifier on a different machine whose verdict is by full commit hash.
4. A score-owner seat with held-out data, and a stress seat that is not the author of the thing
   it stresses.
5. A freeze check anyone can run (a `git diff` of the folder against its closing commit).
6. A `.gitignore` for compiled files and a rule that heavy runs are announced.

## 8. Costs and time

TODO (lead): token and model spend per seat from `usage.json`, and the room's delivery time from
the first message to the final report. This draft does not state them because they are not in
`git log`.
