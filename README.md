# FPTUS Dark Factory, all-Claude run

- Team: FPTUS
- Track: Exposure
- Factory: one lead, three builders and one verifier, in one Band room on two machines

- Video (4 min 35 s, with screen recordings of the Band room): https://youtu.be/rX7MV4upD0M
- Slides: [slides/FPTUS-dark-factory.pdf](slides/FPTUS-dark-factory.pdf)

`mandates/` holds each seat's standing instructions and `setup/` the two scripts that create the
seats. `stage-1/` to `stage-4/` were written by the seats during the submitted run, from one human
message. `room.json` is the full record of the Band room and `usage.json` the token usage.
`FACTORY.md` describes the factory itself: its seats, how a stage runs, what it cost and how it
catches bad work.

## The service

Exposure is a backend (Python 3.11 or later, standard library only, one process, HTTP/1.1) that
tracks which software a fleet of deployments runs, which published advisories each deployment is
exposed to, and which upgrades to make each day with the maintenance slots available. Every stage
folder is a complete, buildable service of its own: `Dockerfile`, `RUN.md`, `requirements.txt`,
`app/`, `tests/`. A later folder carries everything an earlier one did, and a closed stage's
folder is never changed.

Common to every stage:

- Every accepted request is written to a journal (`journal.jsonl` under `DATA_DIR`) and flushed to
  disk before its answer is sent, so a restart or a kill gives the same state and the same stored
  answers for repeated `Idempotency-Key`s. Start-up replays the journal in about half a second at
  full size.
- `GET /_test/export` and `POST /_test/import` move the whole state as one checksummed document.
  An import is checked in full (checksum, records replayed to the same answers) before it replaces
  anything; a document that does not pass answers 422 and changes nothing.
- Settings: `PORT` (default 8080) and `DATA_DIR` (default `/data` in the image).

### Build and run a stage folder

Docker only, from the stage folder (use `stage-1`, `stage-2` or `stage-3` for N):

```
cd stage-N
docker build -t exposure-stage-N .
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-N
```

`GET http://localhost:8080/health` answers 200 once it is ready. Without Docker:

```
cd stage-N
PORT=8101 DATA_DIR=./data python -m app          # PowerShell: $env:PORT=8101; $env:DATA_DIR="./data"; python -m app
```

### Run a stage's tests and the harness check

The unit and HTTP tests of a folder (they start the service on a port the OS picks, drive the
dashboard in Chromium where the stage has one, and need `pytest`, `httpx` and `playwright` with
Chromium, which the kickoff venv has):

```
cd stage-N
python -m pytest tests -q
```

The harness lives in the kickoff checkout (`kickoff/` next to `seats/`), and each run needs an
`--out` folder that does not exist yet. Heavy: one run at a time on a machine, nothing else busy.

PC (Windows, Python 3.11 venv in the kickoff checkout, Docker running):

```
cd D:/03_Development_Projects/band-work/run2/kickoff
PYTHONUTF8=1 .venv/Scripts/python.exe -m harness run --track exposure --repo <clone of this repo> --stage N --out <new folder>
```

Mac (Python 3.12 or later venv, Docker running); the final check of a stage is the isolated one:

```
cd ~/band-work/run2/kickoff
.venv/bin/python -m harness run --track exposure --repo <clone of this repo> --stage N --mode isolated --out <new folder>
```

Read the last lines: `claimed stage: N` is what is wanted. The stage N+1 suite is run as an
overshoot check and is expected to fail. `python -m harness run ... --all` builds every folder.

## Stage 1: fleet, feed, scans, exposures, daily plan (`stage-1/`, closed)

Teams and deployments are loaded with `POST /_test/reset`. The feed publishes releases,
advisories and exploit flags, the scanner reports what a deployment runs, and operations asks for
one patch plan a day. The service answers which advisories each deployment is exposed to
(`GET /exposures`, `GET /summary`, `GET /deployments/{id}`) and plans upgrades into the day's
maintenance slots by the spec's rules: deployments in their windows only, urgency by criticality,
severity, exploitation and the fix-by day, no slot left idle while an exposure could be closed.
Access is by role token (feed, scanner, ops, team); errors are `{"error": {"code", "message"}}`
in the spec's check order; every `POST` carries an `Idempotency-Key`. Accepted by the verifier at
`1a21cdc`. Tests: `stage-1/tests` (321). Harness: `--stage 1` claims stage 1.

## Stage 2: ecosystems, shared slots, dashboard (`stage-2/`, closed)

Packages live in one of four ecosystems (`plain`, `wren`, `heron`, `crane`), each writing and
ordering versions its own way. `POST /yanks` withdraws a release, `POST /freezes` blocks upgrades
of a deployment for a span of days, `GET /exposures?ecosystem=` filters, and the planner lets
deployments that move to the same version share one slot. `GET /dashboard` is a self-contained
operations page (no outside requests): enter the ops token, see the day, open exposures, overdue,
exploited and risk, and the first 50 exposures with an ecosystem filter; it works at phone width
and at desktop width (screenshots in `stage-2/docs/dashboard/`). `/_test/import` also takes
stage-1 exports. Accepted by the verifier at `3dc3cd1`. Tests: `stage-2/tests`. Harness:
`--stage 2` claims stage 2. (`stage-2/RUN.md` still says "stage 1": it is frozen.)

## Stage 3: requirements and history (`stage-3/`, closed)

A release may carry `requires` (up to ten other packages of the same ecosystem, each with a
version range). Exposures name the top-level packages that bring a vulnerable package in
(`via`); the planner keeps requirements satisfied, moves a deployment's packages together in one
set, and still closes what it can. `GET /exposures`, `GET /summary` and `GET /deployments/{id}`
take `as_of=<day>` to read the state as it stood on an earlier day (422 below the history floor or
beyond the latest day). `/_test/import` takes stage-1, stage-2 and stage-3 exports; an older
export sets the history floor to its last day. The dashboard shows `via` beside a package
(`stage-3/docs/dashboard/`). Closed and frozen at `3d1529f` (verifier: whole suite passed, harness isolated claims stage 3, stress run without a failure, quarters 1 to 3 over HTTP). `stage-3/tools/` has `stress.py` (full-volume load test over HTTP),
`measure.py` (quarter loss) and `profile_plans.py` (profile of `POST /plans` on the stress world).
Harness: `--stage 3` claims stage 3 (the stage 4 suite fails, as expected).

## Stage 4: revisions, late scans and accepted risk (`stage-4/`, closed)

The feed can amend an advisory's ranges or severity (`POST /advisories/{id}/amendments`) or
withdraw it (`/withdrawal`); an exploit flag may say since which day (`since`). A scan may arrive
up to 14 days late and rewrites only the days up to the next scan. Exposures are now worked out
by moment, so `GET /exposures` and `GET /summary` accept `known` with `as_of`: day `as_of` as
the service knew it at the end of day `known`. A team (for its own deployments) or operations
accepts the risk of an exposure until a day (`POST /acceptances`): it weighs 0, is not overdue and
shows `accepted_until`. Advisory records carry `amended_day` and `withdrawn_day`. Exports are
version 4; `/_test/import` takes stage-1, stage-2, stage-3 and stage-4 exports (an older export
fixes the history floor at its last day). The dashboard shows "accepted until N" rows, what the
advisories say now (amended, withdrawn, exploited since) and has a "Read an earlier day" panel
(`stage-4/docs/dashboard/`).

Closed and frozen at `f5e46bf` (18:53). The verifier's closing check on the Mac (Docker with 2
CPUs and 3 GiB, one check at a time) passes: the stage-1, stage-2 and stage-3 trees equal those at
`1a21cdc`, `3dc3cd1` and `3d1529f`; 2003 test ids at `b049337` and 2230 now, none removed; pytest
2218 passed, 12 skipped in 87 s; harness `--stage 4 --mode isolated` claims stage 4; 331 HTTP
checks passed; the `world_4` quarters over HTTP (all four profiles, normal and largest) 8 passed,
slowest request 0.126 s; stress at 180 days against the image: plans mean 145 ms, p95 269 ms, max
291 ms, reads max 133 ms; after SIGKILL 12 keyed writes replay identically and the service is
healthy in 0.56 s; replays of stage-1, stage-2 and stage-3 exports (94, 121 and 133) show no
difference and forged documents are 422; on fresh seeds the mean Exposure over 16 quarters is
68.9. The last item of the stage, `a29ea46`, stops a plan leaving cyclic garbage (the next request
used to pay about 137 ms to collect it); its test is `stage-4/tests/test_planner_garbage.py`.
Build, run and test it as above with N = 4 (`docker build -t exposure-stage-4 .` in `stage-4/`;
`PORT=8101 DATA_DIR=./data python -m app`; `python -m pytest tests -q`; `harness run ... --stage 4`,
isolated mode for the final check).
