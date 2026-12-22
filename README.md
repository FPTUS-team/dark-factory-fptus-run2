# FPTUS Dark Factory, all-Claude run

- Team: FPTUS
- Track: Exposure
- Factory: one lead, three builders and one verifier, in one Band room on two machines

`mandates/` holds each seat's standing instructions. `stage-1/` to `stage-4/` are written by
the seats during the submitted run. `FACTORY.md`, `room.json` and `usage.json` are added when
the run ends.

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

## Stage 3: requirements and history (`stage-3/`, in progress)

A release may carry `requires` (up to ten other packages of the same ecosystem, each with a
version range). Exposures name the top-level packages that bring a vulnerable package in
(`via`); the planner keeps requirements satisfied, moves a deployment's packages together in one
set, and still closes what it can. `GET /exposures`, `GET /summary` and `GET /deployments/{id}`
take `as_of=<day>` to read the state as it stood on an earlier day (422 below the history floor or
beyond the latest day). `/_test/import` takes stage-1, stage-2 and stage-3 exports; an older
export sets the history floor to its last day. The dashboard shows `via` beside a package
(`stage-3/docs/dashboard/`). Server, validation, journal and import are accepted by the verifier
at `c26984e`; the planner (`app/planner.py`) and the full-volume speed of `POST /plans` are still
being worked on. `stage-3/tools/` has `stress.py` (full-volume load test over HTTP),
`measure.py` (quarter loss) and `profile_plans.py` (profile of `POST /plans` on the stress world).
Harness: `--stage 3` claims stage 3 (the stage 4 suite fails, as expected).
