# Exposure, stage 4

Build and start the service (Docker only; nothing else to install):

```
docker build -t exposure-stage-4 .
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-4
```

`GET http://localhost:8080/health` answers `200` once it is ready. `PORT` chooses the port
(default 8080). State lives under `/data` inside the container (journal of every completed
response, flushed to disk before it is sent), so it survives a restart or a kill of the
container; mount a volume there, as above, to keep it when the container is removed.

Run without Docker (Python 3.11 or later, standard library only):

```
PORT=8101 DATA_DIR=./data python -m app
```

Tests: `python -m pytest tests -q` (needs `pytest`).
