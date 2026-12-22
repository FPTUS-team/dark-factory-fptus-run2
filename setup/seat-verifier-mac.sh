#!/bin/bash
# Creates the verifier on a Mac with Band Desktop, Claude Code and Docker. Run it yourself in
# Terminal: Band lets only a person add seats.
set -e
repo=https://github.com/FPTUS-team/dark-factory-fptus-run2.git
kick=https://github.com/band-ai/starfield-buildathon-2026.git
root="$HOME/band-work/run2"; clone="$root/seats/verifier"
mkdir -p "$root/seats"
[ -d "$clone" ] || git clone -q "$repo" "$clone"
git -C "$clone" pull -q --ff-only
git -C "$clone" config user.name verifier
git -C "$clone" config user.email verifier@fptus.invalid
[ -d "$root/kickoff" ] || git clone -q "$kick" "$root/kickoff"
cd "$root/kickoff"
py=$(command -v python3.13 || command -v python3.12)
[ -d .venv ] || "$py" -m venv .venv
.venv/bin/python -m pip install -q -r harness/requirements.txt
.venv/bin/python -m playwright install chromium
band=$(command -v band || find "$HOME/.local/bin" "$HOME/.jam" /Applications -name band -type f -perm +111 2>/dev/null | head -1)
"$band" agent create --name verifier --handle verifier --cwd "$clone" \
  --transport claude-code-cli --spawn-command claude \
  --runtime-model claude-opus-5-5 --runtime-effort high \
  --git-author-name verifier --git-author-email verifier@fptus.invalid \
  --instructions-file "$clone/mandates/verifier.md"
"$band" list
docker info --format 'Docker {{.ServerVersion}} ready' || echo "Open Docker Desktop on this Mac"
echo "kickoff: $root/kickoff"
