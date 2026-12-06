#!/usr/bin/env bash
# Runs every test suite from a fresh clone: the gateway, the agent and the dashboard (with its type check).
#
#   bash scripts/test-all.sh
#
# Needs Java 25 or newer, Python 3.14 and Node 24 or newer. No Docker and no database: the gateway
# tests start their own throwaway PostgreSQL. The first run downloads the packages (a few minutes).
# Works on Linux and macOS, and in Git Bash on Windows.

set -u
cd "$(dirname "$0")/.." || exit 1

# PostgreSQL refuses to run as root, so the gateway tests (which start one) cannot either.
if [ "$(id -u)" = 0 ]; then
    echo "Run this as an ordinary user, not root: the gateway tests start PostgreSQL, which refuses to run as root." >&2
    exit 1
fi

# --- What is installed? Report everything missing at once. ------------------------------------
missing=()

java_major=$(java -version 2>&1 | sed -n -E '1s/.*version "([0-9]+).*/\1/p')
if [ -z "$java_major" ] || [ "$java_major" -lt 25 ]; then
    missing+=("Java 25 or newer (found: ${java_major:-none})")
fi

python=""
for candidate in python3.14 python3 python; do
    if "$candidate" -c 'import sys; sys.exit(sys.version_info[:2] != (3, 14))' >/dev/null 2>&1; then
        python=$candidate
        break
    fi
done
[ -n "$python" ] || missing+=("Python 3.14 (as python3.14, python3 or python)")

node_major=$(node --version 2>/dev/null | sed -n -E 's/^v([0-9]+).*/\1/p')
if [ -z "$node_major" ] || [ "$node_major" -lt 24 ]; then
    missing+=("Node 24 or newer (found: ${node_major:-none})")
fi

if [ ${#missing[@]} -gt 0 ]; then
    echo "Missing:" >&2
    printf '  - %s\n' "${missing[@]}" >&2
    exit 1
fi

# --- Run each suite, keep going after a failure, and summarise at the end. --------------------
results=()
failed=0

run() {
    local name=$1
    shift
    printf '\n=== %s\n' "$name"
    if "$@"; then
        results+=("passed  $name")
    else
        results+=("FAILED  $name")
        failed=1
    fi
}

gateway() {
    (cd gateway && ./mvnw --batch-mode --no-transfer-progress test)
}

agent() {
    (
        cd agent || exit 1
        [ -d .venv ] || "$python" -m venv .venv || exit 1
        # The virtual environment keeps its Python in bin/ on Linux and macOS, Scripts/ on Windows.
        venv_python=.venv/bin/python
        [ -x "$venv_python" ] || venv_python=.venv/Scripts/python.exe
        # Install the pinned packages unless an earlier run already did.
        if ! "$venv_python" -c 'import pytest' >/dev/null 2>&1; then
            "$venv_python" -m pip install --disable-pip-version-check --no-input --require-hashes \
                -r requirements-dev.txt || exit 1
        fi
        "$venv_python" -m pytest
    )
}

dashboard() {
    (
        cd dashboard || exit 1
        [ -d node_modules ] || npm ci || exit 1
        npm test
    )
}

typecheck() {
    (cd dashboard && npm run typecheck)
}

run "Gateway tests" gateway
run "Agent tests" agent
run "Dashboard tests" dashboard
run "Dashboard type check" typecheck

printf '\n=== Summary\n'
printf '  %s\n' "${results[@]}"
exit $failed
