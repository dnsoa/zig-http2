#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZIG_BIN="${ZIG:-zig}"
SOAK_ROUNDS="${SOAK_ROUNDS:-100}"

cd "${ROOT_DIR}"

echo "[release-gate] 1/5: zig fmt --check src/ build.zig"
"${ZIG_BIN}" fmt --check src/ build.zig

echo "[release-gate] 2/5: zig build verify (Debug)"
"${ZIG_BIN}" build verify

echo "[release-gate] 3/5: zig build verify (ReleaseSafe)"
"${ZIG_BIN}" build verify -Doptimize=ReleaseSafe

echo "[release-gate] 4/5: zig build soak -Doptimize=ReleaseSafe -Dsoak-rounds=${SOAK_ROUNDS}"
"${ZIG_BIN}" build soak -Doptimize=ReleaseSafe -Dsoak-rounds="${SOAK_ROUNDS}"

echo "[release-gate] 5/5: ./scripts/run_h2spec.sh"
H2SPEC_XML="$(mktemp)"
trap 'rm -f "${H2SPEC_XML}"' EXIT

h2spec_rc=0
ZIG="${ZIG_BIN}" ./scripts/run_h2spec.sh -j "${H2SPEC_XML}" || h2spec_rc=$?

if [[ ! -s "${H2SPEC_XML}" ]]; then
    echo "[release-gate] h2spec did not produce a JUnit report (exit ${h2spec_rc})." >&2
    exit 1
fi

# Validate the JUnit XML: allow ONLY the 3 documented RFC 9113 / repo-contract
# differences against RFC 7540 h2spec (PR #64):
#   - http2/5.1  "closed: Sends a HEADERS frame" (closed-stream RST_STREAM(STREAM_CLOSED))
#   - http2/5.3.1 "Sends HEADERS frame that depends on itself" (RFC 9113 §5.3.2 / NO_RFC7540_PRIORITIES=1)
#   - http2/5.3.1 "Sends PRIORITY frame that depend on itself" (RFC 9113 §5.3.2 / NO_RFC7540_PRIORITIES=1)
python3 - "${H2SPEC_XML}" <<'PY'
import sys
import xml.etree.ElementTree as ET

ALLOWED = {
    ("http2/5.1", "closed: Sends a HEADERS frame"),
    ("http2/5.3.1", "Sends HEADERS frame that depends on itself"),
    ("http2/5.3.1", "Sends PRIORITY frame that depend on itself"),
}

tree = ET.parse(sys.argv[1])
root = tree.getroot()
total = 0
unexpected = []
allowed_seen = []

for tc in root.findall(".//testcase"):
    total += 1
    bad = tc.find("error") is not None or tc.find("failure") is not None
    if not bad:
        continue
    key = (tc.attrib.get("package", ""), tc.attrib.get("classname", ""))
    if key in ALLOWED:
        allowed_seen.append(key)
    else:
        unexpected.append(key)

if total < 140:
    print(f"[release-gate] Expected full h2spec suite (>=140 tests), got {total}.", file=sys.stderr)
    sys.exit(1)

if unexpected:
    print("[release-gate] Unexpected h2spec failures:", file=sys.stderr)
    for pkg, cls in unexpected:
        print(f"  - {pkg}: {cls}", file=sys.stderr)
    sys.exit(1)

passed = total - len(allowed_seen)
print(f"[release-gate] h2spec verified: {passed}/{total} passed ({len(allowed_seen)} documented RFC 9113 / repo-contract deviations).")
PY

echo "[release-gate] All checks passed."
