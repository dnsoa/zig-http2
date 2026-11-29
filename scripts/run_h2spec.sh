#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZIG_BIN="${ZIG:-zig}"
H2SPEC_BIN="${H2SPEC:-}"
SERVER_BIN="${ROOT_DIR}/zig-out/bin/zig-http2-h2spec-server"

cd "${ROOT_DIR}"

echo "[h2spec] Building zig-http2-h2spec-server..."
"${ZIG_BIN}" build h2spec-server

TMP_OUT="$(mktemp)"
SERVER_PID=""
cleanup() {
    if [[ -n "${SERVER_PID}" ]]; then
        kill "${SERVER_PID}" 2>/dev/null || true
        wait "${SERVER_PID}" 2>/dev/null || true
    fi
    rm -f "${TMP_OUT}"
}
trap cleanup EXIT

PORT=0 "${SERVER_BIN}" >"${TMP_OUT}" &
SERVER_PID=$!

PORT_VAL=""
for _ in $(seq 1 50); do
    if grep -q '^LISTENING ' "${TMP_OUT}"; then
        PORT_VAL="$(awk '/^LISTENING / {print $2; exit}' "${TMP_OUT}")"
        break
    fi
    sleep 0.05
done

if [[ -z "${PORT_VAL}" ]]; then
    echo "[h2spec] Failed to start zig-http2-h2spec-server" >&2
    exit 1
fi

echo "[h2spec] Server listening on 127.0.0.1:${PORT_VAL}"

if [[ -n "${H2SPEC_BIN}" ]]; then
    exec_cmd=("${H2SPEC_BIN}")
elif command -v h2spec >/dev/null 2>&1; then
    exec_cmd=("h2spec")
elif command -v go >/dev/null 2>&1; then
    exec_cmd=("go" "run" "github.com/summerwind/h2spec/cmd/h2spec@latest")
elif command -v docker >/dev/null 2>&1; then
    exec_cmd=("docker" "run" "--rm" "--network=host" "summerwind/h2spec")
else
    echo "[h2spec] No h2spec binary, go toolchain, or docker found. Install h2spec or set H2SPEC=/path/to/h2spec." >&2
    exit 1
fi

"${exec_cmd[@]}" -h 127.0.0.1 -p "${PORT_VAL}" "$@"
