#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZIG_BIN="${ZIG:-zig}"
WORKERS="${WORKERS:-4}"
TMP_DIR="$(mktemp -d)"
PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        if [[ -n "${pid}" ]]; then
            kill "${pid}" 2>/dev/null || true
            wait "${pid}" 2>/dev/null || true
        fi
    done
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

cd "${ROOT_DIR}"

if ! command -v h2load >/dev/null 2>&1; then
    echo "error: h2load (from nghttp2) is required" >&2
    exit 1
fi

echo "=== Building zig-http2-bench-server & zig-http2-bench (ReleaseFast) ==="
"${ZIG_BIN}" build bench-server
"${ZIG_BIN}" build bench -- --filter=__none__ >/dev/null

# Prepare identical static docroot for nghttpd
DOCROOT="${TMP_DIR}/htdocs"
mkdir -p "${DOCROOT}"
printf '{"status":"ok","cache":"HIT","pop":"iad-01"}' > "${DOCROOT}/small"
python3 - "${DOCROOT}" <<'PY'
import os, sys
d = sys.argv[1]
open(os.path.join(d, "1k"), "wb").write(b"A" * 1024)
open(os.path.join(d, "64k"), "wb").write(b"B" * (64 * 1024))
open(os.path.join(d, "1m"), "wb").write(b"C" * (1024 * 1024))
PY

pick_port() {
    python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

wait_tcp() {
    local port="$1"
    python3 - "$port" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
for _ in range(100):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=0.1)
        s.close()
        sys.exit(0)
    except OSError:
        time.sleep(0.02)
sys.exit(1)
PY
}

# 1a. Start zig-http2-bench-server (default Io.Select read path)
ZIG_OUT="${TMP_DIR}/zig.out"
PORT=0 ./zig-out/bin/zig-http2-bench-server >"${ZIG_OUT}" 2>&1 &
ZIG_PID=$!
PIDS+=("${ZIG_PID}")
ZIG_PORT=""
for _ in $(seq 1 100); do
    if grep -q '^LISTENING ' "${ZIG_OUT}"; then
        ZIG_PORT="$(awk '/^LISTENING / {print $2; exit}' "${ZIG_OUT}")"
        break
    fi
    sleep 0.02
done
[[ -n "${ZIG_PORT}" ]] || { echo "Failed to start zig-http2-bench-server" >&2; exit 1; }

# 1b. Start zig-http2-bench-server (production ReadDeadline poll() path — zero Io.Select on reads)
ZIG_POLL_OUT="${TMP_DIR}/zig_poll.out"
PORT=0 USE_POLL=1 ./zig-out/bin/zig-http2-bench-server >"${ZIG_POLL_OUT}" 2>&1 &
ZIG_POLL_PID=$!
PIDS+=("${ZIG_POLL_PID}")
ZIG_POLL_PORT=""
for _ in $(seq 1 100); do
    if grep -q '^LISTENING ' "${ZIG_POLL_OUT}"; then
        ZIG_POLL_PORT="$(awk '/^LISTENING / {print $2; exit}' "${ZIG_POLL_OUT}")"
        break
    fi
    sleep 0.02
done
[[ -n "${ZIG_POLL_PORT}" ]] || { echo "Failed to start zig-http2-bench-server (USE_POLL=1)" >&2; exit 1; }

# 2. Start nghttpd (if installed)
NG_PORT=""
NG_PID=""
if command -v nghttpd >/dev/null 2>&1; then
    NG_PORT="$(pick_port)"
    nghttpd --no-tls -a 127.0.0.1 -d "${DOCROOT}" -n "${WORKERS}" -m 100 -w 20 -W 23 "${NG_PORT}" >"${TMP_DIR}/nghttpd.out" 2>&1 &
    NG_PID=$!
    PIDS+=("${NG_PID}")
    wait_tcp "${NG_PORT}"
fi

# 3. Start Go stdlib net/http h2c server (if Go >= 1.24 is installed)
GO_PORT=""
GO_PID=""
if command -v go >/dev/null 2>&1; then
    cat > "${TMP_DIR}/go_h2c.go" <<'GO'
package main

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"os"
)

func main() {
	small := []byte(`{"status":"ok","cache":"HIT","pop":"iad-01"}`)
	b1k := bytes.Repeat([]byte{'A'}, 1024)
	b64k := bytes.Repeat([]byte{'B'}, 64*1024)
	b1m := bytes.Repeat([]byte{'C'}, 1024*1024)

	mux := http.NewServeMux()
	mux.HandleFunc("/small", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(small)
	})
	mux.HandleFunc("/1k", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b1k)
	})
	mux.HandleFunc("/64k", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b64k)
	})
	mux.HandleFunc("/1m", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b1m)
	})

	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: mux, Protocols: p}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("LISTENING %d\n", ln.Addr().(*net.TCPAddr).Port)
	_ = srv.Serve(ln)
}
GO
    if go build -o "${TMP_DIR}/go_h2c" "${TMP_DIR}/go_h2c.go" 2>/dev/null; then
        "${TMP_DIR}/go_h2c" >"${TMP_DIR}/go.out" 2>&1 &
        GO_PID=$!
        PIDS+=("${GO_PID}")
        for _ in $(seq 1 100); do
            if grep -q '^LISTENING ' "${TMP_DIR}/go.out"; then
                GO_PORT="$(awk '/^LISTENING / {print $2; exit}' "${TMP_DIR}/go.out")"
                break
            fi
            sleep 0.02
        done
    fi
fi

run_h2load_case() {
    local label="$1"
    local path="$2"
    shift 2
    local flags=("$@")

    echo ""
    echo ">>> Scenario: ${label}  (h2load ${flags[*]} ${path})"
    printf "%-20s %13s %12s %10s %10s %10s %8s\n" "server" "req/s" "throughput" "p50" "p99" "mean" "failed"
    printf "%s\n" "-----------------------------------------------------------------------------------------"

    local targets=("zig-h2 (ReadDL):${ZIG_POLL_PORT}" "zig-h2 (Select):${ZIG_PORT}")
    [[ -n "${NG_PORT}" ]] && targets+=("nghttpd:${NG_PORT}")
    [[ -n "${GO_PORT}" ]] && targets+=("go-net-http:${GO_PORT}")

    for entry in "${targets[@]}"; do
        local name="${entry%%:*}"
        local port="${entry##*:}"
        local url="http://127.0.0.1:${port}${path}"

        # Brief warmup
        h2load -c 1 -m 16 -n 200 "${url}" >/dev/null 2>&1 || true

        local out
        out="$(h2load "${flags[@]}" "${url}" 2>&1)"
        python3 - "${name}" "${out}" <<'PY'
import re, sys
name, text = sys.argv[1], sys.argv[2]
m_fin = re.search(r"finished in [\d.]+[a-z]+,\s*([\d.]+)\s*req/s,\s*([\d.]+[A-Za-z/]+)", text)
m_lat = re.search(r"^request\s*:\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", text, re.M)
m_req = re.search(r"requests:\s+\d+ total, \d+ started, \d+ done, (\d+) succeeded, (\d+) failed", text)
rps = m_fin.group(1) if m_fin else "ERR"
tput = m_fin.group(2) if m_fin else "ERR"
p50 = m_lat.group(3) if m_lat else "-"
p99 = m_lat.group(5) if m_lat else "-"
mean = m_lat.group(6) if m_lat else "-"
failed = m_req.group(2) if m_req else "?"
print(f"{name:<20} {rps:>13} {tput:>12} {p50:>10} {p99:>10} {mean:>10} {failed:>8}")
PY
    done
}

echo ""
echo "============================================================================================"
echo "Part A: End-to-End HTTP/2 Server Comparison via h2load (127.0.0.1 TCP h2c)"
echo "  - zig-http2: ReleaseFast, TCP_NODELAY, write_timeout_ms=0, in-memory static payload"
echo "  - nghttpd:   nghttp2 $(nghttpd --version 2>&1 | awk '{print $2}'), --no-tls -n ${WORKERS}, OS page-cache docroot"
[[ -n "${GO_PORT}" ]] && echo "  - go-http:   $(go version | awk '{print $3}'), stdlib net/http unencrypted HTTP/2, in-memory static payload"
echo "============================================================================================"

run_h2load_case "Serial 1c x 1s (44B)"      "/small" -t 1 -c 1 -m 1   -n 10000
run_h2load_case "Mux 1c x 64s (44B)"        "/small" -t 1 -c 1 -m 64  -n 100000
run_h2load_case "Multi-conn 8c x 32s (44B)" "/small" -t 4 -c 8 -m 32  -n 200000
run_h2load_case "Medium 4c x 16s (64 KiB)"  "/64k"   -t 4 -c 4 -m 16  -n 20000
run_h2load_case "Bulk DL 1c x 4s (1 MiB)"   "/1m"    -t 1 -c 1 -m 4   -n 512

echo ""
echo ">>> Post-Load Server Process RSS"
printf "%-20s %13s\n" "server" "RSS (MiB)"
printf "%s\n" "----------------------------------"
for item in "zig-h2 (ReadDL):${ZIG_POLL_PID}" "zig-h2 (Select):${ZIG_PID}" "nghttpd:${NG_PID}" "go-net-http:${GO_PID}"; do
    sname="${item%%:*}"
    spid="${item##*:}"
    if [[ -n "${spid}" ]]; then
        rss_kb="$(ps -o rss= -p "${spid}" 2>/dev/null | awk '{print $1}')"
        if [[ -n "${rss_kb}" ]]; then
            awk -v n="${sname}" -v kb="${rss_kb}" 'BEGIN { printf "%-20s %10.2f MiB\n", n, kb / 1024.0 }'
        fi
    fi
done

# Part B: HPACK C microbenchmark vs libnghttp2
if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists libnghttp2 && command -v cc >/dev/null 2>&1; then
    echo ""
    echo "============================================================================================"
    echo "Part B: HPACK CPU Microbenchmark — zig-http2 (ReleaseFast) vs libnghttp2 $(pkg-config --modversion libnghttp2) (C -O3)"
    echo "============================================================================================"

    cat > "${TMP_DIR}/ng_hpack_bench.c" <<'C'
#include <nghttp2/nghttp2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static inline double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

#define MAKE_NV(N, V) { (uint8_t *)(N), (uint8_t *)(V), sizeof(N) - 1, sizeof(V) - 1, NGHTTP2_NV_FLAG_NONE }
#define MAKE_NV_NOINDEX(N, V) { (uint8_t *)(N), (uint8_t *)(V), sizeof(N) - 1, sizeof(V) - 1, NGHTTP2_NV_FLAG_NO_INDEX }

static nghttp2_nv req_nva[] = {
    MAKE_NV(":method", "GET"),
    MAKE_NV(":scheme", "https"),
    MAKE_NV(":path", "/assets/app.v42.js"),
    MAKE_NV(":authority", "cdn.example.com"),
    MAKE_NV("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0"),
    MAKE_NV("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
    MAKE_NV("accept-encoding", "gzip, deflate"),
    MAKE_NV("accept-language", "en-US,en;q=0.9,zh-CN;q=0.8"),
    MAKE_NV("cache-control", "max-age=0"),
    MAKE_NV("x-forwarded-for", "203.0.113.42, 198.51.100.7"),
    MAKE_NV("x-request-id", "req-9f8e7d6c-5b4a-3210-fedc-ba9876543210"),
    MAKE_NV_NOINDEX("authorization", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig"),
};
static const size_t req_nvlen = sizeof(req_nva) / sizeof(req_nva[0]);

static nghttp2_nv req_nva_stateless[] = {
    MAKE_NV_NOINDEX(":method", "GET"),
    MAKE_NV_NOINDEX(":scheme", "https"),
    MAKE_NV_NOINDEX(":path", "/assets/app.v42.js"),
    MAKE_NV_NOINDEX(":authority", "cdn.example.com"),
    MAKE_NV_NOINDEX("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0"),
    MAKE_NV_NOINDEX("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
    MAKE_NV_NOINDEX("accept-encoding", "gzip, deflate"),
    MAKE_NV_NOINDEX("accept-language", "en-US,en;q=0.9,zh-CN;q=0.8"),
    MAKE_NV_NOINDEX("cache-control", "max-age=0"),
    MAKE_NV_NOINDEX("x-forwarded-for", "203.0.113.42, 198.51.100.7"),
    MAKE_NV_NOINDEX("x-request-id", "req-9f8e7d6c-5b4a-3210-fedc-ba9876543210"),
    MAKE_NV_NOINDEX("authorization", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig"),
};

static size_t inflate_all(nghttp2_hd_inflater *inf, const uint8_t *in, size_t inlen) {
    size_t count = 0;
    const uint8_t *p = in;
    size_t rem = inlen;
    for (;;) {
        nghttp2_nv nv;
        int flags = 0;
        ssize_t rv = nghttp2_hd_inflate_hd2(inf, &nv, &flags, p, rem, 1);
        if (rv < 0) exit(2);
        p += rv;
        rem -= (size_t)rv;
        if (flags & NGHTTP2_HD_INFLATE_EMIT) count++;
        if (flags & NGHTTP2_HD_INFLATE_FINAL) {
            nghttp2_hd_inflate_end_headers(inf);
            break;
        }
    }
    return count;
}

int main(void) {
    uint8_t buf[2048];
    volatile size_t sink = 0;

    /* 1. Stateful encode (4096B dynamic table) */
    nghttp2_hd_deflater *def = NULL;
    nghttp2_hd_deflate_new(&def, 4096);
    ssize_t wire_len = 0;
    for (int i = 0; i < 1000; i++) wire_len = nghttp2_hd_deflate_hd(def, buf, sizeof(buf), req_nva, req_nvlen);
    const int enc_iters = 200000;
    double t0 = now_sec();
    for (int i = 0; i < enc_iters; i++) {
        wire_len = nghttp2_hd_deflate_hd(def, buf, sizeof(buf), req_nva, req_nvlen);
        sink += (size_t)wire_len;
    }
    double dt = now_sec() - t0;
    printf("%-32s %12.0f %10.1f %12zd wire B/req\n", "nghttp2_encode_stateful", enc_iters / dt, (dt * 1e9) / enc_iters, wire_len);

    /* 2. Stateful decode (warm dynamic table) */
    nghttp2_hd_deflater *def2 = NULL;
    nghttp2_hd_inflater *inf = NULL;
    nghttp2_hd_deflate_new(&def2, 4096);
    nghttp2_hd_inflate_new(&inf);
    uint8_t steady_blk[2048];
    ssize_t steady_len = 0;
    for (int i = 0; i < 4; i++) {
        steady_len = nghttp2_hd_deflate_hd(def2, steady_blk, sizeof(steady_blk), req_nva, req_nvlen);
        sink += inflate_all(inf, steady_blk, (size_t)steady_len);
    }
    steady_len = nghttp2_hd_deflate_hd(def2, steady_blk, sizeof(steady_blk), req_nva, req_nvlen);
    const int dec_iters = 200000;
    t0 = now_sec();
    size_t hdrs = 0;
    for (int i = 0; i < dec_iters; i++) {
        hdrs = inflate_all(inf, steady_blk, (size_t)steady_len);
        sink += hdrs;
    }
    dt = now_sec() - t0;
    printf("%-32s %12.0f %10.1f %10zu hdrs (%zdB)\n", "nghttp2_decode_stateful", dec_iters / dt, (dt * 1e9) / dec_iters, hdrs, steady_len);

    /* 3. Huffman-heavy stateless decode */
    nghttp2_hd_deflater *def3 = NULL;
    nghttp2_hd_inflater *inf3 = NULL;
    nghttp2_hd_deflate_new(&def3, 0);
    nghttp2_hd_inflate_new(&inf3);
    uint8_t huff_blk[2048];
    ssize_t huff_len = nghttp2_hd_deflate_hd(def3, huff_blk, sizeof(huff_blk), req_nva_stateless, req_nvlen);
    const int huff_iters = 100000;
    for (int i = 0; i < 500; i++) sink += inflate_all(inf3, huff_blk, (size_t)huff_len);
    t0 = now_sec();
    for (int i = 0; i < huff_iters; i++) {
        sink += inflate_all(inf3, huff_blk, (size_t)huff_len);
    }
    dt = now_sec() - t0;
    double mib_s = ((double)huff_iters * (double)huff_len / (1024.0 * 1024.0)) / dt;
    printf("%-32s %12.0f %10.1f %13.1f MiB/s\n", "nghttp2_decode_huffman", huff_iters / dt, (dt * 1e9) / huff_iters, mib_s);

    nghttp2_hd_deflate_del(def);
    nghttp2_hd_deflate_del(def2);
    nghttp2_hd_inflate_del(inf);
    nghttp2_hd_deflate_del(def3);
    nghttp2_hd_inflate_del(inf3);
    return sink == 0 ? 1 : 0;
}
C
    # shellcheck disable=SC2046
    cc -O3 "${TMP_DIR}/ng_hpack_bench.c" $(pkg-config --cflags --libs libnghttp2) -o "${TMP_DIR}/ng_hpack_bench"
    echo ""
    ./zig-out/bin/zig-http2-bench --filter=hpack | grep -E "^(benchmark[[:space:]]+ops/sec|---|hpack_)"
    echo ""
    "${TMP_DIR}/ng_hpack_bench"
fi
