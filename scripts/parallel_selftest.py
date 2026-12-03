#!/usr/bin/env python3
"""Parallel-verification self-test for the Edge HTTPS Chain Planner.

Covers the concurrency behaviour of POST /api/v1/chain/plan:

A. In-process planner checks (real OpenSSL plus a delaying test double):
   A1 determinism — the parallel search returns exactly the chain the serial
      search returns (minimum DER bytes; original tie order on equal sizes).
   A2 short-chain-returns-late — with an artificial delay that makes shorter
      chains SLOWER, longer chains finish OpenSSL first, yet the search still
      returns the shortest chain.
   A3 cancellation — once the conclusion is known, queued (not yet started)
      verifications are cancelled before they ever reach OpenSSL.
   A4 reuse — within one plan request the common-chain search and the
      per-group searches share verification results (no duplicate OpenSSL
      invocations).
B. HTTP checks against purpose-started service instances:
   B1 short-chain-returns-late end to end (inverse-delay double, workers=6).
   B2 several gateways planned simultaneously (uniform delay, workers=2):
      six concurrent requests all get correct answers while the process-wide
      cap of two concurrent OpenSSL processes is never exceeded.
   B3 per-group cap — a group that fits but exceeds its own limit reports
      the minimum chain size in bytes (CHAIN_EXCEEDS_LIMIT).

Usage:
  python3 scripts/parallel_selftest.py [--fixtures-dir DIR] [--work-dir DIR]
                                       [--base-port 8101]
Requires the project venv (fastapi/uvicorn) on sys.executable for the HTTP
section; the in-process section only needs the app package importable.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

DOMAIN = "gsb-example.test"
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(cond), detail))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not cond else ""))


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def der_size(path: Path) -> int:
    p = subprocess.run(["openssl", "x509", "-in", str(path), "-outform", "DER"],
                       capture_output=True, check=True)
    return len(p.stdout)


# --------------------------------------------------------------------------
# delaying OpenSSL test double
# --------------------------------------------------------------------------

WRAPPER = r"""#!/usr/bin/env bash
# Test double for the OpenSSL CLI: adds a configurable artificial delay to
# `openssl verify` (indexed by the number of certificates in the deployed
# chain) and logs START/END lines so tests can observe completion order and
# concurrency.  Everything is delegated to the real OpenSSL ($REAL_OPENSSL).
set -u
REAL="${REAL_OPENSSL:-/usr/bin/openssl}"
LOG="${OPENSSL_WRAPPER_LOG:-/dev/null}"
if [[ "${1:-}" == "verify" && -f chain.pem ]]; then
  n=$(grep -c -- '-----BEGIN CERTIFICATE-----' chain.pem)
  echo "START blocks=${n} pid=$$ ts=$(date +%s.%N)" >> "${LOG}"
  IFS=',' read -ra D <<< "${OPENSSL_WRAPPER_DELAYS:-0}"
  idx=$((n - 1)); if (( idx >= ${#D[@]} )); then idx=$((${#D[@]} - 1)); fi
  sleep "${D[$idx]}"
  "${REAL}" "$@"
  rc=$?
  echo "END blocks=${n} pid=$$ rc=${rc} ts=$(date +%s.%N)" >> "${LOG}"
  exit ${rc}
fi
exec "${REAL}" "$@"
"""


def write_wrapper(work_dir: Path) -> Path:
    path = work_dir / "openssl_wrapper.sh"
    path.write_text(WRAPPER, encoding="utf-8")
    path.chmod(0o755)
    return path


class WrapperLog:
    """Parsed START/END records of the delaying OpenSSL test double."""

    def __init__(self, path: Path) -> None:
        self.intervals: list[dict] = []
        starts: dict[int, dict] = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            parts = dict(kv.split("=", 1) for kv in line.split()[1:])
            pid = int(parts["pid"])
            if line.startswith("START"):
                starts[pid] = {"blocks": int(parts["blocks"]), "start": float(parts["ts"])}
            elif line.startswith("END") and pid in starts:
                rec = starts.pop(pid)
                rec["end"] = float(parts["ts"])
                rec["rc"] = int(parts["rc"])
                self.intervals.append(rec)

    def max_overlap(self) -> int:
        events: list[tuple[float, int]] = []
        for rec in self.intervals:
            events.append((rec["start"], 1))
            events.append((rec["end"], -1))
        # ends before starts at equal timestamps
        events.sort(key=lambda e: (e[0], e[1]))
        cur = best = 0
        for _, delta in events:
            cur += delta
            best = max(best, cur)
        return best

    def ok_ends(self, blocks: int) -> list[float]:
        return sorted(r["end"] for r in self.intervals
                      if r["blocks"] == blocks and r["rc"] == 0)


# --------------------------------------------------------------------------
# fixtures / payload helpers
# --------------------------------------------------------------------------

def build_payload(fx: Path, *, candidates: list[str], cap: int,
                  group_overrides: dict[str, dict] | None = None) -> dict:
    groups = []
    for name, root_file in (("legacy-terminals", "root_old.pem"),
                            ("new-terminals", "root_new.pem")):
        g: dict = {"name": name, "trust_roots": [read(fx / root_file)]}
        if group_overrides and name in group_overrides:
            g.update(group_overrides[name])
        groups.append(g)
    return {
        "domain": DOMAIN,
        "activation_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "max_chain_bytes": cap,
        "leaf_certificate": read(fx / "leaf.pem"),
        "intermediate_certificates": [read(fx / n) for n in candidates],
        "groups": groups,
    }


def post_json(base: str, payload: dict, timeout: float = 180) -> tuple[int, dict]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        base.rstrip("/") + "/api/v1/chain/plan",
        data=body, headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"_raw": raw}


# --------------------------------------------------------------------------
# A. in-process planner checks
# --------------------------------------------------------------------------

def section_a(fx: Path, wrapper: Path, work_dir: Path) -> None:
    from app.certstore import LinkGraph, parse_certificate, split_pem_blocks
    from app.openssl_verify import OpenSSLVerifier, VerificationPool
    from app.planner import GroupSpec, find_min_chain

    def load(name: str):
        return parse_certificate(split_pem_blocks(read(fx / name))[0], label=name)

    leaf = load("leaf.pem")
    cands = [load(fx_name) for fx_name in
             ("i_old.pem", "i_newcross.pem", "x_oldroot_by_new.pem", "x_newroot_by_old.pem")]
    epoch = int(time.time())

    def make_groups(limit: int = 20000) -> list:
        groups = []
        for gname, root_file in (("legacy-terminals", "root_old.pem"),
                                 ("new-terminals", "root_new.pem")):
            root = load(root_file)
            groups.append(GroupSpec(name=gname, roots=[root], roots_pem=root.pem,
                                    limit_bytes=limit))
        return groups

    sizes = {n: der_size(fx / n) for n in
             ("leaf.pem", "i_old.pem", "i_newcross.pem",
              "x_oldroot_by_new.pem", "x_newroot_by_old.pem")}
    expect_common = sizes["leaf.pem"] + sizes["i_old.pem"] + sizes["x_oldroot_by_new.pem"]
    expect_legacy = sizes["leaf.pem"] + sizes["i_old.pem"]
    expect_new = sizes["leaf.pem"] + sizes["i_newcross.pem"]

    def run(verifier, groups, limit=20000, max_inflight=None, cand_set=None):
        return find_min_chain(
            leaf=leaf, candidates=cand_set if cand_set is not None else cands,
            graph=LinkGraph(), verifier=verifier, groups=groups,
            limit_bytes=limit, activation_epoch=epoch, domain=DOMAIN,
            max_inflight=max_inflight,
        )

    # ---- A1: parallel result == serial result == expected minimum/tie order ----
    pool = VerificationPool(4)
    par = run(OpenSSLVerifier(pool=pool), make_groups())
    check("A1 parallel search finds the common chain", par.found, f"{par.seq} {par.size_bytes}")
    check("A1 parallel picks minimum DER (L+A+C)",
          par.seq == (0, 2) and par.size_bytes == expect_common,
          f"seq={par.seq} size={par.size_bytes} expect={expect_common}")
    ser = run(OpenSSLVerifier(pool=pool), make_groups(), max_inflight=1)
    check("A1 serial-window search returns the identical chain",
          ser.found and ser.seq == par.seq and ser.size_bytes == par.size_bytes,
          f"serial seq={ser.seq} size={ser.size_bytes}")
    for gi, (expect_seq, expect_size) in enumerate((((0,), expect_legacy), ((1,), expect_new))):
        r = run(OpenSSLVerifier(pool=pool), make_groups()[gi:gi + 1])
        check(f"A1 standalone group {gi} minimum matches expected size",
              r.found and r.seq == expect_seq and r.size_bytes == expect_size,
              f"seq={r.seq} size={r.size_bytes} expect={expect_seq}/{expect_size}")

    # ---- A2: short chain returns late, still wins (planner level) ----
    log_a2 = work_dir / "a2-wrapper.log"
    log_a2.write_text("", encoding="utf-8")
    env_backup = os.environ.copy()
    os.environ["OPENSSL_WRAPPER_LOG"] = str(log_a2)
    os.environ["OPENSSL_WRAPPER_DELAYS"] = "0.6,0.6,1.8,0.3"  # shorter chain => slower
    try:
        v = OpenSSLVerifier(binary=str(wrapper), pool=VerificationPool(6))
        res = run(v, make_groups())
    finally:
        os.environ.clear()
        os.environ.update(env_backup)
    check("A2 late-short-chain search still returns the minimum chain",
          res.found and res.seq == (0, 2) and res.size_bytes == expect_common,
          f"seq={res.seq} size={res.size_bytes}")
    log = WrapperLog(log_a2)
    ends4 = log.ok_ends(4)
    ends3 = log.ok_ends(3)
    check("A2 a longer (4-cert) chain really verified OK before the 3-cert winner",
          bool(ends4) and bool(ends3) and min(ends4) < min(ends3),
          f"4-cert OK ends={ends4[:3]} 3-cert OK ends={ends3[:3]}")

    # ---- A3: conclusion cancels queued, not-yet-started verifications ----
    log_a3 = work_dir / "a3-wrapper.log"
    log_a3.write_text("", encoding="utf-8")
    os.environ["OPENSSL_WRAPPER_LOG"] = str(log_a3)
    os.environ["OPENSSL_WRAPPER_DELAYS"] = "0.1"
    try:
        v3 = OpenSSLVerifier(binary=str(wrapper), pool=VerificationPool(1))
        res3 = run(v3, make_groups(), max_inflight=30)
    finally:
        os.environ.clear()
        os.environ.update(env_backup)
    check("A3 search with deep queue still returns the minimum chain",
          res3.found and res3.seq == (0, 2), f"seq={res3.seq}")
    check("A3 queued verifications were cancelled after the conclusion",
          res3.cancelled_pending >= 1,
          f"cancelled_pending={res3.cancelled_pending}")
    total_submitted = len(v3._futures)
    check("A3 cancelled verifications never reached OpenSSL",
          v3.invocations < total_submitted and res3.cancelled_pending >= 1
          and v3.invocations + res3.cancelled_pending <= total_submitted,
          f"invocations={v3.invocations} submitted={total_submitted}")

    # ---- A4: one plan request reuses verification results across searches ----
    os.environ["OPENSSL_BIN"] = str(wrapper)
    os.environ["CHAIN_PLANNER_VERIFY_WORKERS"] = "1"
    os.environ["OPENSSL_WRAPPER_LOG"] = str(work_dir / "a4-wrapper.log")
    os.environ["OPENSSL_WRAPPER_DELAYS"] = "0.01"
    try:
        from app import openssl_verify as ov
        ov.VerificationPool._shared = None  # test: rebuild the singleton from env
        from app.schemas import PlanRequest
        from app.service import plan_chain

        # Direct searches sharing one verifier: the per-group searches must
        # add ZERO OpenSSL invocations on top of the common-chain search.
        v_shared = OpenSSLVerifier(binary=str(wrapper), pool=ov.VerificationPool(1))
        common = run(v_shared, make_groups())
        inv_after_common = v_shared.invocations
        run(v_shared, make_groups()[0:1])
        run(v_shared, make_groups()[1:2])
        check("A4 common-chain search found the chain", common.found)
        check("A4 per-group searches reuse common-search results (0 new invocations)",
              v_shared.invocations == inv_after_common,
              f"common={inv_after_common} after groups={v_shared.invocations}")

        # End to end through plan_chain: same shared-verifier wiring.
        cross = build_payload(fx, candidates=[
            "i_old.pem", "i_newcross.pem", "x_oldroot_by_new.pem", "x_newroot_by_old.pem"], cap=20000)
        resp = plan_chain(PlanRequest.model_validate(cross))
        inv_cross = resp["search"]["openssl_invocations"]
        check("A4 cross plan: common chain found", resp["status"] == "common_chain_found")
        # 4 frontier states x 2 groups = 8, plus at most one speculatively
        # started extra state (2 verifications) before cancellation kicks in.
        check("A4 cross plan: OpenSSL invocations bounded (8 <= n <= 10)",
              8 <= inv_cross <= 10, f"openssl_invocations={inv_cross}")

        nocommon = build_payload(fx, candidates=["i_old.pem", "i_newcross.pem"], cap=20000)
        resp = plan_chain(PlanRequest.model_validate(nocommon))
        inv_nc = resp["search"]["openssl_invocations"]
        check("A4 nocommon plan: no_common_chain with both groups configurable",
              resp["status"] == "no_common_chain"
              and all(p["individually_configurable"] for p in resp["group_plans"]))
        # 3 frontier states x 2 groups = 6; per-group searches reuse the cache.
        check("A4 nocommon plan: per-group searches added zero OpenSSL invocations",
              inv_nc == 6, f"openssl_invocations={inv_nc}")
    finally:
        os.environ.clear()
        os.environ.update(env_backup)
        from app import openssl_verify as ov
        ov.VerificationPool._shared = None


# --------------------------------------------------------------------------
# B. HTTP checks against purpose-started service instances
# --------------------------------------------------------------------------

def start_service(port: int, env_extra: dict[str, str], log_path: Path) -> subprocess.Popen:
    env = dict(os.environ)
    env.update(env_extra)
    fh = open(log_path, "wb")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(REPO_ROOT), env=env, stdout=fh, stderr=subprocess.STDOUT,
    )
    deadline = time.time() + 40
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"service on :{port} exited early; see {log_path}")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2) as r:
                if r.status == 200:
                    return proc
        except Exception:
            time.sleep(0.4)
    raise RuntimeError(f"service on :{port} did not become healthy; see {log_path}")


def section_b(fx: Path, wrapper: Path, work_dir: Path, base_port: int) -> None:
    sizes = {n: der_size(fx / n) for n in
             ("leaf.pem", "i_old.pem", "i_newcross.pem",
              "x_oldroot_by_new.pem", "x_newroot_by_old.pem")}
    expect_common = sizes["leaf.pem"] + sizes["i_old.pem"] + sizes["x_oldroot_by_new.pem"]
    expect_legacy = sizes["leaf.pem"] + sizes["i_old.pem"]
    expect_new = sizes["leaf.pem"] + sizes["i_newcross.pem"]
    cross_files = ["i_old.pem", "i_newcross.pem", "x_oldroot_by_new.pem", "x_newroot_by_old.pem"]
    nocommon_files = ["i_old.pem", "i_newcross.pem"]

    procs: list[subprocess.Popen] = []
    try:
        # ---- B1: short chain returns late, end to end ----
        log_b1 = work_dir / "b1-wrapper.log"
        log_b1.write_text("", encoding="utf-8")
        port1 = base_port
        procs.append(start_service(port1, {
            "OPENSSL_BIN": str(wrapper),
            "CHAIN_PLANNER_VERIFY_WORKERS": "6",
            "OPENSSL_WRAPPER_LOG": str(log_b1),
            "OPENSSL_WRAPPER_DELAYS": "0.6,0.6,1.8,0.3",  # shorter chain => slower
        }, work_dir / "b1-service.log"))
        base1 = f"http://127.0.0.1:{port1}"

        code, resp = post_json(base1, build_payload(fx, candidates=cross_files, cap=20000))
        check("B1 HTTP 200", code == 200, f"status={code}")
        check("B1 common_chain_found despite late short chain",
              resp.get("status") == "common_chain_found", resp.get("status"))
        check("B1 returned chain is the minimum (L+A+C)",
              resp.get("chain_der_bytes") == expect_common and resp.get("certificate_count") == 3,
              f"bytes={resp.get('chain_der_bytes')} expect={expect_common}")
        idxs = [c.get("candidate_index") for c in resp.get("selected_certificates", [])]
        check("B1 equal-size tie keeps the original selection order (A then C)",
              idxs == [None, 0, 2], f"candidate_index sequence={idxs}")
        log = WrapperLog(log_b1)
        ends4, ends3 = log.ok_ends(4), log.ok_ends(3)
        check("B1 a longer (4-cert) chain really verified OK before the 3-cert winner",
              bool(ends4) and bool(ends3) and min(ends4) < min(ends3),
              f"4-cert OK ends={ends4[:3]} 3-cert OK ends={ends3[:3]}")

        # ---- B2: several gateways planned at once share the worker cap ----
        log_b2 = work_dir / "b2-wrapper.log"
        log_b2.write_text("", encoding="utf-8")
        port2 = base_port + 1
        procs.append(start_service(port2, {
            "OPENSSL_BIN": str(wrapper),
            "CHAIN_PLANNER_VERIFY_WORKERS": "2",
            "OPENSSL_WRAPPER_LOG": str(log_b2),
            "OPENSSL_WRAPPER_DELAYS": "0.25",
        }, work_dir / "b2-service.log"))
        base2 = f"http://127.0.0.1:{port2}"

        payloads = ([build_payload(fx, candidates=cross_files, cap=20000)] * 3
                    + [build_payload(fx, candidates=nocommon_files, cap=20000)] * 3)
        results: list[tuple[int, dict]] = [None] * len(payloads)  # type: ignore

        def call(i: int, payload: dict) -> None:
            results[i] = post_json(base2, payload)

        t0 = time.monotonic()
        threads = [threading.Thread(target=call, args=(i, p)) for i, p in enumerate(payloads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        wall = time.monotonic() - t0

        ok_cross = ok_nc = 0
        for i, (code, resp) in enumerate(results):
            is_cross = i < 3
            if is_cross:
                good = (code == 200 and resp.get("status") == "common_chain_found"
                        and resp.get("chain_der_bytes") == expect_common)
                ok_cross += bool(good)
            else:
                plans = {p["group"]: p for p in resp.get("group_plans", [])}
                good = (code == 200 and resp.get("status") == "no_common_chain"
                        and plans.get("legacy-terminals", {}).get("chain_der_bytes") == expect_legacy
                        and plans.get("new-terminals", {}).get("chain_der_bytes") == expect_new)
                ok_nc += bool(good)
            if not good:
                check(f"B2 request #{i} correct", False, f"code={code} body={json.dumps(resp)[:300]}")
        check("B2 all 3 concurrent cross requests returned the minimum common chain",
              ok_cross == 3, f"{ok_cross}/3")
        check("B2 all 3 concurrent nocommon requests returned correct per-group minima",
              ok_nc == 3, f"{ok_nc}/3")
        overlap = WrapperLog(log_b2).max_overlap()
        check("B2 process-wide worker cap respected (max concurrent openssl <= 2)",
              overlap <= 2, f"max overlap={overlap}")
        check("B2 verifications really ran in parallel (max concurrent openssl >= 2)",
              overlap >= 2, f"max overlap={overlap}")
        print(f"       (B2: 6 concurrent requests, wall={wall:.1f}s, max openssl overlap={overlap})")

        # ---- B3: per-group cap exceeded -> report minimum chain bytes ----
        tight = expect_legacy - 1
        payload = build_payload(fx, candidates=nocommon_files, cap=20000, group_overrides={
            "legacy-terminals": {"max_chain_bytes": tight},
        })
        code, resp = post_json(base1, payload)
        check("B3 HTTP 200", code == 200, f"status={code}")
        plans = {p["group"]: p for p in resp.get("group_plans", [])}
        legacy = plans.get("legacy-terminals", {})
        failure = legacy.get("failure") or {}
        check("B3 over-cap group is not individually configurable",
              legacy.get("individually_configurable") is False,
              json.dumps(legacy)[:300])
        check("B3 over-cap group reports CHAIN_EXCEEDS_LIMIT with the minimum bytes",
              failure.get("code") == "CHAIN_EXCEEDS_LIMIT"
              and failure.get("minimum_chain_bytes") == expect_legacy
              and legacy.get("unconstrained_min_chain_bytes") == expect_legacy,
              f"failure={failure} unconstrained={legacy.get('unconstrained_min_chain_bytes')} "
              f"expect={expect_legacy}")
        check("B3 the other group still configures within its own limit",
              plans.get("new-terminals", {}).get("individually_configurable") is True
              and plans.get("new-terminals", {}).get("chain_der_bytes") == expect_new,
              json.dumps(plans.get("new-terminals", {}))[:300])
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


# --------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures-dir", default=str(REPO_ROOT / "test-work" / "parallel-pki"))
    ap.add_argument("--work-dir", default=str(REPO_ROOT / "test-work" / "parallel-run"))
    ap.add_argument("--base-port", type=int, default=8101)
    args = ap.parse_args()
    fx = Path(args.fixtures_dir)
    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    print("== parallel-verification self-test ==")
    gen = subprocess.run(["bash", str(REPO_ROOT / "scripts" / "make_fixtures.sh"), str(fx), DOMAIN],
                         capture_output=True, text=True, timeout=240)
    if gen.returncode != 0:
        print(gen.stdout[-2000:], gen.stderr[-2000:])
        check("fixture generation", False, f"rc={gen.returncode}")
        return _report()
    check("fixture generation", True)

    wrapper = write_wrapper(work_dir)

    print("-- section A: in-process planner checks --")
    section_a(fx, wrapper, work_dir)
    print("-- section B: HTTP checks (purpose-started services) --")
    try:
        section_b(fx, wrapper, work_dir, args.base_port)
    except Exception as exc:  # service startup problems etc.
        check("HTTP section completed", False, repr(exc))

    return _report()


def _report() -> int:
    passed = sum(1 for _, ok, _ in CHECKS if ok)
    failed = len(CHECKS) - passed
    print(f"\n== RESULT: {passed} passed, {failed} failed, {len(CHECKS)} total ==")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
