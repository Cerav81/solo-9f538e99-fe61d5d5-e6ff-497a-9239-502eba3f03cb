"""OpenSSL CLI verification of the exact deployed chain PEM.

For every terminal group the planner writes the *same* ordered chain string
that is returned to the caller into a temporary directory and runs::

    openssl verify \
        -no-CAfile -no-CApath -no-CAstore \
        -CAfile <group-roots.pem> \
        [-untrusted <chain-minus-leaf.pem>] \
        -attime <activation epoch seconds> \
        -purpose sslserver \
        -verify_hostname <domain> \
        leaf.pem

Only the group's own trusted roots are loaded as trust anchors: the default
CA file/path/store are explicitly disabled and SSL_CERT_* environment variables
are scrubbed.  Validity at the activation instant (``-attime``), TLS server
purpose (``-purpose sslserver``) and the DNS name (``-verify_hostname``) are all
enforced by OpenSSL itself.

Concurrency
-----------
All ``openssl verify`` subprocesses of the whole service process run on a
single process-wide :class:`VerificationPool` (a bounded thread pool).  The
pool size — the maximum number of OpenSSL processes running at any instant —
is configurable with the ``CHAIN_PLANNER_VERIFY_WORKERS`` environment
variable and is shared by every in-flight planning request ("试配").  A
verification that has started keeps its slot until the subprocess exits; a
queued (not yet started) verification can be cancelled, which is how the
planner drops work that becomes useless once a conclusion is reached.

Each planning request uses its own :class:`OpenSSLVerifier`, whose memo table
maps a verification key to the *Future* of its outcome.  The common-chain
search and all per-group searches of the same request therefore reuse each
other's results (cache hits never spawn a second subprocess), while different
requests stay isolated.

The result (exit code, combined output, exact argv and OpenSSL version) is
returned and embedded in the API response for auditability.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass

from .certstore import split_pem_blocks

# Environment variables that could make OpenSSL load extra trust anchors.
_SCRUB_ENV = ("SSL_CERT_FILE", "SSL_CERT_DIR", "SSL_CERT_PATH")

#: Environment variable with the process-wide cap on concurrent
#: ``openssl verify`` subprocesses (shared by all planning requests).
VERIFY_WORKERS_ENV = "CHAIN_PLANNER_VERIFY_WORKERS"
DEFAULT_VERIFY_WORKERS = 4
MAX_VERIFY_WORKERS = 64


def verify_workers_from_env() -> int:
    """Read the configured verification-process cap (clamped to 1..64)."""
    raw = os.environ.get(VERIFY_WORKERS_ENV, "")
    try:
        workers = int(raw)
    except (TypeError, ValueError):
        workers = DEFAULT_VERIFY_WORKERS
    return min(max(workers, 1), MAX_VERIFY_WORKERS)


@dataclass
class VerifyOutcome:
    ok: bool
    returncode: int | None
    output: str
    argv: list[str]
    openssl_version: str
    timed_out: bool = False
    error: str | None = None

    def to_dto(self) -> dict:
        return {
            "ok": self.ok,
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "command": self.argv,
            "output": self.output.strip(),
            "openssl_version": self.openssl_version,
            "error": self.error,
        }


class VerificationPool:
    """Process-wide bounded pool of OpenSSL verification workers.

    At most ``max_workers`` ``openssl verify`` subprocesses run concurrently
    in the whole service process, no matter how many planning requests are in
    flight.  A submitted verification occupies its worker (slot) from the
    moment it starts until the subprocess exits; submissions made while every
    worker is busy wait in the pool queue and may still be cancelled before
    they start.
    """

    _shared: "VerificationPool | None" = None
    _shared_lock = threading.Lock()

    def __init__(self, max_workers: int) -> None:
        self.max_workers = max(1, int(max_workers))
        self._executor = ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="openssl-verify",
        )

    @classmethod
    def shared(cls) -> "VerificationPool":
        """Return the lazily created process-wide pool (env-configured size)."""
        with cls._shared_lock:
            if cls._shared is None:
                cls._shared = cls(verify_workers_from_env())
            return cls._shared

    def submit(self, fn, /, **kwargs) -> Future:
        return self._executor.submit(fn, **kwargs)


class OpenSSLVerifier:
    """Memoizing wrapper around the ``openssl verify`` command.

    One verifier backs one planning request: its memo table is shared by the
    common-chain search and every per-group search of that request.  Actual
    subprocesses run on the shared :class:`VerificationPool`.
    """

    def __init__(self, binary: str = "openssl", timeout: float = 30.0,
                 pool: VerificationPool | None = None) -> None:
        self.binary = binary
        self.timeout = timeout
        self._pool = pool
        self._version = self._detect_version()
        self._no_castore = self._detect_no_castore()
        # Verification key -> Future[VerifyOutcome].  A completed future *is*
        # the memo entry, so repeated lookups of the same key never spawn a
        # second subprocess; entries cancelled before they started are
        # transparently resubmitted.
        self._futures: dict[str, Future] = {}
        self._lock = threading.Lock()
        # Number of actual subprocess invocations (cache misses).
        self.invocations = 0

    # ------------------------------------------------------------------ pool
    @property
    def pool(self) -> VerificationPool:
        if self._pool is None:
            self._pool = VerificationPool.shared()
        return self._pool

    @property
    def max_parallel(self) -> int:
        """Process-wide cap on concurrent OpenSSL subprocesses."""
        return self.pool.max_workers

    # -------------------------------------------------------------- memoization
    def _cache_key(self, *, chain_pem: str, roots_pem: str,
                   activation_epoch: int, domain: str) -> str:
        return "|".join(
            [
                hashlib.sha256(chain_pem.encode("utf-8")).hexdigest(),
                hashlib.sha256(roots_pem.encode("utf-8")).hexdigest(),
                str(activation_epoch),
                domain,
            ]
        )

    def submit(
        self,
        *,
        chain_pem: str,
        roots_pem: str,
        activation_epoch: int,
        domain: str,
    ) -> Future:
        """Schedule a verification and return a ``Future[VerifyOutcome]``.

        The same key submitted again (by any search of this request) returns
        the same future — running, queued or already completed — so duplicate
        verifications never reach OpenSSL twice.
        """
        key = self._cache_key(
            chain_pem=chain_pem,
            roots_pem=roots_pem,
            activation_epoch=activation_epoch,
            domain=domain,
        )
        with self._lock:
            fut = self._futures.get(key)
            if fut is not None and not fut.cancelled():
                return fut
            fut = self.pool.submit(
                self._run,
                chain_pem=chain_pem,
                roots_pem=roots_pem,
                activation_epoch=activation_epoch,
                domain=domain,
            )
            self._futures[key] = fut
            return fut

    def verify_chain(
        self,
        *,
        chain_pem: str,
        roots_pem: str,
        activation_epoch: int,
        domain: str,
    ) -> VerifyOutcome:
        """Synchronous convenience wrapper around :meth:`submit`."""
        return self.submit(
            chain_pem=chain_pem,
            roots_pem=roots_pem,
            activation_epoch=activation_epoch,
            domain=domain,
        ).result()

    # -------------------------------------------------------------- subprocess
    def _detect_version(self) -> str:
        try:
            proc = subprocess.run(
                [self.binary, "version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return (proc.stdout or proc.stderr).strip()
        except Exception as exc:  # pragma: no cover - environment issue
            return f"{self.binary} (version unavailable: {exc})"

    def _detect_no_castore(self) -> bool:
        """Some OpenSSL builds lack the -no-CAstore verify flag."""
        try:
            proc = subprocess.run(
                [self.binary, "verify", "-help"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return "-no-CAstore" in ((proc.stdout or "") + (proc.stderr or ""))
        except Exception:
            return False

    @property
    def version(self) -> str:
        return self._version

    def _run(
        self,
        *,
        chain_pem: str,
        roots_pem: str,
        activation_epoch: int,
        domain: str,
    ) -> VerifyOutcome:
        # The subprocess is about to start: count it and hold the pool slot
        # until openssl exits (the worker thread stays occupied for the whole
        # run, which is exactly the slot semantics the pool enforces).
        with self._lock:
            self.invocations += 1
        try:
            chain_blocks = split_pem_blocks(chain_pem, label="deployed chain")
        except Exception as exc:
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=[],
                openssl_version=self._version,
                error=f"cannot split deployed chain PEM: {exc}",
            )

        leaf_block = chain_blocks[0]
        untrusted_pem = "".join(chain_blocks[1:])

        argv = [
            self.binary,
            "verify",
            # Never inherit the host's default trust store.
            "-no-CAfile",
            "-no-CApath",
        ]
        if self._no_castore:
            argv.append("-no-CAstore")
        argv.extend([
            "-CAfile",
            "roots.pem",
            "-attime",
            str(int(activation_epoch)),
            "-purpose",
            "sslserver",
            "-verify_hostname",
            domain,
        ])
        if untrusted_pem.strip():
            argv.extend(["-untrusted", "untrusted.pem"])
        argv.append("leaf.pem")

        env = {k: v for k, v in os.environ.items() if k not in _SCRUB_ENV}
        env["LANG"] = "C.UTF-8"
        env["LC_ALL"] = "C.UTF-8"

        try:
            with tempfile.TemporaryDirectory(prefix="chain-verify-") as tmp:
                with open(os.path.join(tmp, "chain.pem"), "w", encoding="utf-8") as fh:
                    fh.write(chain_pem)
                with open(os.path.join(tmp, "leaf.pem"), "w", encoding="utf-8") as fh:
                    fh.write(leaf_block)
                with open(os.path.join(tmp, "roots.pem"), "w", encoding="utf-8") as fh:
                    fh.write(roots_pem)
                if untrusted_pem.strip():
                    with open(os.path.join(tmp, "untrusted.pem"), "w", encoding="utf-8") as fh:
                        fh.write(untrusted_pem)

                proc = subprocess.run(
                    argv,
                    cwd=tmp,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=False,
                )
            output = ((proc.stdout or "") + (proc.stderr or "")).strip()
            return VerifyOutcome(
                ok=proc.returncode == 0,
                returncode=proc.returncode,
                output=output,
                argv=argv,
                openssl_version=self._version,
            )
        except subprocess.TimeoutExpired:
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=argv,
                openssl_version=self._version,
                timed_out=True,
                error=f"openssl verify timed out after {self.timeout:.0f}s",
            )
        except FileNotFoundError as exc:
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=argv,
                openssl_version=self._version,
                error=f"OpenSSL binary not found ({self.binary!r}): {exc}. "
                "Install openssl in the runtime image.",
            )
        except Exception as exc:  # pragma: no cover - defensive
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=argv,
                openssl_version=self._version,
                error=f"failed to run openssl verify: {exc}",
            )
