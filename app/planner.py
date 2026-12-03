"""Byte-optimal ordered chain search with parallel OpenSSL verification.

A candidate chain is an ordered sequence ``[leaf, c1, ..., ck]`` where every
adjacent pair is an issuance edge (subject/issuer name + signature).  Each
candidate certificate is a distinct node: cross-signed certificates with the
same subject and public key but different DER are separate nodes and can be
chosen independently.  A certificate is never repeated inside a chain (a
deployed chain is a path, and repeats only add bytes).

The search is best-first by total DER bytes (Dijkstra with positive node
weights), exactly as before, but the OpenSSL checks of several frontier
chains run **in parallel** on the process-wide :class:`VerificationPool`:

* States are popped from the heap in the same ``(size, tie)`` order as the
  sequential search and extended at pop time in the same order, so the pop
  sequence is identical to the sequential run.  Each popped state's
  per-group verifications are submitted to the pool, and while they run the
  search keeps popping/submitting further states as long as the in-flight
  window has room — even a single-group request therefore verifies several
  independent candidate chains concurrently.
* A popped state *resolves* once all its group outcomes are in.  The answer
  is the resolved-passing state with the smallest pop index whose
  predecessors (every state popped before it) have all resolved and failed.
  Because the pop order matches the sequential search, the selected chain is
  exactly the chain the sequential search would have returned: the minimum
  DER size, with ties broken by the original selection order — no matter in
  which order the OpenSSL processes actually finish (a longer chain that
  happens to verify first does not win).
* Once the conclusion is known, every still-pending verification this search
  submitted is cancelled: queued ones are dropped before they ever reach
  OpenSSL ("撤掉还没开始且用不上的核验"), while already-running ones keep
  their pool slot until the subprocess exits and their results stay memoized
  for the remaining searches of the same request.

The OpenSSL checks are memoized by :class:`OpenSSLVerifier`, so the common
search and the per-group standalone searches share results.
"""

from __future__ import annotations

import heapq
import logging
from concurrent.futures import FIRST_COMPLETED, Future, wait
from dataclasses import dataclass, field

from .certstore import CertInfo, LinkGraph, render_chain
from .openssl_verify import OpenSSLVerifier, VerifyOutcome

logger = logging.getLogger("chain_planner.planner")

# Safety valve against pathological dense graphs (the input is capped at 12
# candidates, but cross-cert loops can still generate many sequences).
DEFAULT_MAX_STATES = 100_000

#: A search keeps at most ``factor * pool workers`` verification futures in
#: flight (running + queued).  The pool still caps how many OpenSSL processes
#: run at any instant; the extra queue depth keeps workers fed between
#: completions and is cancelled once the conclusion is known.
INFLIGHT_WINDOW_FACTOR = 2


class SearchSpaceTooLarge(RuntimeError):
    pass


@dataclass
class GroupSpec:
    name: str
    roots: list[CertInfo]
    roots_pem: str
    #: Byte cap that applies when assessing this group alone.
    limit_bytes: int


@dataclass
class SearchResult:
    found: bool
    seq: tuple[int, ...] | None = None
    size_bytes: int | None = None
    chain_pem: str | None = None
    #: group name -> OpenSSL outcome for the evaluated chain
    outcomes: dict[str, VerifyOutcome] = field(default_factory=dict)
    explored: int = 0
    pushed: int = 0
    truncated: bool = False
    #: Outcome of the last popped state when no chain passed (diagnostics).
    last_outcomes: dict[str, VerifyOutcome] = field(default_factory=dict)
    last_seq: tuple[int, ...] | None = None
    #: Queued verifications cancelled once the conclusion was known.
    cancelled_pending: int = 0


@dataclass
class _PoppedState:
    """One frontier chain popped from the best-first heap."""

    pop_index: int
    size: int
    seq: tuple[int, ...]
    remaining: int = 0
    outcomes: dict[str, VerifyOutcome] = field(default_factory=dict)
    resolved: bool = False
    passed: bool = False


def find_min_chain(
    *,
    leaf: CertInfo,
    candidates: list[CertInfo],
    graph: LinkGraph,
    verifier: OpenSSLVerifier,
    groups: list[GroupSpec],
    limit_bytes: int,
    activation_epoch: int,
    domain: str,
    max_states: int = DEFAULT_MAX_STATES,
    max_inflight: int | None = None,
) -> SearchResult:
    """Return the smallest-DER linked chain that OpenSSL-verify-passes all groups.

    ``groups`` contains one entry for a standalone group search or several
    entries for the all-groups common-chain search.  ``max_inflight`` bounds
    how many verification futures this search keeps outstanding (running +
    queued); the default scales with the shared pool size.
    """
    if leaf.der_bytes > limit_bytes:
        # Even the leaf-only chain (zero intermediates) exceeds the cap.
        return SearchResult(found=False, explored=0)

    if max_inflight is None:
        max_inflight = verifier.max_parallel * INFLIGHT_WINDOW_FACTOR
    max_inflight = max(1, max_inflight)

    # Heap entries: (total DER bytes, monotonic tie-break, candidate seq).
    heap: list[tuple[int, int, tuple[int, ...]]] = [(leaf.der_bytes, 0, ())]
    seen: set[tuple[int, ...]] = {()}
    tie = 1
    explored = 0
    pushed = 1
    truncated = False
    stop_popping = False

    states: list[_PoppedState] = []
    # Future -> states/groups waiting on it.  Several entries can share one
    # future (e.g. two groups with identical trust roots hit the same
    # memoized verification), so each future maps to a list of waiters.
    pending: dict[Future, list[tuple[_PoppedState, str]]] = {}
    resolved_prefix = 0  # states[0..resolved_prefix-1] are all resolved
    best_passing: _PoppedState | None = None

    def resolve_if_complete(state: _PoppedState) -> None:
        nonlocal resolved_prefix, best_passing
        if state.remaining != 0 or state.resolved:
            return
        state.resolved = True
        state.passed = len(state.outcomes) == len(groups) and all(
            outcome.ok for outcome in state.outcomes.values()
        )
        if state.passed and (
            best_passing is None or state.pop_index < best_passing.pop_index
        ):
            best_passing = state
        while resolved_prefix < len(states) and states[resolved_prefix].resolved:
            resolved_prefix += 1

    while True:
        # ---- conclusion: earliest-passing state whose predecessors all failed ----
        if best_passing is not None and best_passing.pop_index < resolved_prefix:
            break

        # ---- submit phase: pop frontier states while the window has room ----
        while heap and not stop_popping and len(pending) < max_inflight:
            size, _, seq = heapq.heappop(heap)
            explored += 1
            if explored >= max_states:
                # Safety valve: verify what is already in flight, then stop.
                stop_popping = True
                truncated = True
            state = _PoppedState(pop_index=len(states), size=size, seq=seq)
            states.append(state)
            chain_pem = render_chain(leaf, [candidates[i] for i in seq])
            for group in groups:
                fut = verifier.submit(
                    chain_pem=chain_pem,
                    roots_pem=group.roots_pem,
                    activation_epoch=activation_epoch,
                    domain=domain,
                )
                pending.setdefault(fut, []).append((state, group.name))
                state.remaining += 1

            # Extend the popped chain by one unused, linkage-valid candidate.
            # Done at pop time, in exactly the sequential search's order, so
            # the (size, tie) pop sequence is identical to the sequential run.
            last_cert = leaf if not seq else candidates[seq[-1]]
            used = set(seq)
            for j, cand in enumerate(candidates):
                if j in used:
                    continue
                if not graph.issues(last_cert, cand):
                    continue
                new_size = size + cand.der_bytes
                if new_size > limit_bytes:
                    continue
                new_seq = seq + (j,)
                if new_seq in seen:
                    continue
                seen.add(new_seq)
                heapq.heappush(heap, (new_size, tie, new_seq))
                tie += 1
                pushed += 1

        if not pending:
            # Heap exhausted (or truncated) and nothing left in flight.
            break

        # ---- wait phase: resolve states as their OpenSSL outcomes arrive ----
        done, _ = wait(list(pending), return_when=FIRST_COMPLETED)
        for fut in done:
            entries = pending.pop(fut)
            # _run never raises; a cancelled future is not expected here
            # (this search cancels only after the loop) but is treated as a
            # missing outcome, so the state simply cannot pass.
            outcome = fut.result() if not fut.cancelled() else None
            for state, group_name in entries:
                if outcome is not None:
                    state.outcomes[group_name] = outcome
                state.remaining -= 1
                resolve_if_complete(state)

    # ---- conclusion known: drop not-yet-started verifications we no longer need ----
    cancelled = 0
    for fut in pending:
        if fut.cancel():
            cancelled += 1
    pending.clear()
    if cancelled:
        logger.debug("search concluded; cancelled %d queued verification(s)", cancelled)

    if best_passing is not None and best_passing.pop_index < resolved_prefix:
        return SearchResult(
            found=True,
            seq=best_passing.seq,
            size_bytes=best_passing.size,
            chain_pem=render_chain(leaf, [candidates[i] for i in best_passing.seq]),
            outcomes=best_passing.outcomes,
            explored=explored,
            pushed=pushed,
            cancelled_pending=cancelled,
        )

    last = states[-1] if states else None
    return SearchResult(
        found=False,
        explored=explored,
        pushed=pushed,
        truncated=truncated,
        last_outcomes=dict(last.outcomes) if last is not None else {},
        last_seq=last.seq if last is not None else None,
        cancelled_pending=cancelled,
    )
