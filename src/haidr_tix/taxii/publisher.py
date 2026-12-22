"""Replaceable TAXII 2.1 publisher (Phase 6).

``TaxiiPublisher`` is the interface the rest of HAIDR-TIX depends on.
``Taxii2ClientPublisher`` implements it on top of a :class:`TaxiiTransport`:

1. de-duplicate objects by ``(id, version)`` and skip versions already confirmed
   on this target collection (idempotency via :class:`CheckpointStore`);
2. pack the remainder into TAXII envelopes no larger than the API root's
   ``max_content_length`` (and ``max_objects_per_request``);
3. POST each envelope, then poll the TAXII status resource until it is
   ``complete`` or the timeout expires;
4. record per-object success / failure / pending, committing after every chunk.

A failed chunk does not stop the others (partial publication is reported, never
hidden). Revocations are ordinary new object versions. Re-running ``publish`` is
the reconciliation mechanism; ``settle_pending`` first resolves outstanding status
resources.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from haidr_tix.publishing.serialization import canonical_dumps
from haidr_tix.taxii.checkpoints import CheckpointStore, ObjectKey
from haidr_tix.taxii.transport import TaxiiError, TaxiiTransport

DEFAULT_MAX_CONTENT_LENGTH = 10 * 1024 * 1024
_ENVELOPE_OVERHEAD = len(b'{"objects":[]}')


def object_key(obj: Mapping[str, Any]) -> ObjectKey:
    """``(id, version)`` where version is ``modified`` (or ``created`` for SMOs without it)."""
    return str(obj["id"]), str(obj.get("modified") or obj.get("created") or "")


@dataclass
class PublishResult:
    target: str
    collection_id: str
    dry_run: bool = False
    total: int = 0
    skipped: int = 0
    attempted: int = 0
    published: int = 0
    failed: int = 0
    pending: int = 0
    chunks: int = 0
    status_ids: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    failures: list[dict[str, Any]] = field(default_factory=list)

    @property
    def outcome(self) -> str:
        if self.dry_run:
            return "dry_run"
        if self.attempted == 0:
            return "noop"
        if self.failed == 0 and self.pending == 0:
            return "success"
        if self.published > 0:
            return "partial"
        return "failed" if self.pending == 0 else "pending"


class TaxiiPublisher(Protocol):
    target: str

    def discover(self) -> dict[str, Any]: ...

    def list_collections(self) -> list[dict[str, Any]]: ...

    def publish(
        self, objects: Sequence[Mapping[str, Any]], collection_id: str, *, dry_run: bool = False
    ) -> PublishResult: ...

    def status(self, status_id: str) -> dict[str, Any]: ...

    def read_back(
        self, collection_id: str, *, added_after: str | None = None, page_size: int = 100
    ) -> list[dict[str, Any]]: ...


def chunk_objects(
    objects: Sequence[Mapping[str, Any]], *, max_bytes: int, max_objects: int
) -> tuple[list[list[Mapping[str, Any]]], list[tuple[Mapping[str, Any], int]]]:
    """Greedy packing into envelopes; returns ``(chunks, oversized)``."""
    chunks: list[list[Mapping[str, Any]]] = []
    oversized: list[tuple[Mapping[str, Any], int]] = []
    current: list[Mapping[str, Any]] = []
    size = _ENVELOPE_OVERHEAD
    for obj in objects:
        n = len(canonical_dumps(obj))
        if n + _ENVELOPE_OVERHEAD > max_bytes:
            oversized.append((obj, n))
            continue
        extra = n + (1 if current else 0)
        if current and (size + extra > max_bytes or len(current) >= max_objects):
            chunks.append(current)
            current, size = [], _ENVELOPE_OVERHEAD
            extra = n
        current.append(obj)
        size += extra
    if current:
        chunks.append(current)
    return chunks, oversized


class Taxii2ClientPublisher:
    """Server-agnostic TAXII 2.1 publisher with checkpointed, chunked submission."""

    def __init__(
        self,
        transport: TaxiiTransport,
        *,
        target: str = "staging",
        checkpoints: CheckpointStore | None = None,
        poll_interval: float = 1.0,
        timeout: float = 120.0,
        max_objects_per_request: int = 500,
        max_content_length: int | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_objects_per_request < 1:
            raise ValueError("max_objects_per_request must be >= 1")
        self.transport = transport
        self.target = target
        self.checkpoints = checkpoints
        self.poll_interval = poll_interval
        self.timeout = timeout
        self.max_objects_per_request = max_objects_per_request
        self._max_content_length = max_content_length
        self._sleep = sleep
        self._clock = clock

    # ---------------------------------------------------------------- reads
    def discover(self) -> dict[str, Any]:
        return self.transport.discover()

    def list_collections(self) -> list[dict[str, Any]]:
        return self.transport.list_collections()

    def status(self, status_id: str) -> dict[str, Any]:
        return self.transport.get_status(status_id)

    def resolve_collection(
        self, *, collection_id: str | None = None, alias: str | None = None
    ) -> dict[str, Any]:
        """Find a collection by id (preferred) or alias; raise if absent."""
        collections = self.transport.list_collections()
        for c in collections:
            if collection_id and c.get("id") == collection_id:
                return c
        for c in collections:
            if alias and c.get("alias") == alias:
                return c
        wanted = collection_id or alias
        raise TaxiiError(f"collection {wanted!r} not found (or not visible to this identity) on the API root")

    def read_back(
        self,
        collection_id: str,
        *,
        added_after: str | None = None,
        page_size: int = 100,
        max_pages: int = 10_000,
        all_versions: bool = False,
    ) -> list[dict[str, Any]]:
        """Read every object from a collection using TAXII 2.1 ``limit``/``next`` pagination."""
        params: dict[str, Any] = {"limit": page_size}
        if added_after:
            params["added_after"] = added_after
        if all_versions:
            params["version"] = "all"
        objects: list[dict[str, Any]] = []
        next_token: str | None = None
        for _ in range(max_pages):
            call = dict(params)
            if next_token:
                call["next"] = next_token
            envelope = self.transport.get_objects(collection_id, **call)
            objects.extend(envelope.get("objects", []) or [])
            if not envelope.get("more"):
                return objects
            next_token = envelope.get("next")
            if not next_token:
                raise TaxiiError("server reported more=true without a next token")
        raise TaxiiError(f"pagination exceeded {max_pages} pages")

    # ---------------------------------------------------------------- publish
    def _max_bytes(self) -> int:
        if self._max_content_length is None:
            info = self.transport.api_root_info()
            mcl = info.get("max_content_length")
            if not isinstance(mcl, int) or mcl <= _ENVELOPE_OVERHEAD:
                raise TaxiiError(f"API root reports an unusable max_content_length: {mcl!r}")
            self._max_content_length = mcl
        return self._max_content_length

    def _wait(self, status: dict[str, Any]) -> dict[str, Any]:
        deadline = self._clock() + self.timeout
        while status.get("status") != "complete" and self._clock() < deadline:
            self._sleep(self.poll_interval)
            status = self.transport.get_status(str(status["id"]))
        return status

    @staticmethod
    def _entries(status: Mapping[str, Any], name: str) -> list[dict[str, Any]]:
        out = []
        for entry in status.get(name) or []:
            if isinstance(entry, Mapping) and entry.get("id"):
                out.append(dict(entry))
        return out

    def _apply_status(
        self, chunk_keys: list[ObjectKey], status: Mapping[str, Any], result: PublishResult
    ) -> None:
        sid = str(status.get("id", ""))
        by_id: dict[str, list[ObjectKey]] = {}
        for key in chunk_keys:
            by_id.setdefault(key[0], []).append(key)

        def resolve(entry: Mapping[str, Any]) -> list[ObjectKey]:
            version = entry.get("version")
            keys = by_id.get(str(entry["id"]), [])
            if version:
                return [k for k in keys if k[1] == str(version)] or keys
            return keys

        success: set[ObjectKey] = set()
        failed: dict[ObjectKey, str] = {}
        pending: set[ObjectKey] = set()
        for e in self._entries(status, "successes"):
            success.update(resolve(e))
        for e in self._entries(status, "failures"):
            msg = str(e.get("message") or "rejected by server")
            for k in resolve(e):
                failed[k] = msg
        for e in self._entries(status, "pendings"):
            pending.update(resolve(e))

        complete = status.get("status") == "complete"
        unlisted = [k for k in chunk_keys if k not in success and k not in failed and k not in pending]
        if unlisted:
            total = status.get("total_count")
            ok_count = status.get("success_count")
            if complete and not failed and ok_count == total == len(chunk_keys):
                success.update(unlisted)  # server reported counts only
            elif complete:
                for k in unlisted:
                    failed[k] = "not acknowledged in completed status"
            else:
                pending.update(unlisted)
        pending -= success | set(failed)

        if self.checkpoints:
            self.checkpoints.mark_success(sorted(success), status_id=sid)
            for msg in sorted(set(failed.values())):
                self.checkpoints.mark_failed(
                    sorted(k for k, m in failed.items() if m == msg), msg, status_id=sid
                )
            self.checkpoints.mark_status_id(sorted(pending), sid)
        result.published += len(success)
        result.failed += len(failed)
        result.pending += len(pending)
        result.failures.extend({"id": k[0], "version": k[1], "message": m} for k, m in sorted(failed.items()))

    def publish(
        self, objects: Sequence[Mapping[str, Any]], collection_id: str, *, dry_run: bool = False
    ) -> PublishResult:
        result = PublishResult(target=self.target, collection_id=collection_id, dry_run=dry_run)
        unique: dict[ObjectKey, Mapping[str, Any]] = {}
        for obj in objects:
            unique.setdefault(object_key(obj), obj)
        result.total = len(unique)
        keys = sorted(unique)
        done = self.checkpoints.published(keys) if self.checkpoints else set()
        todo_keys = [k for k in keys if k not in done]
        result.skipped = len(done)
        if dry_run:
            max_bytes = self._max_content_length or DEFAULT_MAX_CONTENT_LENGTH
            chunks, oversized = chunk_objects(
                [unique[k] for k in todo_keys], max_bytes=max_bytes, max_objects=self.max_objects_per_request
            )
            result.chunks = len(chunks)
            result.attempted = len(todo_keys)
            result.errors.extend(f"{o['id']}: {n} bytes exceeds max_content_length" for o, n in oversized)
            return result
        if not todo_keys:
            return result

        max_bytes = self._max_bytes()
        chunks, oversized = chunk_objects(
            [unique[k] for k in todo_keys], max_bytes=max_bytes, max_objects=self.max_objects_per_request
        )
        result.attempted = len(todo_keys)
        for obj, n in oversized:
            msg = f"object is {n} bytes; exceeds max_content_length {max_bytes}"
            result.failed += 1
            result.failures.append({"id": obj["id"], "version": object_key(obj)[1], "message": msg})
            if self.checkpoints:
                self.checkpoints.mark_failed([object_key(obj)], msg)
        for chunk in chunks:
            chunk_keys = [object_key(o) for o in chunk]
            result.chunks += 1
            if self.checkpoints:
                self.checkpoints.mark_pending(chunk_keys)
                self.checkpoints.commit()
            envelope = canonical_dumps({"objects": list(chunk)})
            try:
                status = self.transport.add_objects(collection_id, envelope)
                result.status_ids.append(str(status.get("id", "")))
                status = self._wait(status)
            except (TaxiiError, KeyError, json.JSONDecodeError) as exc:
                msg = f"chunk {result.chunks}: {exc}"
                result.errors.append(msg)
                result.failed += len(chunk_keys)
                result.failures.extend({"id": k[0], "version": k[1], "message": str(exc)} for k in chunk_keys)
                if self.checkpoints:
                    self.checkpoints.mark_failed(chunk_keys, str(exc))
                    self.checkpoints.commit()
                continue
            self._apply_status(chunk_keys, status, result)
            if self.checkpoints:
                self.checkpoints.commit()
        return result

    def settle_pending(self) -> dict[str, int]:
        """Re-query status resources for pending checkpoints and record their outcome."""
        if not self.checkpoints:
            return {"settled": 0, "still_pending": 0}
        settled = still = 0
        by_status: dict[str, list[ObjectKey]] = {}
        for row in self.checkpoints.unsettled():
            if row.status == "pending" and row.status_id:
                by_status.setdefault(row.status_id, []).append((row.stix_id, row.stix_modified))
        for sid, keys in sorted(by_status.items()):
            try:
                status = self.transport.get_status(sid)
            except TaxiiError:
                still += len(keys)
                continue
            probe = PublishResult(target=self.target, collection_id="")
            self._apply_status(keys, status, probe)
            settled += probe.published + probe.failed
            still += probe.pending
        self.checkpoints.commit()
        return {"settled": settled, "still_pending": still}
