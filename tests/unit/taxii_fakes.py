"""In-memory TAXII 2.1 server used by the publisher/workflow unit tests."""

from __future__ import annotations

import itertools
import json
from collections.abc import Callable, Mapping
from typing import Any

from haidr_tix.taxii.transport import TaxiiAuthError, TaxiiError

COLLECTION_ID = "4c3c4cd4-1b1f-5a43-9a43-9b7c0b0a0001"


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class FakeTaxiiServer:
    """Implements :class:`haidr_tix.taxii.transport.TaxiiTransport` in memory.

    Knobs: ``max_content_length``; ``reject`` (predicate -> failure message);
    ``pending_polls`` (status stays pending for N polls, ``None`` = forever);
    ``counts_only`` (statuses carry counts but no per-object lists);
    ``fail_add_on`` (1-based add_objects call numbers that raise);
    ``can_write``.
    """

    api_root_url = "https://taxii.example.com/api1/"

    def __init__(self, *, max_content_length: int = 1_000_000) -> None:
        self.max_content_length = max_content_length
        self.collections: dict[str, dict[str, Any]] = {
            COLLECTION_ID: {
                "id": COLLECTION_ID,
                "title": "Test",
                "alias": "staging",
                "can_read": True,
                "can_write": True,
            }
        }
        self.store: dict[str, dict[tuple[str, str], dict[str, Any]]] = {COLLECTION_ID: {}}
        self.added_order: dict[str, list[tuple[str, str]]] = {COLLECTION_ID: []}
        self.reject: Callable[[Mapping[str, Any]], str | None] = lambda obj: None
        self.pending_polls: int | None = 0
        self.counts_only = False
        self.fail_add_on: set[int] = set()
        self.envelope_sizes: list[int] = []
        self.calls: list[str] = []
        self._statuses: dict[str, dict[str, Any]] = {}
        self._polls: dict[str, int] = {}
        self._ids = itertools.count(1)
        self._adds = 0

    # ------------------------------------------------------------------ protocol
    def discover(self) -> dict[str, Any]:
        self.calls.append("discover")
        return {"title": "Fake", "api_roots": [self.api_root_url], "default": self.api_root_url}

    def api_root_info(self) -> dict[str, Any]:
        self.calls.append("api_root_info")
        return {
            "title": "api1",
            "versions": ["application/taxii+json;version=2.1"],
            "max_content_length": self.max_content_length,
        }

    def list_collections(self) -> list[dict[str, Any]]:
        self.calls.append("list_collections")
        return [dict(c) for c in self.collections.values()]

    def add_objects(self, collection_id: str, envelope: bytes) -> dict[str, Any]:
        self.calls.append("add_objects")
        self._adds += 1
        if self._adds in self.fail_add_on:
            raise TaxiiError("HTTP 503: service unavailable")
        if collection_id not in self.collections:
            raise TaxiiError("HTTP 404: unknown collection")
        if not self.collections[collection_id]["can_write"]:
            raise TaxiiAuthError("HTTP 403: authentication or permission failure")
        if len(envelope) > self.max_content_length:
            raise TaxiiError("HTTP 413: request entity too large")
        self.envelope_sizes.append(len(envelope))
        objects = json.loads(envelope)["objects"]
        successes, failures = [], []
        for obj in objects:
            version = obj.get("modified") or obj.get("created")
            reason = self.reject(obj)
            if reason:
                failures.append({"id": obj["id"], "version": version, "message": reason})
                continue
            key = (obj["id"], version)
            if key not in self.store[collection_id]:
                self.store[collection_id][key] = obj
                self.added_order[collection_id].append(key)
            successes.append({"id": obj["id"], "version": version})
        sid = f"status-{next(self._ids)}"
        final = {
            "id": sid,
            "status": "complete",
            "total_count": len(objects),
            "success_count": len(successes),
            "failure_count": len(failures),
            "pending_count": 0,
            "successes": successes,
            "failures": failures,
            "pendings": [],
        }
        if self.counts_only:
            final.pop("successes")
            final.pop("failures")
            final.pop("pendings")
        self._statuses[sid] = final
        self._polls[sid] = 0
        return self._view(sid)

    def _view(self, sid: str) -> dict[str, Any]:
        final = self._statuses[sid]
        if self.pending_polls is None or self._polls[sid] < self.pending_polls:
            pend = [
                {"id": e["id"], "version": e["version"]}
                for e in final.get("successes", []) + final.get("failures", [])
            ]
            return {
                "id": sid,
                "status": "pending",
                "total_count": final["total_count"],
                "success_count": 0,
                "failure_count": 0,
                "pending_count": final["total_count"],
                "pendings": pend,
            }
        return dict(final)

    def get_status(self, status_id: str) -> dict[str, Any]:
        self.calls.append("get_status")
        if status_id not in self._statuses:
            raise TaxiiError("HTTP 404: unknown status")
        self._polls[status_id] += 1
        return self._view(status_id)

    def get_objects(self, collection_id: str, **params: Any) -> dict[str, Any]:
        self.calls.append("get_objects")
        keys = self.added_order[collection_id]
        if params.get("version") != "all":
            latest: dict[str, tuple[str, str]] = {}
            for k in keys:
                if k[0] not in latest or k[1] > latest[k[0]][1]:
                    latest[k[0]] = k
            keys = [k for k in keys if latest[k[0]] == k]
        if params.get("added_after"):
            start = int(params["added_after"])
            keys = keys[start:]
        offset = int(params.get("next") or 0)
        limit = int(params.get("limit") or 100)
        page = keys[offset : offset + limit]
        more = offset + limit < len(keys)
        env: dict[str, Any] = {"objects": [self.store[collection_id][k] for k in page], "more": more}
        if more:
            env["next"] = str(offset + limit)
        return env

    def get_manifest(self, collection_id: str, **params: Any) -> dict[str, Any]:
        return {"objects": [{"id": k[0], "version": k[1]} for k in self.added_order[collection_id]]}

    # ------------------------------------------------------------------ helpers
    def finish_pending(self) -> None:
        self.pending_polls = 0
