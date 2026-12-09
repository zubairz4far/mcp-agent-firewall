"""Offline TrustPlane adapter for request and response audit streams."""

from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

from mlops_control_plane.audit_integrity import canonical_bytes
from mlops_control_plane.merkle import MerkleTree
from mlops_control_plane.signed_merkle import authenticate, sign_tree

QUERIES = {
    "requests": (
        "SELECT id, created_at, client_name, method, tool_name, decision, risk, "
        "reasons_json, signals_json, payload_sha256, traceparent FROM audit_events"
    ),
    "outputs": (
        "SELECT id, created_at, method, tool_name, outcome, signals_json, "
        "response_sha256, response_bytes FROM output_events"
    ),
}


def records(database: Path, stream: str, limit: int | None = None) -> list[dict[str, object]]:
    """Project all stored fields into the shared schema; never expose them publicly."""
    if stream not in QUERIES:
        raise ValueError("unsupported stream")
    if limit is not None and (type(limit) is not int or limit < 1):
        raise ValueError("invalid record count")
    sql = QUERIES[stream] + " ORDER BY id"
    params = ()
    if limit is not None:
        sql += " LIMIT ?"
        params = (limit,)
    uri = database.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        result = []
        for row in connection.execute(sql, params):
            event = dict(row)
            result.append({
                "id": event["id"],
                "event_type": f"mcp.{stream}",
                "entity_type": "mcp_audit",
                "entity_id": None,
                "payload_json": canonical_bytes(event).decode("utf-8"),
                "created_at": event["created_at"],
            })
        return result


def create_manifest(
    database: Path, key: Path, ledger: str, stream: str, sequence: int
) -> dict[str, object]:
    return sign_tree(MerkleTree(records(database, stream)), key, ledger, stream, sequence)


def verify_history(
    database: Path, envelope: object, key: Path, ledger: str, stream: str, sequence: int
) -> bool:
    root = authenticate(envelope, key, ledger, stream, sequence)
    if root is None:
        return False
    prefix = records(database, stream, limit=root["event_count"])
    return len(prefix) == root["event_count"] and MerkleTree(prefix).checkpoint() == root


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["sign", "verify"])
    parser.add_argument("database", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--ledger", required=True)
    parser.add_argument("--stream", choices=sorted(QUERIES), required=True)
    parser.add_argument("--sequence", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "sign":
            envelope = create_manifest(
                args.database, args.key, args.ledger, args.stream, args.sequence
            )
            with args.manifest.open("xb") as output:
                output.write(canonical_bytes(envelope) + b"\n")
            print("SIGNED: no blockchain confirmation")
            return 0
        matched = verify_history(
            args.database, json.loads(args.manifest.read_bytes()), args.key,
            args.ledger, args.stream, args.sequence,
        )
        print("MATCH" if matched else "MISMATCH")
        return 0 if matched else 1
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print(f"TrustPlane operation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
