import sqlite3
from pathlib import Path

import pytest

from app.audit import AuditStore
from app.models import Decision, EvaluationResult, RiskLevel

merkle = pytest.importorskip("mlops_control_plane.merkle")
signing = pytest.importorskip("mlops_control_plane.signed_checkpoint")
signed_merkle = pytest.importorskip("mlops_control_plane.signed_merkle")
mlops_store = pytest.importorskip("mlops_control_plane.store")
adapter = pytest.importorskip("app.trustplane")

MerkleTree = merkle.MerkleTree
read_records = merkle.read_records
openssl = signing.openssl
authenticate = signed_merkle.authenticate
sign_tree = signed_merkle.sign_tree
verify_inclusion = signed_merkle.verify_inclusion
Store = mlops_store.Store
create_manifest = adapter.create_manifest
records = adapter.records
verify_history = adapter.verify_history


def keys(tmp_path: Path, name: str):
    key, pub = tmp_path / f"{name}.pem", tmp_path / f"{name}.pub"
    openssl("genpkey", "-algorithm", "ED25519", "-out", str(key))
    openssl("pkey", "-in", str(key), "-pubout", "-out", str(pub))
    return key, pub


def request(store: AuditStore):
    store.append(
        body={"method": "tools/call", "params": {"secret": "SYNTHETIC_SENTINEL"}},
        result=EvaluationResult(
            decision=Decision.DENY, risk=RiskLevel.HIGH, reasons=["policy"],
            method="tools/call", tool_name="example", policy_version="test",
        ),
        client_name="synthetic", traceparent=None,
    )


def output(store: AuditStore):
    store.append_output(
        method="tools/call", tool_name="example", outcome="blocked",
        signals=("sensitive_key",), content=b"SYNTHETIC_SENTINEL",
    )


def test_cross_system_evidence(tmp_path):
    db = tmp_path / "firewall.db"
    firewall = AuditStore(str(db))
    request(firewall)
    output(firewall)
    fk, fp = keys(tmp_path, "firewall")
    mk, mp = keys(tmp_path, "mlops")
    mlops_db = tmp_path / "mlops.db"
    store = Store(mlops_db)
    try:
        with store.transaction() as connection:
            connection.execute(
                "INSERT INTO audit_events (event_type, entity_type, entity_id, "
                "payload_json, created_at) VALUES ('REGISTER', 'model', 1, '{}', '2026-01-01')"
            )
        mrows = read_records(mlops_db)
        mtree = MerkleTree(mrows)
        ms = sign_tree(mtree, mk, "mlops-demo", "models", 1)
        assert verify_inclusion(mrows[0], mtree.proof(0), ms, mp, "mlops-demo", "models", 1)
        for stream in ("requests", "outputs"):
            rows = records(db, stream)
            tree = MerkleTree(rows)
            signed = create_manifest(db, fk, "firewall-demo", stream, 1)
            assert verify_history(db, signed, fp, "firewall-demo", stream, 1)
            assert verify_inclusion(
                rows[0], tree.proof(0), signed, fp, "firewall-demo", stream, 1
            )
            assert authenticate(signed, mp, "firewall-demo", stream, 1) is None
            assert authenticate(signed, fp, "mlops-demo", stream, 1) is None
            assert authenticate(signed, fp, "firewall-demo", stream, 2) is None
            assert authenticate(ms, mp, "firewall-demo", stream, 1) is None
            assert "SYNTHETIC_SENTINEL" not in str(rows)
            assert "SYNTHETIC_SENTINEL" not in str(signed)
            other = "outputs" if stream == "requests" else "requests"
            assert authenticate(signed, fp, "firewall-demo", other, 1) is None
    finally:
        store.connection.close()


def test_append_and_privileged_tampering(tmp_path):
    db = tmp_path / "audit.db"
    store = AuditStore(str(db))
    request(store)
    output(store)
    key, pub = keys(tmp_path, "test")
    req = create_manifest(db, key, "demo", "requests", 1)
    out = create_manifest(db, key, "demo", "outputs", 1)
    request(store)
    output(store)
    assert verify_history(db, req, pub, "demo", "requests", 1)
    assert verify_history(db, out, pub, "demo", "outputs", 1)
    with sqlite3.connect(db) as connection:
        connection.execute("UPDATE audit_events SET decision = 'allow' WHERE id = 1")
        connection.execute("DELETE FROM output_events WHERE id = 1")
    assert not verify_history(db, req, pub, "demo", "requests", 1)
    assert not verify_history(db, out, pub, "demo", "outputs", 1)
