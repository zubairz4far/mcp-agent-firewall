# TrustPlane offline audit evidence (experimental)

The adapter uses the same signed Merkle protocol as Production MLOps Control Plane,
pinned for this experiment to commit c303f265ac44373a53966352b415a62d71f3a817.
No runtime API or database schema changes are required.

Install in a Python 3.12 environment with OpenSSL 3:

```sh
pip install -e ".[dev]"
pip install --no-deps "git+https://github.com/zubairz4far/production-mlops-control-plane.git@c303f265ac44373a53966352b415a62d71f3a817"
pytest -q tests/test_trustplane.py -rA
```

Using an existing synthetic audit database and a separately generated Ed25519 key:

```sh
python -m app.trustplane sign audit.db requests.json --key private.pem --ledger demo --stream requests --sequence 1
python -m app.trustplane verify audit.db requests.json --key public.pem --ledger demo --stream requests --sequence 1
```

Repeat for the outputs stream with a distinct manifest. The adapter reads complete
stored request or output rows in increasing ID order. Each stream is independent;
the mutable approval_receipts table is intentionally out of scope. The manifest
contains only a count, root and signed context. Individual proofs can expose
metadata when supplied alongside records: keep them private unless synthetic.
No raw request arguments or response bodies are introduced.

The pinned key, ledger, stream and expected sequence must be trusted independently.
Appended rows after the committed prefix are not covered. Omissions before capture,
signer compromise and availability are not solved. Signatures and inclusion proofs
are not evidence of truthful AI decisions. This is an offline experiment, not a
separate released SDK, live enforcement or a confirmed Bitcoin-anchored Merkle root.
