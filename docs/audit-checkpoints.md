# Signed audit checkpoints

TraceGuard can sign the verified head of its local SQLite audit chain with
Ed25519. A checkpoint records the event count, chain head, last event time,
last policy version and checkpoint creation time. Verification requires only
the public key and does not require access to the original database.

Install the optional signing dependency:

```bash
python -m pip install -e ".[signing]"
```

Create a key pair once:

```bash
traceguard keygen --private-key traceguard-checkpoint.key --public-key traceguard-checkpoint.pub
```

The private key is raw 32-byte Ed25519 material. The CLI creates it with
owner-only permissions on POSIX systems and refuses to overwrite files.
Move it to a protected signing host or hardware-backed key service; do not
keep it beside the database or checkpoint. The public key is the trust anchor
that auditors need.

Create and verify checkpoints:

```bash
traceguard checkpoint --db traceguard.db --private-key /secure/traceguard-checkpoint.key --output checkpoint.json
traceguard verify-checkpoint --checkpoint checkpoint.json --public-key traceguard-checkpoint.pub --db traceguard.db
```

Schedule checkpoint creation after audit batches or at a cadence appropriate
to the risk. Copy each resulting checkpoint to independently controlled,
append-only or immutable storage (for example, a separately administered
object store, backup account, or external audit service). Retain the public
key and key-rotation history with the audit evidence.

## Security properties and limits

- Checkpoint creation first verifies the entire local hash chain and refuses
  to sign an invalid database.
- Ed25519 signatures make later checkpoint alteration detectable without
  exposing the private key to verifiers.
- The checkpoint is a signed commitment to one chain head; it does not
  contain raw tool arguments or the full audit history.
- A local checkpoint file beside the database is **not an independent
  anchor**. An attacker who can replace both files can simply remove or
  substitute the checkpoint. The value comes from storing signed checkpoints
  in a separate trust domain.
- A compromised signing key can produce fraudulent checkpoints. Protect,
  back up, rotate and audit access to the private key. Anyone holding it can
  sign.
- A checkpoint only proves that a particular chain head was signed. It does
  not prove that every real tool call was logged, that policy was correct, or
  that the host was uncompromised.
- Key rotation and external storage lifecycle are operational responsibilities
  of the deploying organization; this preview does not implement a remote
  storage provider, timestamp authority, transparency log or key revocation
  protocol.

This is stronger tamper evidence, not tamper-proof logging or a compliance
certification.
