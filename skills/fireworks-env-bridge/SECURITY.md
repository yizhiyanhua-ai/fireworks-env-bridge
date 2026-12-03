# Security Reporting

Please do not post exploit details, kubeconfigs, TLS private keys, credentials, or unredacted cluster dumps in public issues.

Use GitHub private vulnerability reporting in the repository Security tab if enabled, or open a minimal issue requesting a private contact channel.

## Safety Guarantees

- **Zero plaintext secret storage**: `env-ledger.json`, `leases.json`, `receipts.jsonl`, and `hydrate` scripts never store or print passwords, private keys, tokens, or raw DSNs.
- **Physical identity & permission enforcement**: `preflight` rejects symlinks and credentials more permissive than `0600` (`mode & 0o077`), pins `cluster_server` URLs and CA SHA-256 digests, and blocks TLS verification bypass flags (`--insecure-skip-tls-verify`, `sslmode=disable`).
- **Fail-closed guardrails**: Bare `kubectl` without `-n`, destructive SQL (`DROP`/`TRUNCATE`), `redis-cli FLUSHALL/FLUSHDB`, and un-leased `prod` operations are blocked by `feb guard` and `hook_adapter.py`.
