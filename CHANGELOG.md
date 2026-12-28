# VaultTrim 1.0.0

- Read-only NAS storage hotspot and exact duplicate file auditor for TerraMaster TOS 7 (x86_64 and aarch64) and local desktop use.
- Three-stage streaming deduplication pipeline (file size grouping -> 4 KiB head/tail fingerprint -> full SHA-256 verification) to minimize disk I/O.
- Directory size breakdown, file-type distribution, largest files and stale large-file discovery.
- Exports CSV and JSON cleanup review plans without ever modifying, moving or deleting user files.
- Strict symlink rejection, bounded scan limits, administrator-configured read-only directory allowlist and bilingual (Simplified Chinese / English) WebUI.
