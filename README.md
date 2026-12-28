# VaultTrim · 空间洞察

Read-only NAS storage hotspot analyzer and three-stage SHA-256 exact duplicate file auditor for **TerraMaster TOS 7** (`x86_64` and `aarch64`) and local desktop inspection.

- **Three-stage deduplication**: Groups by file size → computes 4 KiB head+tail partial SHA-256 → verifies candidates with full streaming SHA-256 to minimize disk I/O while guaranteeing zero false positives.
- **Storage hotspot visibility**: Ranks heaviest directories, file extensions, largest files, and stale large files (configurable age threshold).
- **Strictly read-only by design**: Never deletes, moves, or modifies files. Exports CSV and JSON cleanup review plans for administrator decision.
- **TOS 7 native architecture**: Runs as a dedicated non-root systemd service (`ProtectSystem=strict`) over `/var/api/<appid>.sock` with zero TCP ports and an administrator-controlled `roots.json` allowlist (default empty).

[中文使用与权限说明](docs/guide.md) · [Validation Notes](docs/validation.md)

## Build & Test

```bash
go test -v ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="-s -w" -o dist/vaulttrim-amd64 ./cmd/vaulttrim
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags="-s -w" -o dist/vaulttrim-arm64 ./cmd/vaulttrim
```

Code and design were created with AI assistance (Antigravity). Generic TOS 7 Deb packaging conventions build on [FrameLedger v1.0.0](https://github.com/michaelwuwar/FrameLedger/tree/v1.0.0) under the MIT license. The entire VaultTrim 3-stage deduplication engine, storage analyzer, HTTP API, and bilingual dashboard were written from scratch for VaultTrim.
