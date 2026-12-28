# VaultTrim 1.0.0 Verification Log · 2026-12-28

VaultTrim 1.0.0 is published under the MIT license with dual-architecture TerraMaster TOS 7 single-package Debs (`vaulttrim` for x86_64 and `vaulttrim-arm64` for aarch64).

- **Go core & API tests**: `go test -v ./...` and `go vet ./...` passed, covering three-stage duplicate detection, middle-byte collision rejection, stale large-file detection, max-file partial-scan warnings, proxy authentication checks, CSRF enforcement, session isolation, and CSV export.
- **Static Linux cross-compilation**: Built with `CGO_ENABLED=0 GOOS=linux` for both `amd64` and `arm64`.
- **Official offline package verification**: Both release Debs (`vaulttrim_x86_64.deb` and `vaulttrim-arm64_aarch64.deb`, publisher `michaelwu`, maintainer `warlinestudio@gmail.com`) passed `dpkg-deb` structure checks, bash maintainer-hook syntax checks, and TerraMaster `TOSAppSelfTestingTool v1.0.3-beta -c`.
- **Verification boundary**: Physical TNAS hardware installation, live TOS reverse-proxy authentication, production shared-folder ACLs, and production systemd behavior were not tested on a physical device and remain to be verified in the target TNAS environment.
