# WCS Architecture

## What is WCS?

**WhoCanSee (wcs)** is a CLI visibility auditor for Linux systems. It answers:

> "What software on this machine can observe, monitor, record, audit, inspect, or transmit information about user activity?"

It is **not** an antivirus, EDR, or malware scanner. It translates low-level endpoint artifacts into human-readable privacy/monitoring visibility reports.

## Platform

| Aspect | Support |
|--------|---------|
| **OS** | Linux only (Ubuntu, Debian primary) |
| **Architecture** | amd64, arm64 (Go cross-compilation) |
| **Privilege** | Non-root (~60-80% visibility), Root (~90-95% visibility) |
| **Runtime** | Single static Go binary, zero runtime dependencies |

### Why Linux-only in v1

All collectors use Linux-specific interfaces:
- `/proc/[PID]/*` — process inspection
- `systemctl` — service management (systemd)
- `dpkg-query` — package management (dpkg)
- `ss` / `/proc/net/*` — network sockets
- `/proc/modules` — kernel modules
- `auditctl` / `/etc/audit/*` — audit rules

There are no abstractions for Windows/macOS equivalents. Cross-platform support should emerge naturally when the Linux core is stable, not designed upfront.

---

## Architecture: Four-Layer Separation

```
┌─────────────────────────────────────────────────────────────┐
│                      cmd/wcs/main.go                        │
│                   (orchestration entrypoint)                 │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                     internal/collector/                      │
│              Gather raw facts from the system                │
│                                                             │
│  process.go │ service.go │ package.go │ network.go          │
│  kernel.go  │ audit.go                                      │
│                                                             │
│  Output: []model.Artifact                                    │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    internal/fingerprint/                     │
│              Map artifacts to known products                 │
│                                                             │
│  fingerprint.go │ matchers.go                                │
│                                                             │
│  Output: []model.Product                                     │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                     internal/knowledge/                      │
│              Map products to capabilities                    │
│                                                             │
│  knowledge.go │ products.go                                  │
│                                                             │
│  Output: []model.Capability + model.ConfigState              │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                      internal/report/                        │
│              Transform findings into output                  │
│                                                             │
│  terminal.go (ANSI-colored terminal output)                  │
│                                                             │
│  Input: []model.Finding                                      │
└─────────────────────────────────────────────────────────────┘
```

### Layer Rules

1. **Collector** — No product logic. Pure system introspection.
2. **Fingerprinting** — Artifact → Product only. No capability mapping.
3. **Knowledge Base** — Product → Capability only. No artifact collection.
4. **Reporting** — Display only. No detection logic.

**Never couple these layers.** Each imports only `model` and possibly the layer immediately below it (orchestrator wires them together).

---

## Data Flow

```
System calls/proc    ──►  Collector  ──►  []Artifact
                                              │
                                              ▼
                                        Fingerprinter
                                              │
                                              ▼
                                        []Product
                                              │
                                              ▼
                                        KnowledgeBase
                                              │
                                              ▼
                                        []Finding
                                              │
                                              ▼
                                        Reporter  ──►  Terminal output
```

### Data Types (internal/model/model.go)

```
Artifact     — Raw finding: type (process/service/package/...), name, key-value data
Product      — Identified product: name, vendor, confidence, matching artifacts
Capability   — Enum of observability capabilities (process_execution, screen_capture, ...)
ConfigState  — enabled | disabled | unknown
Finding      — Combined result: Product + Capabilities + ConfigState + PrivilegeLevel
PrivilegeLevel — root | non-root
```

---

## Package Map

```
cmd/wcs/main.go
  └── internal/collector/    (6 collectors)
  └── internal/fingerprint/  (3 default matchers)
  └── internal/knowledge/    (3 default product entries)
  └── internal/report/       (1 terminal reporter)
  └── internal/model/        (shared types, no internal imports)
```

### Collector Inventory

| Collector | Source | Access | Artifact Name Example |
|-----------|--------|--------|----------------------|
| Process | `/proc/[PID]/comm`, `cmdline`, `status` | Non-root | `bash`, `systemd` |
| Service | `systemctl list-units --output=json` | Non-root | `falcon-sensor.service` |
| Package | `dpkg-query -W` | Non-root | `falcon-sensor` |
| Network | `ss -tlnp` (TCP listeners) | Non-root | `0.0.0.0:443` |
| Kernel Module | `/proc/modules` | Root | `falcon_lsm` |
| Audit Rule | `auditctl -l` → fallback to `/etc/audit/rules.d/*` | Root | `-w /etc/passwd -p wa -k identity` |

### Fingerprint Matchers (default)

| Product | Service Match | Process Match | Package Match | Confidence |
|---------|--------------|---------------|---------------|------------|
| CrowdStrike Falcon | `falcon-sensor` | `falcon-sensor` | `falcon-sensor` | 0.9 / 0.85 / 0.7 |
| Osquery | `osqueryd` | `osqueryd` | `osquery` | 0.9 / 0.85 / 0.7 |
| Zabbix Agent | `zabbix-agent`, `zabbix-agent2` | `zabbix_agentd` | `zabbix-agent` | 0.9 / 0.85 / 0.7 |

### Knowledge Base Products (default)

| Product | Type | Capabilities |
|---------|------|-------------|
| CrowdStrike Falcon | EDR | Process, File, Network, USB |
| Osquery | Endpoint Visibility | Process, File, Network, USB |
| Zabbix Agent | Monitoring | Process, File, Network |

Config state determined by service active/running status. Package-only → Unknown.

---

## Confidence & Certainty Model

Each finding separates three questions:

1. **Installed** — Can the product be identified? → Confidence % in Product
2. **Capability** — What can it do? → From Knowledge Base (vendor-documented)
3. **Configuration State** — Is it currently enabled? → enabled/disabled/unknown

**Never invent certainty.** `Unknown` is always an acceptable answer.
**Always distinguish** `Not Detected` from `Not Observable`.

Confidence by artifact type:
- Service match: 0.9 (agent/service actively registered with systemd)
- Process match: 0.85 (process running, observable in process table)
- Package match: 0.7 (installed but may not be running or enabled)

Multiple artifacts for the same product → merged with highest confidence.

---

## Testing Strategy

All collectors use dependency injection for testability:
- **ProcessCollector**: injectable `/proc` path
- **ServiceCollector**: injectable command runner
- **PackageCollector**: injectable `dpkg-query` command
- **NetworkCollector**: injectable `ss` command
- **KernelModuleCollector**: injectable `/proc/modules` path
- **AuditRuleCollector**: injectable paths and auditctl command

Tests use temp directories for fixture data (fake `/proc/`, fake rule files).
Tests never require root, never modify system state.

Current test count: ~40 tests across all packages.

---

## Build & Run

```
make build     # go build -o wcs ./cmd/wcs
make test      # go test -v ./...
make vet       # go vet ./...
make lint      # golangci-lint run ./...
make clean     # rm -f wcs

./wcs          # run with default output
./wcs -v       # verbose mode (show raw artifacts)
./wcs --no-color   # disable ANSI color
./wcs --products "CrowdStrike Falcon"   # filter to specific products
```

---

## Bumblebee Integration Analysis

**What is Bumblebee?** (github.com/perplexityai/bumblebee, Apache 2.0, released May 20 2026)

Bumblebee is a read-only inventory collector for package, extension, and developer-tool metadata on macOS and Linux developer endpoints, built to check exposure to known software supply-chain compromises. It scans lockfiles, package manager metadata, MCP configs, editor extensions, and browser extensions — without ever executing code.

**Similarities to WCS:**
- Both written in Go, single static binary
- Both read-only scanners (never modify system state)
- Both collect local machine state for security/visibility purposes
- Both output structured findings
- Apache 2.0 compatible license

**Key Differences:**

| Dimension | WCS | Bumblebee |
|-----------|-----|-----------|
| **Goal** | What can observe my activity? | Is a known-vulnerable package here? |
| **Surface** | System/OS (processes, kernel, services) | Developer tools (packages, extensions, MCP) |
| **Scope** | Monitoring/EDR/visibility software | Supply-chain attack exposure |
| **Output** | Human-readable privacy report | NDJSON for fleet ingestion |
| **Target** | Linux | macOS + Linux |

**Integration Options (ranked by effort):**

1. **Low effort — Parallel invocation (recommended for v1)**
   WCS report includes a note: "Bumblebee scan available via `bumblebee scan --profile baseline`". No code coupling. WCS tells you who's watching; Bumblebee tells you what's compromised.

2. **Medium effort — Bumblebee-inspired WCS collectors**
   Add new collectors to WCS that scan the same surfaces as Bumblebee:
   - Browser extension manifests (Chromium `~/.config/google-chrome/*/Extensions/`)
   - Editor extension manifests (`~/.vscode/extensions/*/package.json`)
   - MCP configuration files
   These would feed into WCS's existing fingerprinting pipeline (map artifacts → products → capabilities).

3. **High effort — Embed Bumblebee as a library**
   Import Bumblebee packages as a Go dependency. Call its scanning functions from within WCS. Requires Bumblebee to have a stable library API (currently CLI-only, v0.1.1).

**Recommendation:** Start with option 1 (document coexistence). Evaluate option 2 after WCS reaches stable v1 and user feedback shows demand for developer-surface visibility. Option 3 is premature — Bumblebee is too new and its API surface isn't stable.

---

## What's Implemented vs What's Planned

### ✅ Implemented (Phases 1-5)

- Go module skeleton with Cobra CLI
- 6 system collectors (process, service, package, network, kernel, audit)
- 3 fingerprint matchers (CrowdStrike, Osquery, Zabbix)
- Knowledge base with config state heuristics
- Terminal reporter with ANSI color, summary, disclaimers
- ~40 tests across all packages

### ❌ NOT Yet Implemented

- **JSON/Markdown/HTML output formats** (terminal only for now)
- **Windows/macOS support**
- **Real-time monitoring / watch mode**
- **Persistent database or caching**
- **Product uninstall/disable actions** (read-only tool by design)
- **Remote/network scanning** (local machine only)
- **Container-specific visibility** (Docker/k8s)
- **Plugin system** for community-contributed matchers
- **Expanded product coverage** (beyond 3 default products)
- **Bumblebee integration** (documented, not coded)

### Priority Order for Future

1. Phase 6 (Integration polish — privilege detection, error handling)
2. Phase 7 (Expand product coverage — 10+ products)
3. JSON output format
4. Plugin/extensible matcher system
5. Bumblebee-inspired developer-surface collectors

---

## License

Apache 2.0
