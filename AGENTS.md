# AGENTS.md — WhoCanSee (wcs)

## What this is

CLI tool (`wcs`) that answers: "What software on this machine can observe, monitor, record, audit, inspect, or transmit information about user activity?"

Not antivirus. Not EDR. It's a visibility auditor — translates low-level endpoint artifacts into human-readable privacy/monitoring reports.

## Quick start

```sh
go build -o wcs ./cmd/wcs
./wcs
./wcs -v                    # verbose: show raw artifacts
./wcs --no-color            # disable ANSI
./wcs --products "Osquery"  # filter by product name
./wcs --products-path /custom/path/products.yaml  # custom product definitions
make test                   # go test -v ./...
make vet                    # go vet ./...
```

## Architecture

Five strictly separated layers — **never import across layer boundaries except into model**:

```
cmd/wcs/main.go  (orchestration, imports all layers)
  ├── internal/collector/   (process, service, package, network, kernel, audit)
  ├── internal/products/    (YAML schema, loading, embedded defaults, convert)
  ├── internal/fingerprint/ (matchers: service/process/package name matching)
  ├── internal/knowledge/   (capability mapping + config state heuristics)
  ├── internal/report/      (terminal output with ANSI colors)
  └── internal/model/       (shared types: Artifact, Product, Capability, Finding)
```

Data flow:
```
Collector → []Artifact → Fingerprinter → []Product → KnowledgeBase → []Finding → Reporter → output

products.LoadAll()
  ├── embedded products.yaml (22 built-in products)
  ├── ./wcs-products.yaml / .yml
  ├── ~/.config/wcs/products.yaml
  ├── /etc/wcs/products.yaml / .yml
  └── --products-path flag
       │
       ├── products.ToMatchers() → []fingerprint.Matcher
       └── products.ToProductInfos() → []knowledge.ProductInfo
```

## Product definitions (YAML)

Products are defined in YAML — no Go code changes needed to add or modify them:

```yaml
schema_version: 1
products:
  - name: "Product Name"
    vendor: "Vendor"
    product_type: "Category"         # free text
    services: ["service-name"]       # systemd unit names (without .service)
    processes: ["process-name"]      # comm values from /proc/PID/comm
    packages: ["package-name"]       # dpkg package names
    capabilities:                    # from model.Capability constants
      - "process_execution"
      - "file_access"
    evidence_url: "https://docs.example.com"
```

Search order (last wins, same-name overrides):
1. Embedded defaults (always)
2. `./wcs-products.yaml` or `./wcs-products.yml`
3. `~/.config/wcs/products.yaml`
4. `/etc/wcs/products.yaml` or `/etc/wcs/products.yml`
5. `--products-path` CLI flag

Every custom product uses `serviceConfigState` evaluator (service active+running → Enabled, inactive → Disabled, otherwise → Unknown).

Invalid YAML files are skipped with a stderr warning, never crash the tool.

## Adding a new product

1. Define in YAML — embedded `internal/products/products.yaml`, a custom file, or both
2. Capabilities must match model.Capability constants in `internal/model/model.go`
3. Confidence: service match = 0.9, process = 0.85, package = 0.7 (merged to highest)
4. Service names omit `.service` suffix — matching strips it automatically

## Adding a new collector

1. Create new file in `internal/collector/`
2. Implement `Collector` interface (`Collect(ctx) ([]Artifact, error)` + `Name() string`)
3. Make injectable for testing (path or command runner parameter)
4. Add to collector list in `cmd/wcs/main.go`
5. Add corresponding `ArtifactType` constant to `internal/model/model.go`

## Detection model

Always separate three questions:
1. **Installed** → Product.Confidence (0.7-0.9)
2. **Capability** → []Capability from KnowledgeBase
3. **Configuration State** → ConfigState (enabled/disabled/unknown)

Never invent certainty. `Unknown` is acceptable.
Distinguish `Not Detected` from `Not Observable`.

## OS & privileges

- **Linux only** (Ubuntu, Debian) — uses `/proc`, `systemctl`, `dpkg`, `ss`, `auditctl`
- **Non-root**: processes, services, packages, network (~60-80% visibility)
- **Root**: kernel modules, audit rules, restricted configs (~90-95%)
- Kernel module + audit collectors return nil (not empty) when inaccessible

## Useful commands

```sh
go build -o wcs ./cmd/wcs && ./wcs -v         # build + verbose run
go test -count=1 -v ./internal/collector/...   # test one package
go test -count=1 -v -run TestNetwork ./...     # test by name pattern
go build ./... && go vet ./...                 # pre-commit check
go test -count=1 ./internal/products/...       # test YAML loading
./wcs --products-path /tmp/custom.yaml         # test custom product file
```

## Risk awareness

- False positives: weak package-name matches (e.g. package name collision)
- False negatives: renamed/moved binaries, custom install paths
- Blind spots: root-only collectors under non-root
- Bumblebee (perplexityai/bumblebee) is a complementary tool for supply-chain scanning — not integrated, but referenced in ARCHITECTURE.md
