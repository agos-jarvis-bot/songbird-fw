# Songbird – Control Plane, Detailed Design

| | |
|---|---|
| **Document** | DD-CP – Control Plane detailed design |
| **Version** | 0.1.11-draft (milestone M1 deliverable, issue #60) |
| **Status** | Draft for team review |
| **Codes against** | [components.md](../architecture/components.md) and [reconciliation.md](../architecture/reconciliation.md) (components, contracts and rationale — **not** repeated here) |
| **Decisions** | [ADR-0001](../../adr/0001-yaml-in-git-source-of-truth.md), [ADR-0008](../../adr/0008-schema-versioning-and-rollback.md), [ADR-0012](../../adr/0012-canonical-yaml-serialisation.md), [ADR-0015](../../adr/0015-go-for-the-control-plane.md), [ADR-0016](../../adr/0016-cilium-ebpf-library.md), [ADR-0018](../../adr/0018-crd-style-configuration-objects.md), [ADR-0019](../../adr/0019-ci-runner-for-privileged-tests.md), [ADR-0020](../../adr/0020-local-api-on-unix-socket.md) |
| **Requirements** | R-020, R-020.1, R-020.2, R-020.3, R-020.6, R-020.7, R-021.5, R-026, R-033.1, R-046.1, R-046.3, R-052, R-061 to R-065; C-004, C-005 |
| **Tested by** | Test Plan suites S1 (VALID), S3 (CLASS, reference classifier), S7 (CFG); unit tests of Reconciler and Applier with fakes (`reconciliation.md` §12) |
| **Built in** | M1 (§3, §4, §5.2 Validator, §8 `validate`), M2 (classifier bitmaps and reference classifier, `internal/compile/classify`, data-plane DD M2-03, suite S3), M2b (§8.1 to §8.5: `internal/policy`, `internal/importer`, suite S9), M3 (everything else) |

Rule of thumb, as for the Data Plane: `components.md` and `reconciliation.md` answer *what and why*; this document answers *which package, which type, which signature*. If they disagree, this document wins for M1/M3 and the architecture document is updated in the same PR.

Signatures are written in Go and are binding for names, parameters and results. Bodies, private helpers and field order are not.

---

## 1. Scope of release 0.1

0.1 is CLI-only and forwards IPv4 between Interfaces (Project Plan §2.2). Every component of `components.md` gets its package now, so that the dependency rules hold from the first commit, but only some are implemented.

| Component | 0.1 | Package |
|---|---|---|
| CLI | **Implemented**: `validate`, `fmt`, `explain`, `diff`, `test`, `lint`, `import`, `apply`, `status`, `export`, `serve` (§8) | `cmd/songbird`, `internal/cli`, `internal/policy`, `internal/importer` |
| API Server | **Implemented as the local API only** (ADR-0020, §7); HTTPS listener from 0.2/0.3 | `internal/api` |
| Config Manager | **Implemented**: local repository, commits, subscription; no remote, no secrets (R-020.5 is 0.3) | `internal/configstore` |
| Validator | **Implemented** (M1): schema layer + semantic rules | `internal/validate` |
| Compiler | **Implemented** | `internal/compile` |
| Reconciler | **Implemented** | `internal/reconcile` |
| Applier | **Implemented** | `internal/apply` |
| Dataplane Driver | **Implemented** | `internal/driver/dataplane` |
| Network Driver | **Implemented**: Interfaces, VLANs, addresses, static routes | `internal/driver/network` |
| Event Collector | **Implemented**: JSON-lines file, no masking (R-037 is 1.0), no stream | `internal/events` |
| DHCP Service, DNS Service | Interface only (0.2) | `internal/driver/dhcp`, `internal/driver/dns` |
| Observer | Status aggregation only, served on the local API; no `/health` HTTP, no `/metrics` (0.2) | `internal/observe` |
| Auth, Audit Log | Not built (0.3); commits carry the caller's uid (ADR-0020) | — |
| GitOps Sync, Alerting, Certificate Manager, Updater | Not built (later) | — |

## 2. Process model

**One process.** `songbird serve` runs every Control Plane component as goroutines of one process, started by the systemd unit of `deployment.md` §4. The CLI commands are the same binary acting as a client (C-004). Whether some components move to separate processes later (R-030.4, ADR-0014 options B/C) is issue #43, milestone 0.3; nothing in 0.1 depends on that answer.

| Goroutine | Owner package | Lifetime |
|---|---|---|
| Local API server | `internal/api` | Whole process |
| Config Manager commit queue (serialises writers) | `internal/configstore` | Whole process |
| Reconciler loop | `internal/reconcile` | Whole process |
| Network fact watcher (netlink subscription) | `internal/driver/network` | Whole process |
| Physical-NIC watcher: attaches XDP/TCX to NICs that appear (`dataplane.md` §12) | `internal/driver/dataplane` | Whole process |
| Ring-buffer reader and log writer | `internal/events` | Whole process |
| systemd watchdog notifier | `cmd/songbird` | Whole process |

Shutdown (`SIGTERM`): stop accepting API requests, let a running reconciliation finish or roll back, close the event log, exit. Maps and links stay pinned: stopping the service never stops forwarding (`deployment.md` §4).

## 3. Module and package layout

**One Go module at the repository root**, `github.com/songbird-fw/songbird-fw` (ADR-0011). Code lives next to the documents it implements.

```
cmd/songbird/            main: command tree, wiring of components (the only package that imports all others)
internal/
  cli/                   command implementations; talks to internal/api/client, or to validate directly
  api/                   local API router and handlers (§7)
  api/client/            typed client used by the CLI
  diag/                  Issue, Severity, Origin: findings with file and line, shared by config and validate (§4.1)
  config/                configuration tree, loader, canonical formatter (§4)
  config/v1alpha1/       Go types of every kind, written by hand and checked against schema/*.schema.json by a test (issue #62)
  configstore/           Config Manager: Git repository, commits, subscription, schema migration (ADR-0008)
  validate/              Validator: schema layer + semantic rules (§6)
  limits/                capacity limits of the Data Plane (ADR-0006), shared by validate and compile
  compile/               Compiler: tree -> Model (§5.3), Model + facts -> Plan (pure)
  compile/classify/      classifier bitmaps and the reference Go classifier (M2, suite S3)
  policy/                questions about the policy, from the Model alone: `explain` (§8.1), `diff` (§8.2), `test` (§8.3), `lint` (§8.4)
  importer/opnsense/     OPNsense config.xml -> configuration tree and report (§8.5), pure
  plan/                  Plan, section types and runtime facts, shared by compile, apply and drivers (§5.3)
  reconcile/             Reconciler loop and status (§9)
  apply/                 Applier: phased transaction across drivers (§5.5)
  driver/                Driver interface and shared types
  driver/dataplane/      Dataplane Driver: loads BPF objects, fills generations, swaps (detailed-design/data-plane.md §5)
  driver/network/        Network Driver: netlink, runtime facts
  driver/dhcp/, dns/     interface stubs until 0.2
  events/                Event Collector: ring buffer -> JSON-lines
  observe/               status aggregation
  errs/                  error kinds (§6)
  preflight/             start-up checks of the daemon (deployment.md §3 step 2): kernel floor, caps, bpffs
bpf/                     C sources and bpf2go output (detailed-design/data-plane.md §11, M2-01)
schema/                  JSON Schema, corpus (suite S1); embed.go embeds the schemas in the binary (the only copy)
test/
  env/                   CI preflight (Test Plan §5, ADR-0019, issue #67); reuses internal/preflight
  netns/                 netns topology helper (M2-05)
  integration/           L2 suites
```

**Import rules** (from `components.md` "Dependency rules", enforced in CI by `depguard` in `.golangci.yml`):

| Package | May import (inside `internal/`) | Must not import |
|---|---|---|
| `config` | `config/v1alpha1`, `diag` | everything else in `internal/` |
| `validate`, `compile` | `config`, `config/v1alpha1`, `diag`, `limits`, `plan` (compile only) | anything doing I/O: `configstore`, `driver/...`, `api`, `os`/`net` for side effects |
| `driver/*` | `driver`, `plan`, `errs`, `diag` | `config`, `configstore`, `validate`, `compile`, other drivers |
| `apply` | `driver`, `plan`, `errs` | `config`, `compile`, `reconcile` |
| `reconcile` | `configstore`, `config`, `validate`, `compile`, `apply`, `plan`, `driver`, `diag`, `errs` | `api`, `cli` |
| `api` | `configstore`, `config`, `validate`, `diag`, `observe` (status and wait), `errs` | `reconcile`, `apply`, `driver/*`, `compile` (dependency rule 2) |
| `observe` | `reconcile`, `driver`, `plan`, `errs` | `api`, `configstore` |
| `events` | `errs`; receives the ring-buffer map from `cmd/songbird` | `driver/*`, `config`, `api` |
| `policy` | `config`, `config/v1alpha1`, `diag`, `compile` | everything else in `internal/`; I/O |
| `importer/*` | `config`, `config/v1alpha1`, `diag` | everything else in `internal/`; I/O |
| `cli` | `api/client`, `config`, `config/v1alpha1`, `validate`, `compile`, `policy`, `importer/*`, `diag`, `errs` (kind names only) | everything else |

Generated code (`bpf2go` output) is never edited by hand; CI fails when it is out of date (issue #67). The types of `config/v1alpha1` are hand-written; CI fails when they drift from the schema (issue #62, §4.1).

## 4. Configuration model

### 4.1 Types

The Go types of every kind live in `internal/config/v1alpha1` (issue #62). The rest of the Control Plane uses them directly; there is no second domain model on top of them.

**They are written by hand and checked against the schema**, not generated. `go-jsonschema` (discussed in `schema/README.md`) was tried on the real schemas: it turns the `anyOf` types (IP address, CIDR, port or range, name or address) and the `const` fields (`apiVersion`, `kind`) into `interface{}`, and it emits optional booleans as plain `bool` with `omitempty`, so `enabled: false` (schema default `true`) disappears on the way back to YAML. Both defects break the round trip that R-020.1 needs. The schema stays normative because `types_test.go` walks `schema/*.schema.json` and fails on any difference in properties, required/optional status, JSON type or enum values, and because every object of `schema/examples/valid/` must decode and encode again unchanged. Conventions (also in the package comment): optional scalars and objects are pointers, optional lists and maps use `omitzero`, enums are string types with one constant per value, value types such as addresses and names are string types that keep the text as written. `v1alpha1.Decode` picks the type from `kind`, requires `apiVersion: config.songbird-fw.com/v1alpha1` (`ErrUnsupportedAPIVersion` otherwise; the ADR-0008 migration runs before it) and rejects unknown fields. Derived concepts (effective Policy lists, `InterfaceAddresses`) are computed by the Compiler, not stored in the tree.

```go
package config

// Tree is one complete Configuration: every object of a revision, typed, in
// file order. It can hold things that are not valid together (two Systems, two
// objects with one name): finding them is the semantic layer's job.
type Tree struct {
    Systems       []*v1alpha1.System
    Interfaces    []*v1alpha1.Interface
    Zones         []*v1alpha1.Zone
    Addresses     []*v1alpha1.Address
    AddressGroups []*v1alpha1.AddressGroup
    Services      []*v1alpha1.Service
    ServiceGroups []*v1alpha1.ServiceGroup
    Colors        []*v1alpha1.Color
    RuleSets      []*v1alpha1.RuleSet
}

// Origin returns where the value at a JSON pointer inside obj was written, for
// errors with file and line (R-020.3). An object that BuildTree added (see
// below) is in no file: only File is set, to "<shipped>".
func (t *Tree) Origin(obj v1alpha1.Object, pointer string) diag.Origin
func (t *Tree) System() *v1alpha1.System   // the first one, or nil
func (t *Tree) Objects() []v1alpha1.Object // file order, shipped ones last
```

Findings are a small package of their own, so that `config` (syntax errors while loading) and `validate` (schema and semantic rules) report in one shape without importing each other:

```go
package diag

// Origin locates a value in the files it was loaded from.
type Origin struct {
    File string // path relative to the configuration root
    Line int    // 1-based
    Col  int    // 1-based
}

type Severity int

const (
    Error   Severity = iota + 1 // blocks Apply (R-020.2)
    Warning                     // reported, does not block (DM-40, DM-41)
)

// Issue is one finding, with everything R-020.3 asks for.
type Issue struct {
    Severity Severity
    Rule     string // "yaml:syntax", a schema keyword ("schema:required") or a semantic rule ("duplicate-rule")
    Kind     string // object kind, empty for file-level issues
    Name     string // object name
    Path     string // JSON pointer inside the object
    Origin   Origin
    Message  string
}
```

Predefined objects (`any`, `any6`, Service `any`, the palette Colors, R-010.1, R-012.1) are **stored in the repository** like any other object, with `predefined: true`, as in `schema/examples/valid/`. The factory-default commit of the Config Manager writes them, `export` writes them, and the Validator rejects any change to them (`predefined-immutable`, `predefined-hex`). When a tree lacks one, `BuildTree` injects it (`schema/README.md` design decision 1; palette Colors are validated without injection), so every consumer sees the complete set; the next export writes it out.

### 4.2 Loading

```go
// LoadDocuments reads every *.yaml / *.yml file under fsys, in any layout,
// including multi-document files (R-020.7, ADR-0012 point 3). YAML syntax
// errors and documents that are not a mapping are returned as issues, not as
// Go errors. Every Document keeps the position of every value.
func LoadDocuments(fsys fs.FS) ([]*Document, []diag.Issue, error)

// BuildTree decodes documents that passed the schema layer into typed objects
// (issue #64) and adds the shipped objects the files lack.
func BuildTree(docs []*Document) (*Tree, []diag.Issue)
```

Loading is two steps because a document must be checked against the schema *before* it can be decoded into the typed objects: `LoadDocuments` (issue #63) gives `validate.Schema` the JSON-shaped value and the origin of each path, and `BuildTree` (issue #64) decodes what passed with `v1alpha1.Decode` and fills the `Tree`. The Config Manager and the API will compose them the same way as `validate.Documents` does.

**Shipped objects.** Address `any` (`0.0.0.0/0`) and `any6` (`::/0`) and Service `any` are part of the product (R-010.1, R-012.1). `BuildTree` appends the ones that no object of the same namespace already names, so every consumer sees the complete set; a tree that has one must keep it unchanged (rule `predefined-immutable`). The palette Colors are not added: the shipped palette (`config.PredefinedPalette`) only constrains the Colors that the files declare. `Document.Origin(pointer)` returns file, line and column of a JSON pointer inside a document; for a pointer that ends at a mapping key it is the key, which is where the user looks.

`Load` takes an `fs.FS`, so the same code reads a directory (CLI `validate`), a Git revision (Config Manager) or an in-memory request body (local API).

**YAML library**: `go.yaml.in/yaml/v3`, the maintained continuation of `gopkg.in/yaml.v3` (decided in issue #63). It exposes line and column of every node (for `Origin`) and lets the formatter set the quoting style of each scalar (`yaml.Node.Style`, ADR-0012 point 1). It was compared with `github.com/goccy/go-yaml` on the valid corpus (57 objects at the time; 60 after subsequent additions): both give positions; `yaml.v3` parses the corpus in about 3 ms with 11 k allocations, `goccy` in about 5 ms with 34 k allocations, and `yaml.v3` builds the node tree that `Format` will edit. Unquoted dates are read as text, because the schema describes text (YAML 1.1 would make them timestamps).

### 4.3 Canonical output

```go
// Format returns the canonical files of a Tree: path -> bytes (ADR-0012).
func Format(t *Tree) (map[string][]byte, error)
```

`Format` is the single writer of canonical bytes: `export`, and from 0.2 the UI commit path, call it. `Load(Format(t))` yields `t` again, and `Format` of that is byte-identical (R-020.1 round trip, suite S1). It is implemented in `internal/config/format.go`; `FormatObject` writes one object and `Path` gives its place in the layout (`system.yaml`, `<kind directory>/<metadata.name>.yaml`, ADR-0012 point 2).

How the bytes are decided, since a byte-reproducible format needs one answer per case:

- The object is encoded to JSON in the field order of the Go types (which is the schema's order; maps are sorted) and read back as a node tree. Nothing depends on the order of the input file.
- Strings are double-quoted with the escapes of JSON, which are those of a YAML double-quoted string, so text such as `yes`, `010`, `2026-12-13`, `key: value` or `# x` comes back as the same string. Numbers and booleans are bare. Keys are bare when they are words; a key that YAML would read as another type (a label named `yes`) is quoted.
- A map or list is written on one line, `{ name: "nas", address: "192.168.0.30" }` or `["a", "b"]`, when all its members are scalars and the line is at most 72 characters; otherwise in block style with 2-space indent. An empty map or list is `{}` or `[]`.
- Comments and blank lines of the input are **not kept**: the export normalises, as ADR-0012 point 3 says. A comment worth keeping belongs in `metadata.comment`.
- `Format` returns an error, and writes nothing, for a tree where two objects would share a file (two Systems, two objects of one kind and name): such a tree is not valid, and the validator reports it first.

The shipped objects (§4.1) are part of every tree, so every export contains `addresses/any.yaml`, `addresses/any6.yaml` and `services/any.yaml`.

## 5. Interfaces

### 5.1 Config Manager

```go
package configstore

// Revision is a Git commit id in hex.
type Revision string

type Change struct {
    Base    Revision          // revision the change was made from (R-021.5); required unless Force
    Force   bool              // replace HEAD without merging; explicit, never the default
    Files   map[string][]byte // complete new tree, canonical files; 0.1 replaces the whole tree
    Author  Author            // from SO_PEERCRED in 0.1 (ADR-0020)
    Message string
}

type Author struct{ Name, Email string }

type Store interface {
    Head(ctx context.Context) (Revision, error)
    Read(ctx context.Context, rev Revision) (*config.Tree, error)
    // Commit records a change. When Base is HEAD the files are committed as they are.
    // When Base is older, it merges at file level (components.md, R-021.5): the
    // change Base->Files and the change Base->HEAD, deleted files included, touch
    // different files -> one merged commit; they touch the same file -> *errs.Error with Kind Conflict,
    // the current content of those files and the diff. Nothing is lost silently.
    Commit(ctx context.Context, c Change) (Revision, error)
    // Subscribe delivers every new HEAD; slow readers see only the latest (level-triggered).
    Subscribe() (<-chan Revision, func())
}
```

At start, before the Reconciler runs, the Config Manager runs the schema migration of ADR-0008. 0.1 has one schema version (M = N). A repository newer than the binary (M > N, e.g. after installing an older `.deb`) follows ADR-0008 point 4: a new commit restores the newest compatible revision.

**Library**: `go-git` (ADR-0015). Commits are serialised by one goroutine (§2); the repository is never written by another process.

### 5.2 Validator

```go
package validate

// Semantic is pure: no I/O, no clock, no global state (components.md rule 3).
// It expects a tree of objects that passed the schema layer.
func Semantic(t *config.Tree) []diag.Issue

// Documents runs both layers over loaded documents and returns the typed tree.
func Documents(docs []*config.Document) (*config.Tree, []diag.Issue, error)
```

Two layers, in order: JSON Schema with `santhosh-tekuri/jsonschema` and the schemas embedded with `go:embed` (issue #63), then the semantic rules of `schema/README.md`, one function each, keyed by rule ID (issue #64). Semantic rules run only on objects that passed the schema layer.

The semantic layer is one `Semantic(tree)` call; its checks are grouped by what they inspect (names, colours, Interfaces, Zones, Addresses, groups, shipped objects, System and DHCP, RuleSets and NAT), and every finding carries the rule ID of the table in `schema/README.md`, which a test keeps equal to `validate.Rules`. Rules run on the objects that passed the schema; a reference to an object that failed the schema is reported as `dangling-ref`. Values the schema lets through but that are not valid (an IPv6 range end such as `1:2`) are reported as `ip-address` instead of stopping the run. A shipped object that the files lack resolves in every reference, including references from groups.

The schema layer is `validate.Schema(docs []*config.Document) (issues []diag.Issue, valid []*config.Document, err error)`; `valid` is what the semantic layer receives, as a `Tree`. Each finding has the rule `schema:<keyword>` (`schema:required`, `schema:pattern`, `schema:enum`, …), the object's kind and name, the JSON pointer of the value and its position. For `additionalProperties` the pointer names the unknown field; for `anyOf` and `oneOf` the finding is the choice itself, not each failed branch. String formats (`uuid`, `ipv4`, `ipv6`, `hostname`, `email`, `uri`) are asserted. The schema patterns must be RE2-compatible (no look-ahead; lengths are limits, not patterns), because Go's `regexp` is RE2.

### 5.3 Compiler and Plan

The Compiler works in two steps. The first needs no runtime facts, so the policy tool (§8.1) uses it too: what the tool says and what the Data Plane gets come from the same code.

```go
package compile

// Model is what a configuration means for traffic: Interfaces with their subnets and
// the services of the firewall on them, and the effective Policy list of every ordered
// pair of Interfaces (DM-42), with all names resolved to sets of addresses and services.
func NewModel(t *config.Tree) (*Model, error)

// Classifier reduces the Model to the input of the classifier (§7 of the Data Plane design).
func (m *Model) Classifier(ids map[string]uint16) ([]classify.RuleSet, error)
```

- A `Set` holds ranges of numbers: IPv4 addresses, or services as `protocol << 16 | port`. The empty set matches **nothing**. In the classifier an empty list means "any", so `Classifier` translates it explicitly: a Policy with IPv6 addresses only must not become one for every address.
- `Classifier` fails instead of leaving out what the classifier cannot express. `NewModel` fails when an effective list has more Policies than the Data Plane can hold (DM-36), until the Validator checks it.

```go
// Compile is pure and deterministic: the same tree, facts and revision give the same Plan, byte for byte.
// It is called only on a tree with no Error issues; an error here is a bug (reconciliation.md §4 step 3).
func Compile(t *config.Tree, f plan.Facts, revision string) (*plan.Plan, error)
```

```go
package plan

type Subsystem string

const (
    Network   Subsystem = "network"
    Dataplane Subsystem = "dataplane"
    DHCP      Subsystem = "dhcp" // 0.2
    DNS       Subsystem = "dns"  // 0.2
)

type Plan struct {
    Revision string
    Sections map[Subsystem]Section
}

// Facts are runtime facts read from the kernel by the Network Driver (reconciliation.md §2).
// They live here, not in compile or driver, so that neither imports the other.
type Facts struct {
    Links map[string]Link // by device name
}

type Link struct {
    Index     int
    Up        bool
    Addresses []netip.Prefix
}

// Section is one driver's desired state. Its hash lets the Reconciler skip
// drivers whose section did not change (reconciliation.md §2, §4 step 4).
type Section interface {
    Subsystem() Subsystem
    Hash() [32]byte // SHA-256 of a canonical encoding of the section
}
```

**Network section**: Interfaces (device, VLAN parent and ID, IPv4 addresses, MTU, up/down), static routes with distance and priority (R-001.5), sysctls on managed Interfaces.

**Dataplane section**: logical Interfaces, the **effective Policy list per ordered pair of Interfaces** in the order of DM-42 (R-046.1), the classifier inputs already reduced to the form of `detailed-design/data-plane.md` §7 (LPM prefixes with rule bitmaps, port classes, service bitmaps), local-in (`allowAccess`, System Services, R-056, R-058), DNAT candidates, SNAT pools, rule names, and the timeouts of `System.session`. The Compiler computes the bitmaps, because the same pure code is the **reference classifier** of the fuzz-equivalence suite S3 (R-014.4). The Dataplane Driver only serialises the section into the bpf2go structs of the generation being built.

### 5.4 Drivers

```go
package driver

// Phase orders an apply across drivers (reconciliation.md §6.2).
type Phase int

const (
    PhaseAdd      Phase = iota + 1 // Network: create Interfaces and VLANs, add addresses and routes
    PhaseSwitch                    // Dataplane: build the inactive generation, self-check, flip
    PhaseServices                  // DHCP, DNS: swap configuration (0.2)
    PhaseRemove                    // Network: delete what is no longer configured
)

type Applied struct {
    Revision string
    Hash     [32]byte
}

type Driver interface {
    Subsystem() plan.Subsystem
    // Start opens the subsystem at daemon start. The Dataplane Driver loads the embedded
    // BPF objects or re-opens the pinned ones, attaches to every physical NIC and starts
    // watching for new NICs; it never detaches on Close (deployment.md §4).
    Start(ctx context.Context) error
    Close() error
    // Applied reports what is running now. The Data Plane reads it from the pinned
    // gen_header of the active generation (detailed-design/data-plane.md §2), so it
    // survives a Control Plane restart (R-033.1). The Network Driver keeps no
    // persistent state: after a restart it reports nothing applied, and the
    // Reconciler re-applies its section with the ensure semantics below.
    Applied(ctx context.Context) (Applied, error)
    // Begin checks a section and stages it with no visible effect.
    // A rejection here stops the apply before anything changes.
    Begin(ctx context.Context, s plan.Section) (Tx, error)
}

// Tx is one driver's part of one apply.
type Tx interface {
    // Step performs this driver's work for a phase; drivers with nothing to do return nil.
    Step(ctx context.Context, p Phase) error
    // Undo reverts this driver's work for one phase that Step completed.
    Undo(ctx context.Context, p Phase) error
}

// FactSource is implemented by the Network Driver.
type FactSource interface {
    Facts(ctx context.Context) (plan.Facts, error)
    // Changes signals that facts changed (link appeared, address changed): a Reconciler trigger.
    Changes() <-chan struct{}
}
```

The Dataplane Driver does in `Step(PhaseSwitch)` what `components.md` calls *Prepare* and *Commit*: it resolves names to ifindexes (which exist after `PhaseAdd`), fills the inactive generation, runs the self-check of `detailed-design/data-plane.md` §5, writes that slot's `gen_header` (revision and section hash) and switches to it by incrementing `gen_seq`.

Its `Undo(PhaseSwitch)`:

- does nothing if the flip did not happen (failure in the self-check: `detailed-design/data-plane.md` §5 step 7);
- flips back to the previous generation by **incrementing `gen_seq` again** (never by restoring the old number), so that Flows accepted by the rejected generation are re-classified at their next packet (ADR-0004);
- rebuilds the previous section into the inactive slot with the current ifindexes, then flips, when an Interface it references was recreated with a new ifindex.

**Network steps are idempotent** ("ensure" semantics): an existing link, address or route with the requested attributes counts as success (`EEXIST` is not an error), so re-applying after a restart is safe.

**The Dataplane section follows the Network section.** Ifindexes are not part of the compiled hash (VLANs created in `PhaseAdd` have none at compile time), so the Reconciler applies the Dataplane section whenever the Network section is applied, and after every fact-change trigger, even if its hash did not change.

### 5.5 Applier

```go
package apply

type Result struct {
    Applied    bool
    RolledBack bool
    Err        error // first error; nil when Applied
}

// Apply runs Begin on every driver with a section, then the phases in order,
// each phase across drivers in the fixed order network, dataplane, dhcp, dns.
// It records every completed (driver, phase) step. On failure it calls Undo on
// those steps in reverse order across drivers: a failed PhaseRemove is undone
// (devices restored) before the Data Plane flips back.
func Apply(ctx context.Context, drivers []driver.Driver, sections []plan.Section) Result
```

A failed `Undo` returns `errs.Degraded` (§6); the Reconciler then follows `reconciliation.md` §6.4 (§9).

## 6. Error model

```go
package errs

type Kind int

const (
    Invalid       Kind = iota + 1 // configuration rejected by the Validator: no retry
    Deterministic                 // apply rejected for a reason that will not change by itself: retry on new commit or fact change
    Transient                     // apply failed for a reason that may go away: retry with backoff
    Conflict                      // commit base is not HEAD and cannot be merged (R-021.5)
    Degraded                      // rollback failed, or repository unreadable (reconciliation.md §4 step 1, §6.4)
    Bug                           // a broken invariant, e.g. Compile failing on a valid tree
)

type Error struct {
    Kind      Kind
    Step      string         // "read", "validate", "compile", "apply", "rollback"
    Subsystem plan.Subsystem // empty when not driver-specific
    Issues    []diag.Issue
    Err       error
}
```

Drivers classify their own failures (a missing NIC is `Deterministic`, netlink `EBUSY` is `Transient`). Everything above passes `*errs.Error` through unchanged; the local API maps it to a status code (§7) and the CLI to an exit code (§8). In JSON, `kind` is the lower-case name (`"invalid"`, `"deterministic"`, `"transient"`, `"conflict"`, `"degraded"`, `"bug"`).

## 7. Local API (ADR-0020)

`/run/songbird/api.sock`, HTTP/1.1, JSON, owner `songbird`, group `songbird-admin`, mode `0660`.

| Route | Purpose | Success | Errors |
|---|---|---|---|
| `GET /v1/status` | `ReconcilerStatus` of `reconciliation.md` §9, plus per-driver applied revision and hash | `200` | — |
| `GET /v1/config?rev=<rev>` | Export: canonical files of a revision (default `HEAD`), `ETag: "<revision>"` | `200` `{"revision", "files": {path: content}}` | `404` unknown revision |
| `PUT /v1/config` | Apply: replace the whole configuration. Body `{"files": {path: content}}`. Header `If-Match: "<base revision>"`, or query `force=true` to replace `HEAD` without merging. Query `wait=<duration>` | `200` `{"revision", "result": "applied" \| "failed" \| "pending", "supersededBy", "status"}` | `400` malformed body or base; `404` unknown base revision; `409` conflict (R-021.5) with the current files and the diff; `422` validation issues, nothing committed; `428` neither `If-Match` nor `force` |

`PUT /v1/config` loads and validates the body first (the API-side validation of `components.md`): with a `diag.Error` issue it answers `422` with the issues and commits nothing. Otherwise the Config Manager commits, merging when the base is older than `HEAD` (§5.1). The handler then waits, through the Observer (`components.md` dependency rule 2), for the Reconciler to finish that revision or for `wait` to expire, and reports `applied`, `failed` (rolled back, with the error) or `pending` (still reconciling). Reconciliation always runs on the latest `HEAD` (§9): if a newer revision, which contains this one, is reconciled first, the result is that reconciliation's, with `supersededBy` set to its revision. The default `wait` is issue #27; 0.1 uses 30 s.

**Socket ownership**: systemd creates `/run/songbird` (`RuntimeDirectory=songbird`, mode `0755`, so members of `songbird-admin` can reach the socket inside). After `bind`, the daemon sets the socket's group to `songbird-admin` and its mode to `0660`; the group must be in the unit's `SupplementaryGroups=` for the daemon to be allowed to.

Errors use one body shape: `{"kind", "step", "subsystem", "message", "issues": [...]}`, the JSON form of `errs.Error`.

### 7.1 Sequence: `songbird apply`

The whole path of one apply, with the section that designs each step. The three `alt` blocks are the outcomes other than success; their exit codes are in §8.

```mermaid
sequenceDiagram
    autonumber
    actor Admin
    participant CLI as songbird apply (§8)
    participant API as Local API (§7)
    participant VAL as Validator (§5.2)
    participant CFG as Config Manager (§5.1)
    participant REC as Reconciler (§9)
    participant CMP as Compiler (§5.3)
    participant APP as Applier (§5.5)
    participant NET as Network Driver (§5.4)
    participant DP as Dataplane Driver (§5.4)

    Admin->>CLI: songbird apply ./config
    CLI->>CLI: Load + Format (canonical files, §4)
    CLI->>API: PUT /v1/config, If-Match: base from export (or force)
    API->>VAL: Validate(tree)
    alt Error issues
        VAL-->>API: issues
        API-->>CLI: 422 + issues, nothing committed
        CLI-->>Admin: file:line: rule: message, exit 1
    end
    API->>CFG: Commit(files, base, author from SO_PEERCRED)
    alt base is older than HEAD and the same file changed on both sides
        CFG-->>API: conflict: current files and diff
        API-->>CLI: 409
        CLI-->>Admin: exit 6
    end
    CFG-->>API: new revision
    CFG--)REC: new HEAD (subscription)
    API->>REC: WaitFor(revision, wait), through the Observer
    REC->>CFG: Read(HEAD)
    REC->>VAL: Validate(tree)
    REC->>CMP: Compile(tree, facts, revision)
    CMP-->>REC: Plan (hashed sections)
    REC->>REC: diff hashes with Driver.Applied
    REC->>APP: Apply(changed sections)
    APP->>NET: Begin(network section)
    APP->>DP: Begin(dataplane section)
    APP->>NET: Step(PhaseAdd): create links, addresses, routes
    APP->>DP: Step(PhaseSwitch): fill inactive generation, self-check, flip
    APP->>NET: Step(PhaseRemove): delete what is no longer configured
    alt a Step fails
        APP->>NET: Undo(PhaseRemove): restore removed devices
        APP->>DP: Undo(PhaseSwitch): flip back, gen_seq++
        APP->>NET: Undo(PhaseAdd): remove what was added
        APP-->>REC: rolled back, first error
        REC-->>API: status failed
        API-->>CLI: 200, result "failed" + error
        CLI-->>Admin: exit 4 (exit 7 if a rollback failed)
    end
    APP-->>REC: applied
    REC->>REC: write last-known-good
    REC-->>API: status in-sync at revision
    API-->>CLI: 200, result "applied"
    CLI-->>Admin: applied at revision, exit 0
```

If `wait` expires before the Reconciler reports on the revision, the API answers `200` with result `pending` and the CLI exits 5; the reconciliation carries on and `songbird status` shows its outcome.

## 8. CLI

| Command | Daemon needed | Does |
|---|---|---|
| `songbird validate <dir>` | No | Load and validate a directory; print issues as `file:line: rule: Kind/name: message (path)`, with `warning: ` before the rule for a warning; R-052 |
| `songbird apply <dir> [--wait 30s] [--base <rev>] [--force]` | Yes | Load `<dir>`, `PUT /v1/config` with the base read from `<dir>/.songbird/base` (written by `export`), or `--base`, or `--force`; print the result |
| `songbird status [--json]` | Yes | `GET /v1/status` |
| `songbird fmt <src> <dst>` / `songbird fmt --check <dir>` | No | The offline half of `export`: load and validate `<src>`, write it in canonical form into the empty or missing `<dst>`; with `--check`, write nothing and exit 1 if `<dir>` is not canonical (M1; R-020.1, R-020.7) |
| `songbird explain <dir> [--from <if>] [--to <if>] [--src <ip> --dst <ip> --service <s>]` | No | Say what happens to the first packet of a connection, which Policy decides and why the earlier ones do not (R-061). Without a packet: the RuleSets of every pair of Interfaces in evaluation order (R-046.3) |
| `songbird diff <old dir> <new dir>` | No | Say which new connections the second configuration opens, closes or translates differently (R-062) |
| `songbird test <dir>` | No | Check the configuration against the expectations of the user (R-063, §8.3) |
| `songbird lint <dir> [--strict]` | No | Report Policies and objects without effect (R-064, §8.4). Findings do not change the exit code; with `--strict` they give 1 |
| `songbird import opnsense <config.xml> <dir>` | No | Write the translated configuration into an empty or missing `<dir>` and print the report (R-065, §8.5) |
| `songbird export <dir> [--rev <rev>]` | Yes | `GET /v1/config`, write the canonical files into an empty `<dir>` and the revision into `<dir>/.songbird/base` (R-020.1, R-020.7) |
| `songbird serve` | — | Run the daemon (§2); used by the systemd unit only |

`apply` sends the canonical form of `<dir>` (`Format(Load(dir))`), so the repository only ever receives canonical files whatever layout the user keeps (ADR-0012 point 3). The usual cycle is `export` → edit → `validate` → `apply`: the base travels with the directory, so a concurrent change is merged or reported, never overwritten (R-021.5).

The commit author is the caller's uid (ADR-0020). Members of `songbird-admin` run the CLI **without `sudo`**; with `sudo` every commit is authored by root.

**Exit codes**, stable for scripts and CI:

| Code | Meaning |
|---|---|
| 0 | Success (for `validate`: no `diag.Error` issue; warnings allowed) |
| 1 | Configuration invalid (`Invalid`, or `422`) |
| 2 | Usage error, including `400`, `404` (unknown revision) and `428` (no base: run `export` first, or pass `--base` or `--force`) |
| 3 | Daemon unreachable (socket missing or permission denied) |
| 4 | Apply failed and rolled back (`failed`) |
| 5 | Committed, not applied within `--wait` (`pending`) |
| 6 | Conflict (`409`): the message lists the files changed on both sides |
| 7 | System degraded (rollback failed, or repository unreadable) |
| 8 | Internal error (`500`, kind `bug`) |

When `supersededBy` is set, the exit code is that of the newer revision's result, and the CLI says which revision was applied.

### 8.1 `songbird explain`

`internal/policy` follows the checks of the Data Plane in the same order (`dataplane.md` §5 to §7) and uses its drop reasons:

1. **Source check** (R-060): the route to the source must lead through the Interface where the packet arrives. DHCP to the firewall is exempt and is decided before everything else.
2. **DNAT candidate** (§7.4 there): if a `dnat` Policy translates the packet, everything after this uses the translated destination and port.
3. **The firewall itself**: `allowAccess`, `trustedHosts` and System Services decide, not the Policies.
4. **Route** to the destination.
5. **The effective Policy list**, then `intraZoneTraffic`, then Default Deny.

What the YAML does not say, the answer says too, as a note or as a question back:

- **Routes** come from the subnets of the Interfaces and the default gateways. If more than one Interface is possible (two uplinks), `--from` or `--to` must choose; they never replace a route. An address without a route is dropped, as in the Data Plane, and a note says that static routes are not in the schema yet.
- **Addresses given by DHCP** are unknown. `--dst wan` asks about the address of `wan`, whatever it is.
- **NAT** is explained as designed; the Data Plane translates from M4.

**Agreement with the Data Plane** is tested, not assumed: random configurations, written as YAML, go through `Explain` and through the reference classifier, the compiled tables (`TestExplainAgreesWithTheClassifier`) and the eBPF classifier in the kernel (`L1-CLASS-008`). The verdict and the deciding Policy must be the same.

### 8.2 `songbird diff`

`diff` compares what two configurations **do**, not their text. It is exact: it covers all 2^32 sources, 2^32 destinations and 2^24 services, without trying them one by one.

- **Ways.** Every ordered pair of Interfaces is one way. Connections to a published address and to the firewall itself are ways of their own, because the client does not see where they end.
- **Boxes.** On each way, a Policy is a box: a set of sources, one of destinations, one of services, and a result. The first box that contains a packet decides, as in the Data Plane.
- **Classes.** The edges of all boxes of both configurations cut each dimension into classes. Two addresses of one class are in the same boxes, so one comparison answers for the whole class. With 1,024 Policies that share nothing (the limit of ADR-0006), a comparison takes about 1.5 s.
- **Result.** Classes with the same change are joined again and written with the names of the configuration: "any except `k8s-api`".

What counts as a difference:

| | Difference? |
|---|---|
| Accepted by another Policy, same translation | No |
| Dropped for another reason | No |
| Same connection, other server or other source address | Yes, "translates differently" |
| A subnet moves to another Interface | Yes, for the traffic that meets other Policies now |
| A rule for an address without a route | No: the Data Plane drops such packets (R-060). Static routes are not in the schema yet, so this is also true for networks behind another router |
| An address given by DHCP in one of the two | Compared by name: "the address of wan" |
| Connections that are already open | Not looked at |

**Exactness is tested**: for random pairs of configurations, a packet is in the difference if and only if `Explain` gives two different answers, for random packets and for the corners of every reported difference (`TestDiffAgreesWithExplain`).

### 8.3 `songbird test`

An expectation names sources, destinations and services, by object name or by value, optionally the Interfaces, and a verdict.

- `accept` holds if **every** connection it names is accepted; `drop` holds if **none** is.
- It is checked with the boxes and classes of §8.2, so it is exact, not a sample.
- A failed expectation shows one connection that breaks it, with the answer of `Explain` for it.
- An expectation that names no possible connection (an empty group, a source to which no route leads) is an **error**: it would hold for the wrong reason.
- Exit codes: 0 when all hold, 1 when one fails or the configuration is invalid, 2 for a usage error.

The format of the expectations and where they live is open (§12, item 11): every YAML file under the configuration directory is part of the Configuration today, and an unknown `kind` is an error.

### 8.4 `songbird lint`

The Validator rejects what is wrong; `lint` reports what is valid and has no effect. A Policy of a Zone is in the effective list of many pairs of Interfaces, so it is reported only if the finding holds in **all** of them.

| Finding | Meaning |
|---|---|
| `never-decides` | Earlier Policies take every packet that this one matches. Also a `dnat` Policy whose translated packets an earlier Policy takes (DM-41) |
| `redundant` | Without the Policy, `Diff` reports no difference |
| `no-route` | No address of the source is behind an incoming Interface, or none of the destination behind an outgoing one |
| `unused-object` | No Policy, group or setting uses the object. Shipped objects are not reported |

A finding is a `diag.Issue` with severity `Warning`, printed like those of `validate`.

### 8.5 `songbird import opnsense`

```go
package opnsense

// Import translates an OPNsense configuration. It is pure. It fails only when the input is
// not an OPNsense configuration; what it cannot translate is in the Report.
func Import(config io.Reader) (*config.Tree, *Report, error)
```

- **Everything is accounted for.** Each Interface, VLAN, route, alias, filter rule and NAT rule of the source is either in the tree or in the Report, with the reason. A disabled rule becomes a disabled Policy.
- **Less rather than more.** A rule that has no exact translation becomes one that accepts less, or a disabled one, and the Report says so.
- **No secrets.** The importer reads a list of known sections and nothing else. Users, certificates, keys and VPN settings are named in the Report as "not imported", without their content.
- The result must pass the Validator; the CLI checks it before writing a file.

How the rules map is open (§12, item 12). OPNsense filters where a packet **enters** and knows no outgoing Interface, has floating and group rules with their own order, and keeps outbound NAT in a separate list; a RuleSet needs both sides and holds the NAT in the Policy.

## 9. Reconciler

Implements `reconciliation.md` as one goroutine.

- **Triggers** (§3 there) set a dirty flag through a buffered channel of size 1: new revision from `Store.Subscribe`, fact change from `FactSource.Changes`, retry timer, resync timer. One reconciliation runs at a time, always on the latest `HEAD` and facts.
- **Steps** read → validate → compile → diff (section hashes against `Driver.Applied`) → apply → status, as in §4 there.
- **Backoff** for `Transient`: 1 s doubling to 60 s; reset on success or new revision.
- **Resync**: every 5 min (issue #25 may change it).
- **Last known good**: the revision of the last successful apply, written atomically to `/var/lib/songbird/data/last-known-good`. At start, if `HEAD` fails, the Reconciler applies that revision's tree without committing (§7 there). After a failed `Undo` (state *degraded*) it schedules the same re-apply of the last known good revision, with the `Transient` backoff, until it succeeds (§6.4 there).

```go
package reconcile

type State string // "starting", "reconciling", "in-sync", "failed", "degraded"

type Attempt struct {
    At       time.Time
    Revision string
    Result   string // "applied", "failed" (always rolled back), "degraded", "no-op"
}

type Status struct {
    State          State
    DesiredCommit  string
    AppliedCommit  string
    LastAttempt    Attempt
    LastError      *errs.Error
    Drivers        map[plan.Subsystem]driver.Applied
}

type Reconciler interface {
    Run(ctx context.Context) error
    Status() Status
    // WaitFor blocks until the given revision, or a newer revision that contains it,
    // has been reconciled (applied, failed or degraded), or until ctx ends.
    WaitFor(ctx context.Context, rev string) (Status, error)
}
```

## 10. Runtime files

| Path | Written by | Content |
|---|---|---|
| `/var/lib/songbird/config/` | Config Manager only | Git repository (ADR-0001) |
| `/var/lib/songbird/data/last-known-good` | Reconciler | One revision id |
| `/var/lib/songbird/log/flows.jsonl` | Event Collector | Flow Events, one JSON object per line (R-026); rotation is R-029 (0.3) |
| `/run/songbird/api.sock` | Local API | Socket (ADR-0020) |
| `/sys/fs/bpf/songbird/` | Dataplane Driver | Pinned maps and links (`detailed-design/data-plane.md` §5) |

## 11. Testing hooks

| Test | Level | How |
|---|---|---|
| Validator against the corpus | L1-VALID (S1) | `validate` + `schema/examples/`, expected rule ID per invalid case (issue #65) |
| Export → import → export on the corpus: same objects, byte-identical files (R-020.1); one file per object in the layout (R-020.7); import of the export as one multi-document file and as a flat directory gives the same files | L1-VALID | `config` (`TestRoundTripOfTheValidCorpus`, `TestImportAcceptsAnyLayout`) |
| Canonical bytes of sample objects written down; awkward text (`yes`, `010`, dates, newlines, quotes) survives | L1-VALID | `config` (`TestCanonicalBytes`, `TestAwkwardTextSurvives`) |
| Compiler determinism and DM-42 order | L1-CFG | Golden files: tree → Plan, compared byte for byte |
| Reference classifier = BPF classifier | L1-CLASS (S3) | Compiler output fed to both, ≥ 10⁶ packets (R-014.4) |
| Applier phases and rollback | L1-CFG | Fake drivers failing at each phase (`reconciliation.md` §12) |
| Reconciler coalescing, backoff, last known good | L1-CFG | Fake Store, fake Applier, fake clock |
| Local API and CLI exit codes | L1-CFG | `httptest` over a temporary Unix socket |
| Atomic apply, `kill -9`, re-attach | L2-CFG (S7) | netns + CI-bpf (ADR-0019) |

Fakes live next to their interface (`driver/drivertest`, `configstore/storetest`), so every package tests against the same doubles.

## 12. Open items

| # | Item | Blocks | Tracked in |
|---|---|---|---|
| 1 | ~~YAML library (positions + quoting control)~~ Resolved in #63: `go.yaml.in/yaml/v3` (§4.2) | — | #63 |
| 2 | ~~Type generator, generated code committed or rebuilt~~ Resolved in #62: hand-written types, conformance test (§4.1) | — | #62 |
| 3 | Import linter | M1 CI | #61 |
| 4 | Default `wait` of apply | M3 API | #27 |
| 5 | ~~Behaviour with no configuration at first start (SSH lockout)~~ Resolved in #41 (Project Plan 0.2.11-draft, PR #119) | — | #41 |
| 6 | Syntax of `InterfaceAddresses` references | M3 Compiler | #14 |
| 7 | Resync interval and drift alert threshold | M3 Reconciler | #25 |
| 8 | Netlink operations that are not reversible | M3 Network Driver | #30 |
| 9 | Ownership of unmanaged Interfaces | M3 Network Driver | #28 |
| 10 | Separate processes for Alerting/UI | 0.3 | #43 |
| 11 | Format and place of the expectations of `songbird test` (§8.3) | M2b | #154 |
| 12 | Translation of OPNsense rules into RuleSets (§8.5) | M2b | #155 |
| 13 | `gateway` of an Interface next to a StaticRoute to `0.0.0.0/0` (domain model, open questions) | M2b | #153 |
| 14 | Who obtains the address of an Interface with `mode: dhcp`: the schema accepts it, no requirement or component covers it | M3 Network Driver | #171 |

---

## 13. Change log

| Version | Date | Author | Summary |
|---|---|---|---|
| 0.1.7-draft | 2026-12-23 | Hermes (for Agos review) | Issue #61: import rules enforced by `depguard` in `.golangci.yml` (§3). |
| 0.1.8-draft | 2026-12-25 | Hermes (for Agos review) | The Dataplane Driver switches generation with `gen_seq` alone (data-plane DD §5). |
| 0.1.9-draft | 2026-12-25 | Hermes (for Agos review) | `songbird explain` (R-061, §8.1): new package `internal/policy`; the Compiler has a first step that needs no runtime facts, `NewModel` (§3, §5.3). |
| 0.1.10-draft | 2026-12-25 | Hermes (for Agos review) | `songbird diff` (R-062, §8.2). |
| 0.1.11-draft | 2026-12-28 | Hermes (for Agos review) | Design of `songbird test`, `lint` and `import opnsense` (R-063 to R-065, §8.3 to §8.5), package `internal/importer` (§3), open items 11 to 14 (§12). |
| 0.1.6-draft | 2026-12-13 | Hermes (for Agos review) | `Format` implemented and specified in §4.3; `songbird fmt` (§8); round-trip tests (§12). |
| 0.1.5-draft | 2026-12-13 | Hermes (for Agos review) | Issue #65: corpus is suite S1 in `go test`; the Python prototype is retired (§3). |
| 0.1.4-draft | 2026-12-13 | Hermes (for Agos review) | Issue #64: semantic layer; `Tree` is typed, with `Origin` per object and `BuildTree` (§4.1, §4.2); shipped objects added by `BuildTree`; `Semantic` and `Documents` (§5.2). |
| 0.1.3-draft | 2026-12-13 | Hermes (for Agos review) | Issue #63: YAML library decided (§4.2); loading split into `LoadDocuments` and `Load` (§4.2); schema layer API and finding format (§5.2, §8); open item 1 resolved (§12). |
| 0.1.2-draft | 2026-12-13 | Hermes (for Agos review) | Issue #62: the types of `config/v1alpha1` are hand-written and checked against the schema by a test instead of generated (§3, §4.1, §12). |
| 0.1.1-draft | 2026-12-02 | Claude (for team review) | Fixes from an independent review: predefined objects stored in the repository and exported (§4.1); merge on an older base, `409` with diff, `428` without base, base file written by `export` (§5.1, §7, §8); API reads status and waits through the Observer (§3, §7); driver lifecycle `Start`/`Close`, NIC watcher, idempotent network steps (§2, §5.4); per-phase `Undo` in reverse order across drivers, `gen_seq` bump on flip-back, Dataplane re-applied after Network changes (§5.4, §5.5); `gen_header` with section hash added to the data-plane DD; reference classifier in M2 (`compile/classify`); superseded revisions in `WaitFor`; `internal/preflight`; socket ownership; exit codes 2 and 8 completed; ADR-0008 path for a newer repository. |
| 0.1.0-draft | 2026-12-02 | Claude (for team review) | First version for issue #60: 0.1 scope, single process, module and package layout with import rules, configuration model and loader, Go signatures of Config Manager, Validator, Compiler/Plan, drivers and Applier, error model, local API (ADR-0020), CLI and exit codes, Reconciler, runtime files, testing hooks, open items. |
