# Songbird – Test Plan

| | |
|---|---|
| **Document** | TP – Test Plan |
| **Version** | 0.1.17-draft (v0, updated through milestone M2) |
| **Status** | Draft for team review |
| **Inputs** | RA (`docs/requirements-analysis.md`, verification column), Project Plan §9, `docs/architecture/dataplane.md`, `schema/` corpus |
| **Maintained** | This document starts at M0 and is updated in the same milestone that adds a behaviour (Project Plan §9). The matrix never lags the code. |

---

## 1. Purpose and scope

This plan defines how Songbird is verified: the test levels, the test-ID convention, the traceability matrix, the environments, the entry/exit criteria, and the suites that must exist for release 0.1.

The Requirements Analysis assigns every requirement exactly one primary verification method (RA §4.4). This plan does not repeat the requirement list: it defines the *machinery* that turns those per-requirement criteria into executable, reproducible, CI-enforced tests, and the rules that decide when a release may ship.

Out of scope for v0: the System/acceptance suite for the Web UI (0.2+) and the appliance image (0.3+), performance *targets* (measured at M5, targets proposed to the RA afterwards), and fuzzing infrastructure beyond the classifier-equivalence fuzz already required by R-014.4/R-046.1.

---

## 2. Test levels

The six RA methods map to four executable levels plus two review gates. A requirement is *done* only when its primary level passes in CI (or, for I/A, its checklist is signed in the PR).

| Level | RA code | What it is | Infrastructure | Lives in | 0.1? |
|---|---|---|---|---|---|
| **L1 Unit** | T-U | Single component in isolation: Go packages, the eBPF classifier via `BPF_PROG_TEST_RUN` with gopacket-built packets, the schema validator against its corpus. | `go test`; `cilium/ebpf` prog `.Run()`; gopacket | `*_test.go`, `testdata/`, `schema/examples/` | Yes |
| **L2 Integration** | T-I | Real kernel networking across components: client – songbird – server in Linux network namespaces with veth pairs; real TCP/UDP/ICMP traffic, DNAT/SNAT, VLAN. | Go test helper building netns topologies; privileged CI runner | `test/integration/` | Yes |
| **L3 System** | T-S | End-to-end scenarios on a full installation/VM, UI included (browser automation, Playwright). | Packer/VM scripts; Playwright | `test/system/` | No (0.2/0.3) |
| **L4 Performance** | T-P | Throughput, latency, session scale against numeric targets. | pktgen in netns (CI smoke); TRex on the reference platform (release numbers) | `test/bench/` | Smoke at M5 |
| **L5 Inspection** | I | Document/code/config review against a checklist (constraints, ADR conformance). | PR template checklists | `.github/PULL_REQUEST_TEMPLATE.md` | Yes |
| **L6 Analysis** | A | Reasoning/static checks for properties not observable at runtime (crypto parameters, hash-chain design). | Checklist + tooling (`govulncheck`, hash inspection) | PR template; CI security job | Yes |

### 2.1 Level rules

1. **Tests precede code** for the level the requirement belongs to: the test case (or at least its failing skeleton) is written in the same PR as the implementation it verifies.
2. **Flaky tests are release blockers**, not tolerated debt: an L2 test that fails intermittently is either fixed, quarantined with a linked issue and a deadline of one milestone, or the release waits.
3. **No mocks in L2**: namespaces, veth, and the real kernel stack are the point; a simulated kernel would test the simulation.
4. **Corpus discipline for the validator** (L1): every schema or semantic rule change adds one valid object and one invalid case; the two corpora are the contract (RA R-020.2, R-052).

---

## 3. Test-ID convention

Every test case has a stable identifier, used in code annotations, the traceability matrix, and CI logs.

```
<L1|L2|L3|L4>-<AREA>-<NNN>
```

| AREA | Covers |
|---|---|
| VALID | Schema + validator (WBS 2) |
| PARSE | Data-plane parser |
| CLASS | Classifier / RuleSet evaluation |
| CT | Connection tracking |
| FWD | Forwarding and filtering across Interfaces (stateful TCP/UDP/ICMP, VLAN, PMTUD) |
| LOCALIN | Local-in enforcement (`allowAccess`, strict owner rule, System Services, DHCP, local fragments) |
| NAT | SNAT/DNAT (TC) |
| EVENT | Events, traffic log, counters |
| CFG | Loader, compiler, apply, rollback |
| POLICY | Policy tool: `explain`, `diff`, `test`, `lint`, `import` |
| NET | Netlink, interfaces, routing |
| SYS | System services (DHCP/DNS/NTP) |
| AUTH | Auth, audit, UI security (0.3+) |
| UI | Web UI (0.2+) |
| PERF | Performance |
| REL | Packaging, update, recovery |

Examples: `L1-VALID-007` (validator rejects nested groups), `L2-NAT-003` (DNAT with port translation), `L2-CT-001` (stateful reply admitted).

**Rules:**
- IDs are never reused; a removed test keeps its ID in the matrix as *withdrawn*.
- In Go: the ID is the test function suffix — `func TestNAT_DNATPortTranslation_L2_NAT_003(t *testing.T)`.
- Requirement linkage is an annotation on the test: `// Verifies: R-003, R-045.1`. One test may verify several requirements; a requirement may be verified by several tests.

---

## 4. Traceability matrix

The matrix is **generated**, never edited by hand: the CI workflow `matrix` runs `scripts/traceability.py`, which scans the Go tests for `// Verifies: R-…` annotations (on the comment of the test function they describe), cross-references the RA table, takes the result of each test from `go test -json` of the same run, and writes, per requirement: ID, priority, whether it is in the 0.1 scope (Project Plan §2.2), primary method, the tests with their last result, and the state. It is published in two places, and not committed, so it cannot lag or conflict (open item 4 below): as the job summary and artifact `traceability-matrix` of the `matrix` workflow (which also fails on `red` and on a wrong annotation), and as the generated page [Traceability Matrix](generated/traceability-matrix.md) on the documentation site (not committed to Git; `docs` regenerates it on every push to `main` and builds it on every PR without publishing). A requirement has exactly one primary method (RA §4.4), but some also name a unit-test half (e.g. R-012.3: T-I, plus a validator test of the MAC Address as Destination). A test of that half is annotated `Verifies-part:` instead of `Verifies:`; the requirement then shows `partial` and is not counted as covered, so that a unit test cannot hide that the integration or system test is missing. Besides the function-level annotation, a case of the validator corpus declares the requirements it verifies in a `# Verifies: R-…` line of its `expected` file; it counts as the subtest `L1-VALID-0NN` of `TestS1InvalidCases` and shows with that ID. The matrix lists each test as package and function name, which carries the test ID when the function follows the convention of §3. An annotation that names an unknown requirement, or is not on a test function, fails the job.

| Matrix state | Meaning | Rule |
|---|---|---|
| `covered` | ≥ 1 test annotated with the requirement, green in the last `main` run | — |
| `red` | tests exist, failing on `main` | Release blocker, any release |
| `uncovered` | no test annotated | **Release blocker for Must requirements at 1.0**; for 0.1, the 0.1-scope Must set (Project Plan §2.2) must be fully covered at M5 |
| `withdrawn` | requirement withdrawn from the RA | Kept for history |

**Enforcement ramps with the milestones.** `red` fails the pipeline from the moment the matrix job exists (M1). `uncovered` for a Must requirement in the current release scope is *reported* only until M5, and is blocking on `main` and on the release tag from M5 onwards (Project Plan §2.2); before that, a requirement whose milestone has been delivered must not be `uncovered` (checked at each milestone gate).

---

## 5. Environments

| Env | What | Used by | Status |
|---|---|---|---|
| **CI-fast** | GitHub `ubuntu-latest`, unprivileged Go toolchain, `golangci-lint`, corpus | L1 (non-BPF), L5/L6 CI parts | Active (the `go` workflow) |
| **CI-bpf** | GitHub-hosted Ubuntu runner, tests run as root with `sudo` (CAP_BPF, CAP_NET_ADMIN, bpffs, modules). Kernel not pinned: whatever the runner image ships ([ADR-0019](../adr/0019-ci-runner-for-privileged-tests.md) records the kernel measured), checked against the floor and recorded by `test/env` | L1 (BPF), L2, on every PR and push to `main` | Active (the `ci-bpf` workflow) |
| **CI-target** | Scheduled job on `main`: the CI-bpf suites in a nested VM (virtme-ng, `--disable-microvm`) booting the current Debian 13 kernel package, the 0.1 target of ADR-0013 | L1 (BPF), L2, nightly | Active (the `ci-target` workflow); removed when the 0.1 target changes |
| **Bench** | Reference platform (C-003) in the Proxmox lab: bare metal or pinned VM with PCIe passthrough, TRex/pktgen, kernel per ADR-0013. Self-hosted runner, triggered manually or on schedule on `main` only, never by pull requests (ADR-0019) | L4 | Pending ADR-0007/0013; needed by M5 |
| **VM lab** | Packer-built VM of the appliance image; Playwright | L3 | 0.3 |

Environment prerequisites are code: a `test/env` check runs first in every job and fails fast with the missing capability named (kernel version ≥ 6.6 per ADR-0013, CAP_BPF, `iproute2`, TRex). It also prints the kernel release in the job log and summary, because the CI-bpf kernel follows GitHub's runner image (ADR-0019).

Privileged test files carry the `//go:build bpf` build tag so CI-fast (`go test ./...`) skips them automatically while CI-bpf compiles them with `-tags bpf` and runs the resulting test binaries under `sudo`.

No performance number comes from CI-fast, CI-bpf or CI-target: hosted machines are not homogeneous (the spike for ADR-0019 measured the same XDP test-run at 9 and 41 ns per packet in one run). T-P results come from Bench only.

---

## 6. Suites required for release 0.1

Each suite maps to the 0.1 exit criteria (Project Plan §2.2). "Owner" = the milestone that delivers it.

| # | Suite | Level | Content (headline tests) | Owner | Exit criterion |
|---|---|---|---|---|---|
| S1 | **Validator corpus** | L1-VALID | every valid object of `schema/examples/valid/` accepted; every case of `schema/examples/invalid/` rejected with the findings of its `expected` file, rule ID included (corpus and format described in [`schema/README.md`](../schema/README.md)); round-trip export→import→export (R-020.1; `config.Format`, tested on the valid tree) | M1 | 1 |
| S2 | **Parser** | L1-PARSE | Well-formed and malformed packets: IHL>5, fragments, VLAN single/double tag, extension headers (0.2 prep), ARP/NDP exceptions | M2 | 2 |
| S3 | **Classifier** | L1-CLASS | First-match semantics, Zone specificity order (R-046.1), empty RuleSet = explicit deny, **fuzz equivalence**: eBPF vs reference Go classifier on ≥ 10⁶ random packets × rule sets, plus RuleSets of up to 1,024 rules across all 16 bitmap words (R-014.4); every IP protocol (`L1-CLASS-007`); `songbird explain` gives the same answers as the kernel (`L1-CLASS-008`, R-061) | M2 | 2, 6 |
| S4 | **Conntrack** | L1-CT + L2-CT | TCP state machine, SYN-map separation under SYN flood, full table (`L1-CT-07x`, ADR-0023), RELATED for ICMP errors, timeouts, sweeper (`L1-CT-08x`) | M2 | 2 |
| S5 | **Forwarding & filtering** | L2 | Stateful TCP/UDP/ICMP across two Interfaces + VLAN; unsolicited inbound dropped and logged; no way around the Policies (`L2-CLOSED`); false source addresses (`L2-SRC`, R-060); VLAN tags visible to XDP (`L2-TAG`); packets that XDP did not accept do not leave (`L1-EGR`, `L2-EGR`); route and Policy changes under an active Flow (`L2-ACT`); more connections than the table can hold (`L2-FULL`); PMTUD (R-045.x, R-033, R-026) | M2 | 2 |
| S6 | **NAT** | L2-NAT | Masquerade, SNAT pool, DNAT with/without port translation (single port and port range), DNAT and SNAT on one Flow (`both`), traffic sent directly to the internal address not matched by the `dnat` Policy, reply translation, checksum with offloads on/off | M4 | 3 |
| S7 | **Apply & resilience** | L2-CFG | Atomic apply with deliberately broken block → byte-identical rollback (R-020.6); `kill -9` keeps forwarding, restart re-attaches to pinned maps | M3 | 4, 5 |
| S8 | **Benchmark smoke** | L4-PERF | pktgen in netns: pps/latency/session-scale report; numbers proposed to RA R-047…R-049 | M5 | 7 |
| S9 | **Policy tool** | L1-POLICY | `explain` and `diff` against each other and against the reference classifier (R-061, R-062); expectations that hold, that fail and that name no connection (R-063); one sample per `lint` finding, and no `diff` after removing a reported Policy (R-064); OPNsense samples with expected tree and report, planted secrets, blocked connections (R-065) | M2b | exit gate of M2b |

S3's fuzz and S5's PMTUD are the two suites most likely to surface design bugs; schedule them early in their milestones.

---

## 7. Entry and exit criteria

### Per level (when a suite may start)
- **L1**: the package/program skeleton compiles; for BPF, the toolchain pins clang and `cilium/ebpf` versions (ADR-0013 input).
- **L2**: S1 green; the netns helper exists and is itself tested (it creates and tears down topologies deterministically).
- **L4**: L2 green; the traffic generator is calibrated (known-good run against the loopback reference).
- **L5/L6**: a checklist exists in the PR template for the artifact type being reviewed.

### Per release (0.1)
1. All suites S1–S9 green on `main` and on the release tag, on both CI-fast and CI-bpf.
2. Matrix: every Must requirement of the 0.1 scope `covered`; zero `red`.
3. Benchmark report attached to the release notes, with the reference platform named.
4. Zero open flaky-test quarantines older than one milestone.

---

## 8. Defects, regressions, data

- **Defects** are GitHub issues labelled `type/bug` + the AREA of §3, linked to the failing test ID; the fix PR must reference the issue and add or strengthen a test that reproduces the failure first.
- **Regressions**: every bug fix lands with its reproduction as a permanent test in the suite of the failing level.
- **Test data**: packet fixtures as gopacket builders in code (no opaque binaries); YAML fixtures in `testdata/`; the schema corpus doubles as validator fixtures and UI export fixtures. Traffic for L2 is generated (no pcaps in Git) except for the malformed-packet set, which is kept as hex with a comment per packet.
- **CI surfaces**: JUnit XML from every level; the matrix job and benchmark report are build artifacts attached to each `main` run.

---

## 9. Roles and calendar

| Milestone | Test work besides the suites |
|---|---|
| M0 | This plan reviewed; netns helper designed |
| M1 | S1 in CI; matrix job live (annotations parsed, even if mostly `uncovered`); CI-bpf workflow with the `test/env` preflight (ADR-0019) |
| M2 | `L1-CFG` map-load test in M2-01 (loads every BPF map with its declared type and key/value sizes on CI-bpf, failing on invalid `ARRAY` keys or struct-size drift); S2–S5; fuzz equivalence running nightly if too slow for per-PR; CI-target nightly job with the first L2 suite |
| M2b | S9; the GitHub Action tested by pull requests on this repository (R-066) |
| M3 | S7 |
| M4 | S6 |
| M5 | S8 on the Bench self-hosted runner; release gate §7 enforced on the tag |

The person who ships a feature writes its tests; the other person reviews both. The matrix is the single source of truth for "are we done".

---

## 10. Open items

| # | Item | Needed by |
|---|---|---|
| 1 | ~~CI-bpf runner choice (GitHub-hosted sudo vs self-hosted Proxmox) — plan decision #7~~ Resolved by [ADR-0019](../adr/0019-ci-runner-for-privileged-tests.md) | M1 |
| 2 | Reference platform + kernel (ADR-0007, ADR-0013) | M5 |
| 3 | ~~Fuzz budget: per-PR subset vs nightly full run~~ Resolved (M2-03, #108): the full 1 024 000-packet equivalence suite (`L1-CLASS-005`) runs on every PR in `CI-bpf` | M2 |
| 4 | ~~Traceability publication target: generated markdown vs docs site~~ Resolved (#66): the docs site page, regenerated by the `docs` workflow, and the artifact of the `matrix` workflow; nothing committed | M1 |

---

## 11. Change log

| Version | Date | Author | Summary |
|---|---|---|---|
| 0.1.0-draft | 2026-10-21 | Hermes (for team review) | v0 for milestone M0: levels, test-ID convention, traceability matrix, environments, 0.1 suites S1–S8, entry/exit criteria, defect rules, calendar. |
| 0.1.1-draft | 2026-10-23 | Hermes (for team review) | Review fixes: added the FWD area (used by suite S5); matrix enforcement now ramps (red from M1, uncovered Must blocking from M5), removing the contradiction with the M1 "mostly uncovered" state; `test/env` kernel floor tied to ADR-0013. |
| 0.1.2-draft | 2026-12-02 | Claude (for team review) | ADR-0019 (#38): CI-bpf defined as GitHub-hosted with `sudo`; new CI-target nightly environment (Debian 13 kernel in a nested VM); Bench on a self-hosted Proxmox runner, never on pull requests; `test/env` records the kernel release; no performance numbers from hosted runners; §9 calendar updated; open item 1 closed. |
| 0.1.3-draft | 2026-12-13 | Hermes (for Agos review) | S1 is run by `go test`: each invalid case declares its findings in an `expected` file; case NN is test `L1-VALID-0NN`; CI-fast is the `go` workflow (#65). |
| 0.1.4-draft | 2026-12-13 | Hermes (for Agos review) | S1 includes the round trip: `config.Format` and its tests exist (#65 follow-up). |
| 0.1.5-draft | 2026-12-13 | Hermes (for Agos review) | Traceability matrix job live (#66): `scripts/traceability.py`, workflow `matrix`; publication target decided (§4, open item 4). |
| 0.1.6-draft | 2026-12-13 | Hermes (for Agos review) | The matrix is published on the documentation site; corpus cases declare the requirements they verify (§4); more tests annotated. |
| 0.1.7-draft | 2026-12-14 | Hermes (for Agos review) | Matrix state `partial` and annotation `Verifies-part:` (§4). |
| 0.1.8-draft | 2026-12-15 | Hermes (for Agos review) | S6 covers DNAT port ranges, `both` and the post-translation match of [ADR-0021](../adr/0021-dnat-matched-after-translation.md). |
| 0.1.9-draft | 2026-12-22 | Agos (post-M2 audit) | Closed open item #3: full 1 024 000-packet fuzz equivalence (`L1-CLASS-005`) runs per PR on `CI-bpf`. |
| 0.1.10-draft | 2026-12-23 | Hermes (for Agos review) | S3 fuzz equivalence also covers RuleSets of up to 1,024 rules and all 16 bitmap words (`L1-CLASS-006`). |
| 0.1.11-draft | 2026-12-25 | Hermes (for Agos review) | S5 covers the paths where XDP does not reach a Policy (`L2-CLOSED-001` to `012`). |
| 0.1.12-draft | 2026-12-25 | Hermes (for Agos review) | S5 covers the source check (`L2-SRC`, R-060). The VLAN of the test network carries its tag in the packet (`txvlan off`); before, XDP took it for untagged LAN traffic. |
| 0.1.13-draft | 2026-12-25 | Hermes (for Agos review) | S5 checks that attaching switches off the offloads that hide VLAN tags (`L2-TAG`). |
| 0.1.14-draft | 2026-12-25 | Hermes (for Agos review) | S5 covers the egress check (`L1-EGR`, `L2-EGR`) and changes under an active Flow (`L2-ACT`). |
| 0.1.15-draft | 2026-12-25 | Hermes (for Agos review) | S4 and S5 cover a full connection table (`L1-CT-07x`, `L2-FULL`). |
| 0.1.16-draft | 2026-12-25 | Hermes (for Agos review) | S4 covers the sweeper (`L1-CT-08x`); `L2-FULL` covers how it makes room. |
| 0.1.17-draft | 2026-12-28 | Hermes (for Agos review) | Area `POLICY` and suite S9 for the policy tool (milestone M2b). |
