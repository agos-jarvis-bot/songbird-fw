# ADR-0019: Privileged tests run on GitHub-hosted runners; benchmarks on the Proxmox lab

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-02 |
| Deciders | Songbird team |
| Related | Test Plan §5 (CI-bpf, Bench), §9, §10 item 1; Project Plan §11 decision 7; issue #38; ADR-0007, ADR-0013, ADR-0016; spike `spikes/38-ci-runner` (branch `spike/38-ci-runner`) |

## Context

Two test levels need privileges a normal CI job does not have (Test Plan §2, §5):

- **L1 BPF**: eBPF programs run with `BPF_PROG_TEST_RUN` (CAP_BPF or root).
- **L2 integration** (suites S4–S7): netns and veth topologies with real traffic, VLAN, NAT, maps pinned on bpffs (CAP_NET_ADMIN, kernel modules such as `8021q`).

The runner also decides which kernel the tests exercise. ADR-0013 sets a floor of 6.6 (TCX) and Debian 13 (6.12) as the 0.1 target; in the longer term Songbird ships its own kernel and intends to stay as recent as possible (7.x and later).

A spike (issue #38, 2026-12-01) ran 18 probes, 12 of them required, on each candidate: kernel ≥ 6.6, BTF, privileges, bpffs pin and reopen, verifier, XDP and TC `PROG_TEST_RUN`, a client – fw – server netns topology, XDP native and generic attach with real traffic, TCX ingress and egress, 802.1Q VLAN.

| Environment | Kernel | Required probes | Job time |
|---|---|---|---|
| GitHub-hosted `ubuntu-latest` (Ubuntu 26.04) | 7.0.0-azure | 12/12 | 31 s |
| GitHub-hosted `ubuntu-24.04` | 7.0.0-aws | 12/12 | 120 s |
| GitHub-hosted + nested VM (virtme-ng), Debian 13 kernel | 6.12.117 | 12/12 | 64–85 s |
| GitHub-hosted + nested VM (virtme-ng), Ubuntu mainline | 6.6.0 | 12/12 | 80 s |
| Self-hosted on Proxmox | — | not measured | — |

Other findings: the hosted kernel is chosen by GitHub and changes with the runner image (both images moved to 7.0); hosted machines are not homogeneous (AWS and Azure in the same run, XDP test-run 9 vs 41 ns per packet); the nested VM only boots on QEMU's standard PC machine (`vng --disable-microvm`): on the default `microvm` machine every kernel stopped right after `ACPI: Core revision`. A first attempt with `vimto` + `cilium/ci-kernels` hung at boot and was dropped.

## Options considered

| Option | Pros | Cons |
|---|---|---|
| **A. GitHub-hosted with `sudo`** | Free for a public repository; a clean VM per job; no maintenance; safe with pull requests from forks; recent kernel (7.0 today) | Kernel chosen by GitHub and moving; machines not homogeneous, useless for performance numbers |
| **B. Self-hosted on the Proxmox lab** | Kernel chosen by us; PCIe passthrough for native XDP on real NICs | Running code from forks on our hardware; maintenance by a 2-person team; a lab outage leaves `main` unverified |
| **C. GitHub-hosted + nested VM with a pinned kernel** | Tests the exact kernels of ADR-0013 (6.6, 6.12); free and fork-safe like A | 35–55 s more per job; one more moving part (virtme-ng, the `--disable-microvm` constraint) |
| **D. Hybrid** | Proxmox only for work that needs hardware | Two environments to keep working |

## Decision

1. **CI-bpf is GitHub-hosted (option A).** Every pull request and every push to `main` runs L1 BPF and L2 directly on a GitHub-hosted Ubuntu runner, with `sudo`. We do not pin the runner's kernel: following a recent kernel is intended, because Songbird will ship its own kernel and aims at the newest one it can.
2. **Bench is the Proxmox lab (option B), never on pull requests.** L4 benchmarks (TRex, native XDP on passthrough NICs, ADR-0007) run on a self-hosted runner in the Proxmox lab, triggered only manually or on a schedule on `main`, never by `pull_request` events. No code from forks reaches the lab.
3. **The 0.1 target kernel is still exercised, nightly.** While 0.1 ships as a `.deb` on Debian 13 (ADR-0013), a scheduled job on `main` runs the L1 BPF and L2 suites in a nested VM with the current Debian 13 kernel package (virtme-ng, always with `--disable-microvm`, as in the spike). A failure there is a release blocker for 0.1, like any `red` test (Test Plan §4). The job is removed when the 0.1 target changes.
4. **The kernel is checked and recorded.** The `test/env` preflight (Test Plan §5) runs first in every CI-bpf job, fails if the kernel is below the floor of ADR-0013, and prints the kernel release in the job log and summary.
5. We do **not** register a self-hosted runner for pull requests, and we do not pin GitHub's runner image to keep an older kernel.

## Consequences

**Positive**

- No infrastructure to maintain for per-PR testing; the bus factor (risk R2) is not raised.
- The Proxmox lab is never exposed to code from forks.
- Pull requests are tested on a kernel at least as recent as the one Songbird intends to ship.
- The 0.1 target (Debian 13, 6.12) is still verified every night, at no cost.

**Negative**

- A kernel change on GitHub's side can break or fix a test with no change in our code. The preflight and the recorded kernel release make this visible; it is accepted as the price of following recent kernels.
- A regression that only appears on 6.12 is found by the nightly job, up to a day after the merge, not on the pull request.
- No performance number may come from a hosted runner (non-homogeneous machines); all T-P results come from the Bench environment.

**To verify**: the nightly job is created together with the first L2 suite (M2-05); the self-hosted Bench runner is set up before M5.

**Documents changed**: Test Plan §5, §9, §10 (CI-bpf and Bench environments defined, open item 1 closed); Project Plan §11 (decision 7 resolved).
