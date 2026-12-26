# Graph Report - songbird-fw  (2026-12-26)

## Corpus Check
- 472 files · ~223,987 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 91 file(s) not represented in the graph (top: (none) 85, .o 5, .css 1)

## Summary
- 4985 nodes · 8160 edges · 442 communities (404 shown, 38 thin omitted)
- Extraction: 95% EXTRACTED · 5% INFERRED · 0% AMBIGUOUS · INFERRED: 384 edges (avg confidence: 0.86)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `fd7ad2c6`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Project Documents and ADR Index
- Data Plane Internals
- re
- Control-Plane Components
- Conntrack and Packaging
- System Services and Management
- Policy Classifier and DNAT
- XDP/TC Pipeline Stages
- control-plane.md
- Atomic Apply and Generations
- adr/README.md
- eBPF Runtime and Observability
- Network Object Model
- v1alpha1/types.go
- Validator Corpus
- Requirements and MoSCoW
- Address Constraints
- Domain Model Docs
- Service Model
- Crash Recovery Timing
- deploy
- HA Future Component
- IDS/IPS Future
- BGP Future
- Threat Feeds Future
- Status Provider
- Per-CPU Counters
- Proxmox Lab
- AddressGroup Object
- Color Object
- ConfigObject Base
- DHCP Reservations
- Interface Addresses
- ServiceGroup Object
- ADR Lifecycle
- Reconciler Status
- Runtime Facts
- Constraints
- Excluded Requirements
- Open Issues
- testing.T
- schema.go
- LoadDocuments
- lan1
- steps
- traceability.py
- checker
- with
- semantic_test.go
- steps
- Tree
- build_docs.py
- spec
- rules
- steps
- 67-dhcp-reservation-outside-subnet/system.yaml
- 68-dhcp-reservation-duplicate-mac/system.yaml
- rules
- Fixture
- DNS
- ObjectName
- rules
- rules
- 66-dhcp-gateway-outside-subnet/system.yaml
- rules
- rules
- Songbird – Control Plane, Detailed Design
- rules
- rules
- rules
- 46-dhcp-range-outside-subnet/system.yaml
- rules
- rules
- 64-dhcp-range-reversed/system.yaml
- 65-dhcp-range-has-own-address/system.yaml
- rules
- spec
- rules
- rules
- Address guest-wifi
- spec
- rules
- rules
- env.go
- rules
- rules
- 48-dhcp-on-dhcp-client-interface/system.yaml
- 49-dhcp-unknown-interface/system.yaml
- rules
- rules
- rules
- rules
- rules
- spec
- Songbird – Go primer for contributors
- 34-system-plaintext-secret/system-system.yaml
- 47-dhcp-advertises-silent-dns/system.yaml
- 55-pd-source-not-pd/interface-lan.yaml
- rules
- rules
- rules
- rules
- spec
- wan2.yaml
- syslog
- 35-system-dns64-without-nat64/system-system.yaml
- test_traceability.py
- format.go
- 43-system-old-serveto/system-system.yaml
- 46-dhcp-range-outside-subnet/interface-lan.yaml
- 47-dhcp-advertises-silent-dns/interface-lan.yaml
- interface-lan1.yaml
- 58-same-interface/interface-lan.yaml
- 59-duplicate-rule-name/interface-lan.yaml
- 60-mac-as-destination/interface-lan.yaml
- 61-nat-address-kind/interface-lan.yaml
- 62-dnat-any-service/interface-lan.yaml
- 63-recursive-upstreams/system.yaml
- 64-dhcp-range-reversed/interface-lan.yaml
- 65-dhcp-range-has-own-address/interface-lan.yaml
- 66-dhcp-gateway-outside-subnet/interface-lan.yaml
- 67-dhcp-reservation-outside-subnet/interface-lan.yaml
- 68-dhcp-reservation-duplicate-mac/interface-lan.yaml
- 73-rule-without-source/interface-lan.yaml
- 73-rule-without-source/interface-wan.yaml
- 74-rule-without-destination/interface-lan.yaml
- 74-rule-without-destination/interface-wan.yaml
- 75-rule-without-service/interface-lan.yaml
- 75-rule-without-service/interface-wan.yaml
- 76-rule-without-action/interface-lan.yaml
- 76-rule-without-action/interface-wan.yaml
- 77-bound-address-source-wrong-side/interface-dmz.yaml
- 77-bound-address-source-wrong-side/interface-lan.yaml
- 77-bound-address-source-wrong-side/interface-wan.yaml
- 78-bound-address-destination-wrong-side/interface-dmz.yaml
- 78-bound-address-destination-wrong-side/interface-lan.yaml
- 78-bound-address-destination-wrong-side/interface-wan.yaml
- 79-bound-addressgroup-source-wrong-side/interface-dmz.yaml
- 79-bound-addressgroup-source-wrong-side/interface-lan.yaml
- 79-bound-addressgroup-source-wrong-side/interface-wan.yaml
- 80-bound-addressgroup-destination-wrong-side/interface-dmz.yaml
- 80-bound-addressgroup-destination-wrong-side/interface-lan.yaml
- 80-bound-addressgroup-destination-wrong-side/interface-wan.yaml
- 81-dnat-with-translate-source/interface-dmz.yaml
- 81-dnat-with-translate-source/interface-lan.yaml
- 81-dnat-with-translate-source/interface-wan.yaml
- 82-bound-address-original-destination-wrong-side/interface-dmz.yaml
- 82-bound-address-original-destination-wrong-side/interface-lan.yaml
- 82-bound-address-original-destination-wrong-side/interface-wan.yaml
- printers.yaml
- https-8443.yaml
- https-tcp.yaml
- veeam.yaml
- admin
- timeouts
- ADR-0021: DNAT is a section of the Policy, matched after translation
- TP Test Plan (docs/test-plan.md)
- checker
- linters
- 45-service-sourceport/service-s.yaml
- 48-dhcp-on-dhcp-client-interface/interface-lan.yaml
- lan1-subnet.yaml
- nginx.yaml
- wan-ip.yaml
- dmz-to-untrusted.yaml
- services/any.yaml
- http.yaml
- https.yaml
- services/k8s-api.yaml
- git
- spec
- Reconciler
- 03-range-inverted/address-r.yaml
- 05-icmp-with-port/service-s.yaml
- 06-port-out-of-range/service-s.yaml
- 09-ruleset-wildcard-interface/ruleset-p.yaml
- 10-drop-with-nat/service-https.yaml
- ruleset-p1.yaml
- ruleset-p2.yaml
- 11-duplicate-pair/service-https.yaml
- 13-vlan-id-4095/interface-v.yaml
- 16-dnat-any-destination/service-https.yaml
- color-green.yaml
- 28-snat-with-translate-service/service-https.yaml
- 29-dnat-translate-to-subnet/service-https.yaml
- 30-dnat-service-shape/service-https.yaml
- service-multi.yaml
- 31-dnat-protocol-mismatch/service-https.yaml
- service-udp9.yaml
- 36-system-bad-duration/system-system.yaml
- 37-system-git-enabled-without-remote/system-system.yaml
- 38-interface-bad-allowaccess/interface-lan.yaml
- 39-interface-role-removed/interface-wan.yaml
- interface-v1.yaml
- interface-v2.yaml
- interface-va.yaml
- interface-vb.yaml
- 56-range-family/address-r.yaml
- 58-same-interface/ruleset-p.yaml
- 59-duplicate-rule-name/service-https.yaml
- 60-mac-as-destination/service-https.yaml
- 61-nat-address-kind/service-https.yaml
- service-alt.yaml
- 69-zone-to-itself/ruleset-p.yaml
- service-http.yaml
- 73-rule-without-source/service-https.yaml
- 74-rule-without-destination/service-https.yaml
- 75-rule-without-service/service-https.yaml
- 76-rule-without-action/service-https.yaml
- 77-bound-address-source-wrong-side/service-https.yaml
- 78-bound-address-destination-wrong-side/service-https.yaml
- 79-bound-addressgroup-source-wrong-side/service-https.yaml
- 80-bound-addressgroup-destination-wrong-side/service-https.yaml
- 81-dnat-with-translate-source/service-https.yaml
- 82-bound-address-original-destination-wrong-side/service-https.yaml
- grp-backup.yaml
- grp-lan.yaml
- addresses/any.yaml
- any6.yaml
- addresses/k8s-api.yaml
- lan2-subnet.yaml
- mgmt-laptop.yaml
- veeam-server.yaml
- blue.yaml
- green.yaml
- grey.yaml
- orange.yaml
- red.yaml
- dns.yaml
- ping.yaml
- internal.yaml
- classifier_bpf_test.go
- NatConfig
- updates
- Service
- 02-address-two-forms/address-lan.yaml
- 04-tcp-no-port/service-s.yaml
- 10-drop-with-nat/interface-lan.yaml
- 10-drop-with-nat/interface-wan.yaml
- 11-duplicate-pair/interface-lan.yaml
- 11-duplicate-pair/interface-wan.yaml
- 12-vlan-without-parent/interface-v.yaml
- interface-t.yaml
- 14-zone-overlap/interface-lan.yaml
- 16-dnat-any-destination/interface-lan.yaml
- 16-dnat-any-destination/interface-wan.yaml
- 17-unknown-field/address-lan.yaml
- 19-color-literal-hex/address-lan.yaml
- 21-color-dangling/address-lan.yaml
- 26-color-with-color/color-c.yaml
- 27-color-meaning-removed/color-c.yaml
- 28-snat-with-translate-service/interface-lan.yaml
- 28-snat-with-translate-service/interface-wan.yaml
- 29-dnat-translate-to-subnet/interface-lan.yaml
- 29-dnat-translate-to-subnet/interface-wan.yaml
- 30-dnat-service-shape/interface-lan.yaml
- 30-dnat-service-shape/interface-wan.yaml
- 31-dnat-protocol-mismatch/interface-lan.yaml
- 31-dnat-protocol-mismatch/interface-wan.yaml
- address-any.yaml
- service-everything.yaml
- 42-fqdn-in-enabled-rule/interface-lan.yaml
- 42-fqdn-in-enabled-rule/interface-wan.yaml
- address-mine.yaml
- 52-vlan-parent-is-vlan/interface-lan.yaml
- 53-duplicate-vlan/interface-lan.yaml
- 54-duplicate-device/interface-lan.yaml
- 54-duplicate-device/interface-wan.yaml
- 55-pd-source-not-pd/interface-wan.yaml
- 59-duplicate-rule-name/interface-wan.yaml
- 60-mac-as-destination/interface-wan.yaml
- 61-nat-address-kind/interface-wan.yaml
- 62-dnat-any-service/interface-wan.yaml
- 69-zone-to-itself/interface-lan.yaml
- 77-bound-address-source-wrong-side/address-host.yaml
- 78-bound-address-destination-wrong-side/address-host.yaml
- 79-bound-addressgroup-source-wrong-side/addressgroup-g.yaml
- 80-bound-addressgroup-destination-wrong-side/addressgroup-g.yaml
- 81-dnat-with-translate-source/address-host.yaml
- 82-bound-address-original-destination-wrong-side/address-host.yaml
- address-pubdmz.yaml
- win-pc.yaml
- amber.yaml
- brown.yaml
- cyan.yaml
- deep-orange.yaml
- indigo.yaml
- k8s-blue.yaml
- light-green.yaml
- lime.yaml
- pink.yaml
- purple.yaml
- teal.yaml
- yellow.yaml
- diagnostics.yaml
- web.yaml
- acme
- dmz-zone.yaml
- untrusted.yaml
- TestSuiteS4PendingFlows
- 01-netmask-notation/address-lan.yaml
- address-a.yaml
- addressgroup-g1.yaml
- addressgroup-g2.yaml
- 10-drop-with-nat/address-pub.yaml
- 10-drop-with-nat/address-srv.yaml
- 11-duplicate-pair/address-pub.yaml
- 11-duplicate-pair/address-srv.yaml
- zone-z1.yaml
- zone-z2.yaml
- 16-dnat-any-destination/address-pub.yaml
- 16-dnat-any-destination/address-srv.yaml
- address-none.yaml
- address-web.yaml
- addressgroup-web.yaml
- 22-color-bad-hex/color-c.yaml
- color-c1.yaml
- color-c2.yaml
- color-red.yaml
- 28-snat-with-translate-service/address-pub.yaml
- 28-snat-with-translate-service/address-srv.yaml
- address-net.yaml
- 29-dnat-translate-to-subnet/address-pub.yaml
- 29-dnat-translate-to-subnet/address-srv.yaml
- 30-dnat-service-shape/address-pub.yaml
- 30-dnat-service-shape/address-srv.yaml
- 31-dnat-protocol-mismatch/address-pub.yaml
- 31-dnat-protocol-mismatch/address-srv.yaml
- system-global.yaml
- 33-system-duplicate/system-system.yaml
- system-system-2.yaml
- address-g.yaml
- address-lan1-addresses.yaml
- address-s.yaml
- 59-duplicate-rule-name/address-host.yaml
- 59-duplicate-rule-name/address-pub.yaml
- 60-mac-as-destination/address-host.yaml
- address-m.yaml
- address-f.yaml
- 61-nat-address-kind/address-pub.yaml
- 62-dnat-any-service/address-host.yaml
- 62-dnat-any-service/address-pub.yaml
- zone-internal.yaml
- servicegroup-g1.yaml
- servicegroup-g2.yaml
- servicegroup-g.yaml
- 72-address-group-empty/addressgroup-g.yaml
- 73-rule-without-source/address-host.yaml
- 73-rule-without-source/address-pub.yaml
- 74-rule-without-destination/address-host.yaml
- 74-rule-without-destination/address-pub.yaml
- 75-rule-without-service/address-host.yaml
- 75-rule-without-service/address-pub.yaml
- 76-rule-without-action/address-host.yaml
- 76-rule-without-action/address-pub.yaml
- 77-bound-address-source-wrong-side/address-pub.yaml
- 78-bound-address-destination-wrong-side/address-pub.yaml
- 79-bound-addressgroup-source-wrong-side/address-host.yaml
- 79-bound-addressgroup-source-wrong-side/address-pub.yaml
- 80-bound-addressgroup-destination-wrong-side/address-host.yaml
- 80-bound-addressgroup-destination-wrong-side/address-pub.yaml
- 81-dnat-with-translate-source/address-pub.yaml
- 82-bound-address-original-destination-wrong-side/address-pub.yaml
- google.yaml
- threatFeeds
- ADR-0020: In 0.1 the CLI talks to the daemon through a local HTTP API on a Unix socket
- valid/system.yaml
- steps
- go_pkg_testing
- pull_request_template.md
- github.com/songbird-fw/songbird-fw
- AddressNumber
- invharness_bpfel.go
- conntrack.h
- Model
- parser.h
- sweeper.go
- model_test.go
- policy/explain.go
- structs.HostLayout
- ctharness_bpfel.go
- classharness_bpfel.go
- maps.h
- Set
- sb_icmp_hdr
- sb_parsed_pkt
- steps
- Dataplane
- Rule
- sb_class_input
- go_pkg_bytes
- sb_emit_event
- github.com/cilium/ebpf.MapSpec
- sb_egress_flow
- attributes
- load_test.go
- diagram-zoom.js
- Difference
- body
- read_requirements
- BuildTree
- body
- lan2
- body
- songbirdObjects
- Random
- test_readme.py
- disableOffloads
- dns
- sb_classify_tuple
- parseharnessObjects
- loadSongbird
- Contributing to Songbird
- sb_route_if
- Brand assets
- contact_links
- TestS1InvalidCases
- ADR-0022: A Flow enters the main table when its originator confirms it
- ADR-0023: A full connection table does not break connections
- rules
- cli
- config
- policy
- validate-compile
- sb_parse_action
- apply
- driver
- events
- observe
- reconcile
- validate-tests
- fakeNIC
- fetch-debian-kernel.sh
- generate-bpf.sh

## God Nodes (most connected - your core abstractions)
1. `Model` - 47 edges
2. `Compile()` - 36 edges
3. `TestSuiteS4PendingFlows()` - 30 edges
4. `Tree` - 30 edges
5. `ObjectName` - 27 edges
6. `Explain()` - 26 edges
7. `checker` - 26 edges
8. `sb_parsed_pkt` - 24 edges
9. `PP Project Plan (docs/project-plan.md)` - 24 edges
10. `TestSuiteS4ConntrackAndEvents()` - 23 edges

## Surprising Connections (you probably didn't know these)
- `2. Packages, directories and files` --references--> `Run()`  [INFERRED]
  docs/guides/go-primer.md → internal/cli/cli.go
- `3. The code, line by line` --references--> `Run()`  [INFERRED]
  docs/guides/go-primer.md → internal/cli/cli.go
- `13. Change log` --references--> `Load()`  [INFERRED]
  docs/detailed-design/control-plane.md → bpf/loader.go
- `4.2 Loading` --references--> `Load()`  [INFERRED]
  docs/detailed-design/control-plane.md → bpf/loader.go
- `13. Change log` --references--> `NewModel()`  [INFERRED]
  docs/detailed-design/control-plane.md → internal/compile/model.go

## Import Cycles
- 2-file cycle: `internal/policy/diff_size_test.go -> internal/policy/diff_test.go -> internal/policy/diff_size_test.go`
- 2-file cycle: `internal/policy/diff_test.go -> internal/policy/explain_test.go -> internal/policy/diff_test.go`
- 2-file cycle: `internal/policy/diff_test.go -> internal/policy/policytest/policytest.go -> internal/policy/diff_test.go`
- 2-file cycle: `internal/policy/explain_test.go -> internal/policy/policytest/policytest.go -> internal/policy/explain_test.go`
- 2-file cycle: `internal/policy/diff_size_test.go -> internal/policy/explain_test.go -> internal/policy/diff_size_test.go`
- 2-file cycle: `internal/compile/model_test.go -> internal/compile/set_test.go -> internal/compile/model_test.go`
- 2-file cycle: `internal/config/format_test.go -> internal/validate/schema_test.go -> internal/config/format_test.go`
- 2-file cycle: `internal/validate/corpus_test.go -> internal/validate/schema_test.go -> internal/validate/corpus_test.go`
- 2-file cycle: `internal/validate/schema_test.go -> internal/validate/semantic_test.go -> internal/validate/schema_test.go`
- 2-file cycle: `internal/config/format_test.go -> internal/config/tree_test.go -> internal/config/format_test.go`
- 2-file cycle: `internal/config/load_test.go -> internal/config/tree_test.go -> internal/config/load_test.go`
- 2-file cycle: `internal/config/format_test.go -> internal/validate/semantic_test.go -> internal/config/format_test.go`
- 2-file cycle: `internal/validate/corpus_test.go -> internal/validate/semantic_test.go -> internal/validate/corpus_test.go`
- 2-file cycle: `internal/config/format_test.go -> internal/validate/semantic.go -> internal/config/format_test.go`
- 2-file cycle: `internal/config/format_test.go -> internal/validate/validate.go -> internal/config/format_test.go`
- 2-file cycle: `internal/config/format_test.go -> internal/validate/schema.go -> internal/config/format_test.go`
- 2-file cycle: `internal/config/format_test.go -> internal/config/load_test.go -> internal/config/format_test.go`
- 3-file cycle: `internal/policy/diff_size_test.go -> internal/policy/explain_test.go -> internal/policy/diff_test.go -> internal/policy/diff_size_test.go`
- 3-file cycle: `internal/policy/diff_size_test.go -> internal/policy/diff_test.go -> internal/policy/explain_test.go -> internal/policy/diff_size_test.go`
- 3-file cycle: `internal/policy/diff_test.go -> internal/policy/explain_test.go -> internal/policy/policytest/policytest.go -> internal/policy/diff_test.go`

## Hyperedges (group relationships)
- **Desired state → validate → compile → apply → observe pipeline** — docs_architecture_components_config_manager, docs_architecture_components_validator, docs_architecture_components_compiler, docs_architecture_components_applier, docs_architecture_components_observer [EXTRACTED 1.00]
- **Architecture documentation set under docs/architecture/** — readme_doc_domain_model, readme_doc_components, readme_doc_reconciliation, readme_doc_dataplane [EXTRACTED 1.00]
- **he_traceability** — tp_traceability_matrix, tp_test_id_convention, pp_monorepo [INFERRED 0.75]
- **Appliance platform and OS stack** — adr_0007_reference_platform, adr_0013_minimum_kernel_and_attach_method, adr_0017_hadron_as_the_appliance_os, adr_0015_go_for_the_control_plane [INFERRED 0.75]
- **Rule/NAT design decisions enforced by semantic validation rules** — schema_readme_rationale_ruleset_per_pair, schema_readme_rationale_nat_design, schema_readme_concept_semantic_rules [INFERRED 0.75]
- **eBPF data plane technology stack** — adr_0002_forwarding_model, adr_0003_own_conntrack, adr_0013_minimum_kernel_and_attach_method, adr_0016_cilium_ebpf_library, adr_0006_capacity_limits [INFERRED 0.85]
- **Git-backed configuration pipeline** — adr_0001_yaml_in_git_source_of_truth, adr_0008_schema_versioning_and_rollback, adr_0012_canonical_yaml_serialisation, adr_0018_crd_style_configuration_objects, adr_0009_secrets_encryption_key [INFERRED 0.85]
- **he_atomic_apply** — dd_dp_generation_swap, pp_mvp_01_scope, tp_suites_s1_s8 [INFERRED 0.85]
- **he_m0_design_first** — pp_milestones, dd_dp_document, tp_document [INFERRED 0.85]
- **RuleSet evaluation order (DM-42) implemented across compiler and data plane** — docs_architecture_domain_model_dm42, docs_architecture_components_design_ruleset_flattening, docs_architecture_dataplane_effective_policy_list [INFERRED 0.85]
- **Validation toolchain: prototype validator, test corpus, and future Go CLI implementing schema + semantic rules** — schema_readme_code_validate_py, schema_readme_concept_examples_corpus, schema_readme_concept_go_validator, schema_readme_concept_semantic_rules [INFERRED 0.85]

## Communities (442 total, 38 thin omitted)

### Community 0 - "Project Documents and ADR Index"
Cohesion: 0.09
Nodes (18): Architecture Decision Records (adr/), AGPL-3.0 license, schema/ configuration schema (JSON Schema 2020-12, v1alpha1), Songbird network firewall appliance (Linux, eBPF data plane, Go control plane, YAML in Git), docs/architecture/components.md, docs/architecture/dataplane.md (eBPF data plane), docs/architecture/domain-model.md, docs/project-plan.md (+10 more)

### Community 1 - "Data Plane Internals"
Cohesion: 0.14
Nodes (15): Connection tracking in BPF maps (two entries per flow), policy_gen generation re-classification, Bitmap classifier width limits (1024 policies/ruleset), Own conntrack state machine (SYN map separation), struct ct_entry (96 B conntrack entry), DD-DP Data Plane Detailed Design (docs/detailed-design/data-plane.md), Drop reason enum (0..12, stable wire values), Per-CPU token bucket event rate limiting (+7 more)

### Community 2 - "re"
Cohesion: 0.38
Nodes (4): check_refs(), load_adrs(), main(), render()

### Community 3 - "Control-Plane Components"
Cohesion: 0.19
Nodes (14): Alerting, Applier, Certificate Manager, Data Plane (eBPF), Dataplane Driver, DHCP Service, DNS Service, Event Collector (+6 more)

### Community 4 - "Conntrack and Packaging"
Cohesion: 0.10
Nodes (20): SYN-flood separate map, Policy change re-classification of active Flows, songbird .deb package, Debian 13 VM target (0.1), Filesystem layout (/usr/sbin, /var/lib/songbird), ADR-0001: YAML in Git source of truth, ADR-0003: Own conntrack, ADR-0004: Active Flows on policy change (+12 more)

### Community 5 - "System Services and Management"
Cohesion: 0.12
Nodes (12): API Server, Audit Log, Auth, Config Manager, AuditSink Interface, ConfigStore Interface, UpdateBackend Interface, Updater (+4 more)

### Community 6 - "Policy Classifier and DNAT"
Cohesion: 0.22
Nodes (5): Bit-vector classifier, RuleSet selection, NetworkRef, RuleSet, R-033: Default Deny

### Community 7 - "XDP/TC Pipeline Stages"
Cohesion: 0.12
Nodes (14): Kernel stack (routing, ARP), Local-in path, Local-out path, Packet parser (VLAN, PPPoE, IPv4, fragments), Reverse SNAT, SNAT / masquerade in TC egress, TC egress stage, TC ingress stage (+6 more)

### Community 8 - "control-plane.md"
Cohesion: 0.20
Nodes (10): Git repository as only config store, Reconciler derives running state from Git HEAD, Pure-function migration chain N->N+1 with pre-schema tag, schemaVersion integer marker, AEAD secrets encryption with master key (HKDF subkeys), Passphrase-encrypted recovery bundle (Argon2id), TPM 2.0 sealing of master key, A/B atomic updates with rollback (+2 more)

### Community 9 - "Atomic Apply and Generations"
Cohesion: 0.14
Nodes (10): Generation header, ADR-0008: Schema versioning and rollback, Applied state, Desired state (Git HEAD), Drift detection and periodic resync, Last known good commit, Reconciliation loop, Reconciler state machine (+2 more)

### Community 10 - "adr/README.md"
Cohesion: 0.15
Nodes (12): XDP/Kernel/TC split forwarding model, nat {type: snat|dnat} Policy section, Disable rxvlan offload for VLAN tag access, TCX link-managed TC attach, Single statically linked Go binary (CGO_ENABLED=0), bpf2go generated Go bindings, Architecture Decision Records, Bit-vector classifier (LPM + port classes + bitmap AND) (+4 more)

### Community 11 - "eBPF Runtime and Observability"
Cohesion: 0.18
Nodes (8): eBPF Data Plane, Flow Event struct, Hot reload via link.Update, Pinned maps and links in /sys/fs/bpf/songbird, Event rate limiting (token bucket), Ring buffer events, Hardened systemd unit, R-026: Flow Events

### Community 12 - "Network Object Model"
Cohesion: 0.29
Nodes (4): DhcpConfig, Interface, StaticRoute, Zone

### Community 13 - "v1alpha1/types.go"
Cohesion: 0.09
Nodes (44): Interface, NTP, AccessMethod, Admin, AdminCertificate, AdminLockout, AdminUI, AnonymizeSourceIP (+36 more)

### Community 14 - "Validator Corpus"
Cohesion: 0.29
Nodes (6): songbird.schema.json (entry point, dispatches on kind), validate.py (validator prototype for songbird validate), examples/ valid (57 objects) and invalid (48 cases) test corpus, Future Go CLI 'songbird validate' using santhosh-tekuri/jsonschema (RA R-052), Kubernetes CRD + admission webhook pattern (schema + semantic split), Semantic validation rules (validate.py layer 2: dangling-ref, duplicate-pair, dhcp-*, nat-*, etc.)

### Community 15 - "Requirements and MoSCoW"
Cohesion: 0.50
Nodes (3): MoSCoW priorities, Requirements catalog (R-NNN), Verification methods (T-U/T-I/T-S/T-P/I/A)

### Community 21 - "deploy"
Cohesion: 0.05
Nodes (40): name, runs-on, steps, concurrency, cancel-in-progress, group, environment, if (+32 more)

### Community 47 - "testing.T"
Cohesion: 0.08
Nodes (56): pinToOneCPU(), TestLoadGenerationIsSafe(), TestDropReasonWireValues(), TestWireStructSizes(), DecodeFlowEvent(), FlowEvent, Load(), Options (+48 more)

### Community 48 - "schema.go"
Cohesion: 0.12
Nodes (14): asStrings(), firstKey(), firstLine(), Document, lineOf(), parseFile(), toJSON(), describe() (+6 more)

### Community 49 - "LoadDocuments"
Cohesion: 0.09
Nodes (37): main(), Severity, 13. Change log, Run(), diffCommand(), because(), dropOrAccept(), explainCommand() (+29 more)

### Community 50 - "lan1"
Cohesion: 0.15
Nodes (13): lan1, domain, leaseTime, reservations, enabled, listenOn, servers, address (+5 more)

### Community 51 - "steps"
Cohesion: 0.06
Nodes (34): concurrency, cancel-in-progress, group, env, ANTHROPIC_API_KEY, GEMINI_API_KEY, GH_TOKEN, GRAPHIFY_VERSION (+26 more)

### Community 52 - "traceability.py"
Cohesion: 0.18
Nodes (12): build(), classify(), main(), module_path(), Problem, read_results(), render(), Requirement (+4 more)

### Community 53 - "checker"
Cohesion: 0.19
Nodes (8): Object, singleHost(), isShippedAddress(), isShippedAnyService(), name(), Semantic(), sortedKeys(), checker

### Community 54 - "with"
Cohesion: 0.08
Nodes (25): env, GOLANGCI_LINT_VERSION, GOVULNCHECK_VERSION, name, runs-on, steps, jobs, go (+17 more)

### Community 55 - "semantic_test.go"
Cohesion: 0.45
Nodes (12): base(), dnatRule(), obj(), rulesOf(), runDocuments(), systemWithDHCP(), TestIPAddressRuleWithoutSchema(), TestSchemaAndSemanticFindingsTogether() (+4 more)

### Community 56 - "steps"
Cohesion: 0.09
Nodes (22): jobs, matrix, name, runs-on, steps, name, on, pull_request (+14 more)

### Community 57 - "Tree"
Cohesion: 0.10
Nodes (17): shippedAddress(), Tree, Address, AddressGroup, Color, ServiceGroup, System, Zone (+9 more)

### Community 58 - "build_docs.py"
Cohesion: 0.13
Nodes (12): build_nav(), clean_title(), extract_mermaid_blocks(), main(), page_url_key(), rewrite_links(), repl(), run() (+4 more)

### Community 59 - "spec"
Cohesion: 0.10
Nodes (20): apiVersion, addresses, mode, addresses, mode, routerAdvertisement, kind, metadata (+12 more)

### Community 60 - "rules"
Cohesion: 0.10
Nodes (19): apiVersion, kind, metadata, comment, name, translateSourceTo, type, action (+11 more)

### Community 61 - "steps"
Cohesion: 0.10
Nodes (19): name, runs-on, steps, jobs, adr-index, name, on, pull_request (+11 more)

### Community 62 - "67-dhcp-reservation-outside-subnet/system.yaml"
Cohesion: 0.10
Nodes (19): apiVersion, lan, listenOn, mode, upstreams, kind, range, reservations (+11 more)

### Community 63 - "68-dhcp-reservation-duplicate-mac/system.yaml"
Cohesion: 0.10
Nodes (19): apiVersion, lan, listenOn, mode, upstreams, kind, range, reservations (+11 more)

### Community 64 - "rules"
Cohesion: 0.10
Nodes (19): apiVersion, kind, metadata, comment, name, translateDestinationFrom, translateServiceFrom, type (+11 more)

### Community 65 - "Fixture"
Cohesion: 0.24
Nodes (4): CorpusCases, ev(), Fixture, States

### Community 66 - "DNS"
Cohesion: 0.18
Nodes (17): TestAddressHelpers(), CIDR, DNS, ACME, AddressRange, AddressSpec, DHCPPool, DHCPRange (+9 more)

### Community 67 - "ObjectName"
Cohesion: 0.14
Nodes (10): ObjectName, Rule, RuleSet, Origin, bindingOf(), Step, NAT, NATType (+2 more)

### Community 68 - "rules"
Cohesion: 0.11
Nodes (17): apiVersion, kind, metadata, name, translateDestinationFrom, translateServiceFrom, type, action (+9 more)

### Community 69 - "rules"
Cohesion: 0.11
Nodes (17): apiVersion, kind, metadata, name, translateDestinationFrom, translateServiceFrom, type, action (+9 more)

### Community 70 - "66-dhcp-gateway-outside-subnet/system.yaml"
Cohesion: 0.11
Nodes (17): apiVersion, lan, listenOn, mode, upstreams, kind, gateway, range (+9 more)

### Community 71 - "rules"
Cohesion: 0.11
Nodes (17): apiVersion, kind, metadata, name, translateDestinationFrom, translateSourceTo, type, action (+9 more)

### Community 72 - "rules"
Cohesion: 0.12
Nodes (16): apiVersion, kind, metadata, name, type, action, comment, destination (+8 more)

### Community 73 - "Songbird – Control Plane, Detailed Design"
Cohesion: 0.13
Nodes (15): 10. Runtime files, 12. Open items, 1. Scope of release 0.1, 2. Process model, 3. Module and package layout, 5.1 Config Manager, 5.2 Validator, 5.4 Drivers (+7 more)

### Community 74 - "rules"
Cohesion: 0.12
Nodes (16): apiVersion, kind, metadata, name, translateDestinationFrom, type, action, destination (+8 more)

### Community 75 - "rules"
Cohesion: 0.12
Nodes (16): apiVersion, kind, metadata, name, translateServiceFrom, type, action, destination (+8 more)

### Community 76 - "rules"
Cohesion: 0.12
Nodes (16): apiVersion, kind, metadata, name, translateDestinationFrom, type, action, destination (+8 more)

### Community 77 - "46-dhcp-range-outside-subnet/system.yaml"
Cohesion: 0.12
Nodes (16): apiVersion, lan, listenOn, mode, upstreams, kind, range, metadata (+8 more)

### Community 78 - "rules"
Cohesion: 0.12
Nodes (16): apiVersion, kind, metadata, name, translateSourceTo, type, action, destination (+8 more)

### Community 79 - "rules"
Cohesion: 0.12
Nodes (16): apiVersion, kind, metadata, name, translateDestinationFrom, type, action, destination (+8 more)

### Community 80 - "64-dhcp-range-reversed/system.yaml"
Cohesion: 0.12
Nodes (16): apiVersion, lan, listenOn, mode, upstreams, kind, range, metadata (+8 more)

### Community 81 - "65-dhcp-range-has-own-address/system.yaml"
Cohesion: 0.12
Nodes (16): apiVersion, lan, listenOn, mode, upstreams, kind, range, metadata (+8 more)

### Community 82 - "rules"
Cohesion: 0.12
Nodes (16): apiVersion, kind, metadata, name, translateDestinationFrom, type, action, destination (+8 more)

### Community 83 - "spec"
Cohesion: 0.12
Nodes (16): apiVersion, addresses, gateway, mode, mode, kind, metadata, color (+8 more)

### Community 84 - "rules"
Cohesion: 0.12
Nodes (15): apiVersion, kind, metadata, name, type, action, destination, name (+7 more)

### Community 85 - "rules"
Cohesion: 0.13
Nodes (14): apiVersion, kind, metadata, name, action, destination, enabled, name (+6 more)

### Community 86 - "Address guest-wifi"
Cohesion: 0.17
Nodes (14): apiVersion, kind, metadata, spec, apiVersion, kind, metadata, spec (+6 more)

### Community 87 - "spec"
Cohesion: 0.13
Nodes (14): apiVersion, addresses, mode, kind, metadata, color, comment, name (+6 more)

### Community 88 - "rules"
Cohesion: 0.13
Nodes (14): apiVersion, kind, metadata, comment, name, action, destination, name (+6 more)

### Community 89 - "rules"
Cohesion: 0.14
Nodes (13): apiVersion, kind, metadata, name, action, destination, name, service (+5 more)

### Community 90 - "env.go"
Cohesion: 0.10
Nodes (21): CheckResult, multiCloser, Report, Status, checkBTF(), checkKconfig(), checkKernel(), KernelMeetsFloor() (+13 more)

### Community 91 - "rules"
Cohesion: 0.14
Nodes (13): apiVersion, kind, metadata, name, action, destination, name, service (+5 more)

### Community 92 - "rules"
Cohesion: 0.14
Nodes (13): apiVersion, kind, metadata, name, action, destination, name, service (+5 more)

### Community 93 - "48-dhcp-on-dhcp-client-interface/system.yaml"
Cohesion: 0.14
Nodes (13): apiVersion, lan, kind, dnsServers, range, metadata, name, end (+5 more)

### Community 94 - "49-dhcp-unknown-interface/system.yaml"
Cohesion: 0.14
Nodes (13): apiVersion, lan9, kind, dnsServers, range, metadata, name, end (+5 more)

### Community 95 - "rules"
Cohesion: 0.14
Nodes (13): apiVersion, kind, metadata, name, action, destination, name, service (+5 more)

### Community 96 - "rules"
Cohesion: 0.14
Nodes (13): apiVersion, kind, metadata, name, action, destination, name, service (+5 more)

### Community 97 - "rules"
Cohesion: 0.14
Nodes (13): apiVersion, kind, metadata, name, action, destination, name, service (+5 more)

### Community 98 - "rules"
Cohesion: 0.14
Nodes (13): apiVersion, kind, metadata, name, action, destination, name, service (+5 more)

### Community 99 - "rules"
Cohesion: 0.14
Nodes (13): apiVersion, kind, metadata, name, action, destination, name, service (+5 more)

### Community 100 - "spec"
Cohesion: 0.14
Nodes (13): apiVersion, addresses, mode, kind, metadata, color, name, spec (+5 more)

### Community 101 - "Songbird – Go primer for contributors"
Cohesion: 0.15
Nodes (13): 1. The module and the `github.com/...` path, 2. Packages, directories and files, 3. The code, line by line, 4. Errors, tests, formatting, 5. Commands you will use, 6. The CI pipeline, 7. Concepts that will appear later, 8. Reviewing a Go pull request without writing Go (+5 more)

### Community 102 - "34-system-plaintext-secret/system-system.yaml"
Cohesion: 0.15
Nodes (12): apiVersion, token, type, auth, enabled, remote, kind, metadata (+4 more)

### Community 103 - "47-dhcp-advertises-silent-dns/system.yaml"
Cohesion: 0.15
Nodes (12): apiVersion, lan, kind, range, metadata, name, end, start (+4 more)

### Community 104 - "55-pd-source-not-pd/interface-lan.yaml"
Cohesion: 0.15
Nodes (12): apiVersion, mode, routerAdvertisement, kind, metadata, name, delegatedPrefixFrom, enabled (+4 more)

### Community 105 - "rules"
Cohesion: 0.15
Nodes (12): apiVersion, kind, metadata, name, action, destination, name, service (+4 more)

### Community 106 - "rules"
Cohesion: 0.15
Nodes (12): apiVersion, kind, metadata, name, action, name, service, source (+4 more)

### Community 107 - "rules"
Cohesion: 0.15
Nodes (12): apiVersion, kind, metadata, name, action, destination, name, source (+4 more)

### Community 108 - "rules"
Cohesion: 0.15
Nodes (12): apiVersion, kind, metadata, name, destination, name, service, source (+4 more)

### Community 109 - "spec"
Cohesion: 0.15
Nodes (12): apiVersion, mode, mode, kind, metadata, comment, name, spec (+4 more)

### Community 110 - "wan2.yaml"
Cohesion: 0.15
Nodes (12): apiVersion, addresses, gateway, mode, kind, metadata, comment, name (+4 more)

### Community 111 - "syslog"
Cohesion: 0.12
Nodes (17): enabled, interfaces, ipv4MaskBits, ipv6MaskBits, anonymizeSourceIp, directory, rotation, syslog (+9 more)

### Community 112 - "35-system-dns64-without-nat64/system-system.yaml"
Cohesion: 0.17
Nodes (11): apiVersion, dns64, mode, upstreams, kind, metadata, name, spec (+3 more)

### Community 114 - "format.go"
Cohesion: 0.19
Nodes (18): 11. Testing hooks, 4.3 Canonical output, Format(), FormatObject(), inlineText(), keyText(), Path(), plainKey() (+10 more)

### Community 115 - "43-system-old-serveto/system-system.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, mode, serveToInterfaces, upstreams, kind, metadata, name, spec (+2 more)

### Community 116 - "46-dhcp-range-outside-subnet/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 117 - "47-dhcp-advertises-silent-dns/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 118 - "interface-lan1.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 119 - "58-same-interface/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 120 - "59-duplicate-rule-name/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 121 - "60-mac-as-destination/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 122 - "61-nat-address-kind/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 123 - "62-dnat-any-service/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 124 - "63-recursive-upstreams/system.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, mode, upstreams, kind, metadata, name, spec, hostname (+2 more)

### Community 125 - "64-dhcp-range-reversed/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 126 - "65-dhcp-range-has-own-address/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 127 - "66-dhcp-gateway-outside-subnet/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 128 - "67-dhcp-reservation-outside-subnet/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 129 - "68-dhcp-reservation-duplicate-mac/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 130 - "73-rule-without-source/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 131 - "73-rule-without-source/interface-wan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 132 - "74-rule-without-destination/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 133 - "74-rule-without-destination/interface-wan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 134 - "75-rule-without-service/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 135 - "75-rule-without-service/interface-wan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 136 - "76-rule-without-action/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 137 - "76-rule-without-action/interface-wan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 138 - "77-bound-address-source-wrong-side/interface-dmz.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 139 - "77-bound-address-source-wrong-side/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 140 - "77-bound-address-source-wrong-side/interface-wan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 141 - "78-bound-address-destination-wrong-side/interface-dmz.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 142 - "78-bound-address-destination-wrong-side/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 143 - "78-bound-address-destination-wrong-side/interface-wan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 144 - "79-bound-addressgroup-source-wrong-side/interface-dmz.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 145 - "79-bound-addressgroup-source-wrong-side/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 146 - "79-bound-addressgroup-source-wrong-side/interface-wan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 147 - "80-bound-addressgroup-destination-wrong-side/interface-dmz.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 148 - "80-bound-addressgroup-destination-wrong-side/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 149 - "80-bound-addressgroup-destination-wrong-side/interface-wan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 150 - "81-dnat-with-translate-source/interface-dmz.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 151 - "81-dnat-with-translate-source/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 152 - "81-dnat-with-translate-source/interface-wan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 153 - "82-bound-address-original-destination-wrong-side/interface-dmz.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 154 - "82-bound-address-original-destination-wrong-side/interface-lan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 155 - "82-bound-address-original-destination-wrong-side/interface-wan.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, addresses, mode, kind, metadata, name, spec, device (+2 more)

### Community 156 - "printers.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, kind, metadata, color, name, end, start, spec (+2 more)

### Community 157 - "https-8443.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, kind, metadata, color, comment, name, port, protocol (+2 more)

### Community 158 - "https-tcp.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, kind, metadata, category, comment, name, port, protocol (+2 more)

### Community 159 - "veeam.yaml"
Cohesion: 0.18
Nodes (10): apiVersion, kind, metadata, color, comment, name, port, protocol (+2 more)

### Community 160 - "admin"
Cohesion: 0.18
Nodes (11): httpsPort, lockout, redirectHttp, sessionTimeout, trustedHosts, ui, duration, threshold (+3 more)

### Community 161 - "timeouts"
Cohesion: 0.18
Nodes (11): ipv4NonInitialFragments, maxSessions, onRuleChange, timeouts, session, icmp, tcpClosing, tcpEstablished (+3 more)

### Community 162 - "ADR-0021: DNAT is a section of the Policy, matched after translation"
Cohesion: 0.40
Nodes (5): ADR-0021: DNAT is a section of the Policy, matched after translation, Consequences, Context, Decision, Options considered

### Community 163 - "TP Test Plan (docs/test-plan.md)"
Cohesion: 0.22
Nodes (9): ADR-0019: Privileged tests run on GitHub-hosted runners; benchmarks on the Proxmox lab, Consequences, Context, Decision, Options considered, TP Test Plan (docs/test-plan.md), Test-ID convention <L1|L2|L3|L4>-<AREA>-<NNN>, Test levels L1–L6 (unit/integration/system/perf/inspection/analysis) (+1 more)

### Community 164 - "checker"
Cohesion: 0.28
Nodes (8): fieldsByJSON(), goConsts(), isUnion(), loadSchemas(), TestTypesMatchSchema(), checker, goField, schemaSet

### Community 165 - "linters"
Cohesion: 0.17
Nodes (11): formatters, enable, settings, local-prefixes, linters, default, enable, settings (+3 more)

### Community 166 - "45-service-sourceport/service-s.yaml"
Cohesion: 0.20
Nodes (9): apiVersion, kind, metadata, name, port, protocol, sourcePort, spec (+1 more)

### Community 167 - "48-dhcp-on-dhcp-client-interface/interface-lan.yaml"
Cohesion: 0.20
Nodes (9): apiVersion, mode, kind, metadata, name, spec, device, ipv4 (+1 more)

### Community 168 - "lan1-subnet.yaml"
Cohesion: 0.20
Nodes (9): apiVersion, kind, metadata, color, comment, name, spec, interface (+1 more)

### Community 169 - "nginx.yaml"
Cohesion: 0.20
Nodes (9): apiVersion, kind, metadata, color, comment, name, spec, interface (+1 more)

### Community 170 - "wan-ip.yaml"
Cohesion: 0.20
Nodes (9): apiVersion, kind, metadata, color, comment, name, spec, interface (+1 more)

### Community 171 - "dmz-to-untrusted.yaml"
Cohesion: 0.20
Nodes (9): apiVersion, kind, metadata, comment, name, spec, from, rules (+1 more)

### Community 172 - "services/any.yaml"
Cohesion: 0.20
Nodes (9): apiVersion, kind, metadata, comment, name, protocol, spec, predefined (+1 more)

### Community 173 - "http.yaml"
Cohesion: 0.20
Nodes (9): apiVersion, kind, metadata, category, name, port, protocol, spec (+1 more)

### Community 174 - "https.yaml"
Cohesion: 0.20
Nodes (9): apiVersion, kind, metadata, category, name, port, protocol, spec (+1 more)

### Community 175 - "services/k8s-api.yaml"
Cohesion: 0.20
Nodes (9): apiVersion, kind, metadata, color, name, port, protocol, spec (+1 more)

### Community 176 - "git"
Cohesion: 0.20
Nodes (10): sshPrivateKey, type, auth, autoPush, branch, enabled, pullInterval, remote (+2 more)

### Community 177 - "spec"
Cohesion: 0.20
Nodes (10): enabled, prefix, spec, hostname, nat64, timezone, updates, automatic (+2 more)

### Community 178 - "Reconciler"
Cohesion: 0.25
Nodes (5): CLI, Compiler, ReconcilerStatus Interface, Reconciler, Validator

### Community 179 - "03-range-inverted/address-r.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, end, start, spec, range

### Community 180 - "05-icmp-with-port/service-s.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 181 - "06-port-out-of-range/service-s.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 182 - "09-ruleset-wildcard-interface/ruleset-p.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, spec, from, rules, to

### Community 183 - "10-drop-with-nat/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 184 - "ruleset-p1.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, spec, from, rules, to

### Community 185 - "ruleset-p2.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, spec, from, rules, to

### Community 186 - "11-duplicate-pair/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 187 - "13-vlan-id-4095/interface-v.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, spec, parent, type, vlanId

### Community 188 - "16-dnat-any-destination/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 189 - "color-green.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, comment, name, spec, hex, predefined

### Community 190 - "28-snat-with-translate-service/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 191 - "29-dnat-translate-to-subnet/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 192 - "30-dnat-service-shape/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 193 - "service-multi.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 194 - "31-dnat-protocol-mismatch/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 195 - "service-udp9.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 196 - "36-system-bad-duration/system-system.yaml"
Cohesion: 0.22
Nodes (8): sessionTimeout, apiVersion, kind, metadata, name, spec, admin, hostname

### Community 197 - "37-system-git-enabled-without-remote/system-system.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, enabled, kind, metadata, name, spec, git, hostname

### Community 198 - "38-interface-bad-allowaccess/interface-lan.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, spec, allowAccess, device, type

### Community 199 - "39-interface-role-removed/interface-wan.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, spec, device, role, type

### Community 200 - "interface-v1.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, spec, parent, type, vlanId

### Community 201 - "interface-v2.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, spec, parent, type, vlanId

### Community 202 - "interface-va.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, spec, parent, type, vlanId

### Community 203 - "interface-vb.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, spec, parent, type, vlanId

### Community 204 - "56-range-family/address-r.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, end, start, spec, range

### Community 205 - "58-same-interface/ruleset-p.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, spec, from, rules, to

### Community 206 - "59-duplicate-rule-name/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 207 - "60-mac-as-destination/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 208 - "61-nat-address-kind/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 209 - "service-alt.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 210 - "69-zone-to-itself/ruleset-p.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, spec, from, rules, to

### Community 211 - "service-http.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 212 - "73-rule-without-source/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 213 - "74-rule-without-destination/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 214 - "75-rule-without-service/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 215 - "76-rule-without-action/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 216 - "77-bound-address-source-wrong-side/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 217 - "78-bound-address-destination-wrong-side/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 218 - "79-bound-addressgroup-source-wrong-side/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 219 - "80-bound-addressgroup-destination-wrong-side/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 220 - "81-dnat-with-translate-source/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 221 - "82-bound-address-original-destination-wrong-side/service-https.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 222 - "grp-backup.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, color, name, spec, interface, members

### Community 223 - "grp-lan.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, color, comment, name, spec, members

### Community 224 - "addresses/any.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, comment, name, spec, predefined, subnet

### Community 225 - "any6.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, comment, name, spec, predefined, subnet

### Community 226 - "addresses/k8s-api.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, color, name, spec, interface, subnet

### Community 227 - "lan2-subnet.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, color, name, spec, interface, subnet

### Community 228 - "mgmt-laptop.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, comment, name, spec, interface, subnet

### Community 229 - "veeam-server.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, color, name, spec, interface, subnet

### Community 230 - "blue.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, comment, name, spec, hex, predefined

### Community 231 - "green.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, comment, name, spec, hex, predefined

### Community 232 - "grey.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, comment, name, spec, hex, predefined

### Community 233 - "orange.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, comment, name, spec, hex, predefined

### Community 234 - "red.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, comment, name, spec, hex, predefined

### Community 235 - "dns.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, port, protocol, spec, protocols

### Community 236 - "ping.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, name, icmpType, protocol, spec, protocols

### Community 237 - "internal.yaml"
Cohesion: 0.22
Nodes (8): apiVersion, kind, metadata, color, name, spec, interfaces, intraZoneTraffic

### Community 238 - "classifier_bpf_test.go"
Cohesion: 0.05
Nodes (61): loadClassharness(), loadClassharnessObjects(), classharnessObjects, classharnessSbClassInput, classharnessSbClassResult, bpfResultToVerdict(), fuzzAddrInPrefix(), fuzzBroadRule() (+53 more)

### Community 239 - "NatConfig"
Cohesion: 0.32
Nodes (6): DNAT candidate table, AddressRef, NatConfig, Policy, ServiceRef, ADR-0010: DNAT in Policy

### Community 240 - "updates"
Cohesion: 0.25
Nodes (7): interval, updates, directory, labels, package-ecosystem, schedule, version

### Community 241 - "Service"
Cohesion: 0.25
Nodes (7): serviceRange(), ProtocolEntry, Service, portEntry(), PortOrRange, Protocol, ServiceSpec

### Community 242 - "02-address-two-forms/address-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, fqdn, subnet

### Community 243 - "04-tcp-no-port/service-s.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, protocol, spec, protocols

### Community 244 - "10-drop-with-nat/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 245 - "10-drop-with-nat/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 246 - "11-duplicate-pair/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 247 - "11-duplicate-pair/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 248 - "12-vlan-without-parent/interface-v.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, type, vlanId

### Community 249 - "interface-t.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 250 - "14-zone-overlap/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 251 - "16-dnat-any-destination/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 252 - "16-dnat-any-destination/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 253 - "17-unknown-field/address-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, colour, name, spec, subnet

### Community 254 - "19-color-literal-hex/address-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, color, name, spec, subnet

### Community 255 - "21-color-dangling/address-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, color, name, spec, subnet

### Community 256 - "26-color-with-color/color-c.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, color, name, spec, hex

### Community 257 - "27-color-meaning-removed/color-c.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, hex, meaning

### Community 258 - "28-snat-with-translate-service/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 259 - "28-snat-with-translate-service/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 260 - "29-dnat-translate-to-subnet/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 261 - "29-dnat-translate-to-subnet/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 262 - "30-dnat-service-shape/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 263 - "30-dnat-service-shape/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 264 - "31-dnat-protocol-mismatch/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 265 - "31-dnat-protocol-mismatch/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 266 - "address-any.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, predefined, subnet

### Community 267 - "service-everything.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, protocol, spec, protocols

### Community 268 - "42-fqdn-in-enabled-rule/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 269 - "42-fqdn-in-enabled-rule/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 270 - "address-mine.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, predefined, subnet

### Community 271 - "52-vlan-parent-is-vlan/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 272 - "53-duplicate-vlan/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 273 - "54-duplicate-device/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 274 - "54-duplicate-device/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 275 - "55-pd-source-not-pd/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 276 - "59-duplicate-rule-name/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 277 - "60-mac-as-destination/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 278 - "61-nat-address-kind/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 279 - "62-dnat-any-service/interface-wan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 280 - "69-zone-to-itself/interface-lan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, device, type

### Community 281 - "77-bound-address-source-wrong-side/address-host.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, interface, subnet

### Community 282 - "78-bound-address-destination-wrong-side/address-host.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, interface, subnet

### Community 283 - "79-bound-addressgroup-source-wrong-side/addressgroup-g.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, interface, members

### Community 284 - "80-bound-addressgroup-destination-wrong-side/addressgroup-g.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, interface, members

### Community 285 - "81-dnat-with-translate-source/address-host.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, interface, subnet

### Community 286 - "82-bound-address-original-destination-wrong-side/address-host.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, interface, subnet

### Community 287 - "address-pubdmz.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, interface, subnet

### Community 288 - "win-pc.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, comment, name, spec, mac

### Community 289 - "amber.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, hex, predefined

### Community 290 - "brown.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, hex, predefined

### Community 291 - "cyan.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, hex, predefined

### Community 292 - "deep-orange.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, hex, predefined

### Community 293 - "indigo.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, hex, predefined

### Community 294 - "k8s-blue.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, comment, name, spec, hex

### Community 295 - "light-green.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, hex, predefined

### Community 296 - "lime.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, hex, predefined

### Community 297 - "pink.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, hex, predefined

### Community 298 - "purple.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, hex, predefined

### Community 299 - "teal.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, hex, predefined

### Community 300 - "yellow.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, name, spec, hex, predefined

### Community 301 - "diagnostics.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, comment, name, spec, members

### Community 302 - "web.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, category, name, spec, members

### Community 303 - "acme"
Cohesion: 0.25
Nodes (8): dnsCredentials, dnsProvider, domains, email, renewBeforeDays, certificate, acme, mode

### Community 304 - "dmz-zone.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, color, name, spec, interfaces

### Community 305 - "untrusted.yaml"
Cohesion: 0.25
Nodes (7): apiVersion, kind, metadata, color, name, spec, interfaces

### Community 306 - "TestSuiteS4PendingFlows"
Cohesion: 0.10
Nodes (42): activateCT(), buildICMPError(), htons(), isTimeout(), loadCTGeneration(), readAllRingbufEvents(), runCT(), TestSuiteS4ConntrackAndEvents() (+34 more)

### Community 307 - "01-netmask-notation/address-lan.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 308 - "address-a.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 309 - "addressgroup-g1.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, members

### Community 310 - "addressgroup-g2.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, members

### Community 311 - "10-drop-with-nat/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 312 - "10-drop-with-nat/address-srv.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 313 - "11-duplicate-pair/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 314 - "11-duplicate-pair/address-srv.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 315 - "zone-z1.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, interfaces

### Community 316 - "zone-z2.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, interfaces

### Community 317 - "16-dnat-any-destination/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 318 - "16-dnat-any-destination/address-srv.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 319 - "address-none.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 320 - "address-web.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 321 - "addressgroup-web.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, members

### Community 322 - "22-color-bad-hex/color-c.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, hex

### Community 323 - "color-c1.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, hex

### Community 324 - "color-c2.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, hex

### Community 325 - "color-red.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, hex

### Community 326 - "28-snat-with-translate-service/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 327 - "28-snat-with-translate-service/address-srv.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 328 - "address-net.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 329 - "29-dnat-translate-to-subnet/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 330 - "29-dnat-translate-to-subnet/address-srv.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 331 - "30-dnat-service-shape/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 332 - "30-dnat-service-shape/address-srv.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 333 - "31-dnat-protocol-mismatch/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 334 - "31-dnat-protocol-mismatch/address-srv.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 335 - "system-global.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, hostname

### Community 336 - "33-system-duplicate/system-system.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, hostname

### Community 337 - "system-system-2.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, hostname

### Community 338 - "address-g.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, fqdn

### Community 339 - "address-lan1-addresses.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 340 - "address-s.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 341 - "59-duplicate-rule-name/address-host.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 342 - "59-duplicate-rule-name/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 343 - "60-mac-as-destination/address-host.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 344 - "address-m.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, mac

### Community 345 - "address-f.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, fqdn

### Community 346 - "61-nat-address-kind/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 347 - "62-dnat-any-service/address-host.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 348 - "62-dnat-any-service/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 349 - "zone-internal.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, interfaces

### Community 350 - "servicegroup-g1.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, members

### Community 351 - "servicegroup-g2.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, members

### Community 352 - "servicegroup-g.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, members

### Community 353 - "72-address-group-empty/addressgroup-g.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, members

### Community 354 - "73-rule-without-source/address-host.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 355 - "73-rule-without-source/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 356 - "74-rule-without-destination/address-host.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 357 - "74-rule-without-destination/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 358 - "75-rule-without-service/address-host.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 359 - "75-rule-without-service/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 360 - "76-rule-without-action/address-host.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 361 - "76-rule-without-action/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 362 - "77-bound-address-source-wrong-side/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 363 - "78-bound-address-destination-wrong-side/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 364 - "79-bound-addressgroup-source-wrong-side/address-host.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 365 - "79-bound-addressgroup-source-wrong-side/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 366 - "80-bound-addressgroup-destination-wrong-side/address-host.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 367 - "80-bound-addressgroup-destination-wrong-side/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 368 - "81-dnat-with-translate-source/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 369 - "82-bound-address-original-destination-wrong-side/address-pub.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, subnet

### Community 370 - "google.yaml"
Cohesion: 0.29
Nodes (6): apiVersion, kind, metadata, name, spec, fqdn

### Community 371 - "threatFeeds"
Cohesion: 0.29
Nodes (7): enabled, name, url, threatFeeds, enabled, refreshInterval, sources

### Community 372 - "ADR-0020: In 0.1 the CLI talks to the daemon through a local HTTP API on a Unix socket"
Cohesion: 0.33
Nodes (5): ADR-0020: In 0.1 the CLI talks to the daemon through a local HTTP API on a Unix socket, Consequences, Context, Decision, Options considered

### Community 373 - "valid/system.yaml"
Cohesion: 0.33
Nodes (5): apiVersion, kind, metadata, comment, name

### Community 374 - "steps"
Cohesion: 0.08
Nodes (27): name, name, runs-on, steps, timeout-minutes, runs-on, steps, timeout-minutes (+19 more)

### Community 378 - "AddressNumber"
Cohesion: 0.18
Nodes (8): Range, Route, parseIPv4(), Translation, Address(), AddressNumber(), prefixRange(), TestPrefixes()

### Community 379 - "invharness_bpfel.go"
Cohesion: 0.18
Nodes (15): ifindexInNS(), readStat(), resetStats(), runInNS(), runIP(), TestSpike21XDPMetadataHandoff(), TestSpike22LocalOutAndAntiSpoof(), withNetNS() (+7 more)

### Community 380 - "conntrack.h"
Cohesion: 0.17
Nodes (30): sb_ct_harness(), sb_ct_alive(), sb_ct_build_key(), sb_ct_build_reply(), sb_ct_closing(), sb_ct_confirm(), sb_ct_end(), sb_ct_end_closed() (+22 more)

### Community 381 - "Model"
Cohesion: 0.16
Nodes (28): waysText(), writeDiff(), Model, accepted(), Diff(), elsewhere(), every(), forwarded() (+20 more)

### Community 382 - "parser.h"
Cohesion: 0.15
Nodes (6): sb_source_if(), inc_stat(), sb_antispoof_xdp(), sb_local_out_tc_egress(), sb_meta_tc_in(), sb_meta_xdp()

### Community 383 - "sweeper.go"
Cohesion: 0.16
Nodes (19): readMiscCounter(), FlowEndEvent, FlowTimeouts, TestLoadOptions(), ctBench, tcpFlow(), TestDataplaneSweep(), TestSuiteS4Sweep() (+11 more)

### Community 384 - "model_test.go"
Cohesion: 0.14
Nodes (27): parseService(), NewModel(), model(), network(), ruleNames(), TestAccess(), TestAddressWithoutIPInARule(), TestEffectiveList() (+19 more)

### Community 385 - "policy/explain.go"
Cohesion: 0.18
Nodes (18): 8.1 `songbird explain`, 8.2 `songbird diff`, 8. CLI, Access, Interface, Pair, arrival(), candidate() (+10 more)

### Community 386 - "structs.HostLayout"
Cohesion: 0.14
Nodes (25): parseharnessSbParsedPkt, songbirdBitmap, songbirdBlocklistKey, songbirdCounterVal, songbirdCtEntry, songbirdCtKey, songbirdCtPendingEntry, songbirdCtTimeoutsVal (+17 more)

### Community 387 - "ctharness_bpfel.go"
Cohesion: 0.10
Nodes (22): _CtharnessClose(), ctharnessBitmap, ctharnessCtEntry, ctharnessCtKey, ctharnessCtPendingEntry, ctharnessCtTimeoutsVal, ctharnessEvRlVal, ctharnessFlowEvent (+14 more)

### Community 388 - "classharness_bpfel.go"
Cohesion: 0.11
Nodes (20): _ClassharnessClose(), classharnessBitmap, classharnessCtEntry, classharnessCtKey, classharnessCtPendingEntry, classharnessCtTimeoutsVal, classharnessEvRlVal, classharnessFragV4Key (+12 more)

### Community 389 - "maps.h"
Cohesion: 0.09
Nodes (22): bitmap, blocklist_inner, blocklist_key, counter_val, counters_rule_inner, dnat_cand_key, dnat_cand_val, dnat_candidates_inner (+14 more)

### Community 390 - "Set"
Cohesion: 0.17
Nodes (13): NamedAddress, Set, cover(), protocolName(), rangesText(), serviceParts(), serviceRangeText(), size() (+5 more)

### Community 391 - "sb_icmp_hdr"
Cohesion: 0.11
Nodes (18): sb_parse_harness(), sb_icmp_dport(), sb_icmp_hdr, checksum, code, rest, type, sb_ipv4_to_mapped() (+10 more)

### Community 392 - "sb_parsed_pkt"
Cohesion: 0.09
Nodes (20): sb_parsed_pkt, action, daddr, dport, drop_reason, flags, icmp_code, icmp_type (+12 more)

### Community 393 - "steps"
Cohesion: 0.09
Nodes (21): name, runs-on, steps, timeout-minutes, jobs, debian-13, name, on (+13 more)

### Community 394 - "Dataplane"
Cohesion: 0.12
Nodes (8): Attachment, Dataplane, newEgressBench(), egressBench, b2u8(), genSlot(), LocalInConfig, showVLANTags()

### Community 395 - "Rule"
Cohesion: 0.18
Nodes (8): builder, SourceTranslation, Rule, on(), NewSet(), TestNewSet(), TestSetContains(), TestSetOperations()

### Community 396 - "sb_class_input"
Cohesion: 0.12
Nodes (16): sb_class_input, daddr, dnat_rule_idx, dport, in_if, is_dnat, out_if, pad (+8 more)

### Community 397 - "go_pkg_bytes"
Cohesion: 0.19
Nodes (14): TestRun(), object(), office(), replace(), runDiff(), TestDiffOutput(), TestDiffUsage(), writeConfig() (+6 more)

### Community 399 - "sb_emit_event"
Cohesion: 0.18
Nodes (7): sb_emit_event(), sb_emit_event_raw(), sb_emit_flow_end(), sb_ev_take_token(), sb_inc_misc(), sb_check_local_in(), sb_drop_pkt_event()

### Community 400 - "github.com/cilium/ebpf.MapSpec"
Cohesion: 0.14
Nodes (14): classharnessMapSpecs, ctharnessVariableSpecs, invharnessMapSpecs, invharnessProgramSpecs, invharnessSpecs, invharnessVariableSpecs, parseharnessMapSpecs, parseharnessProgramSpecs (+6 more)

### Community 401 - "sb_egress_flow"
Cohesion: 0.18
Nodes (9): sb_classify_batch(), sb_egress_accepted(), sb_egress_check(), sb_egress_fits(), sb_egress_flow(), sb_skb_tuple(), sb_gen_seq(), sb_gen_slot() (+1 more)

### Community 402 - "attributes"
Cohesion: 0.12
Nodes (15): description, label, options, placeholder, render, value, body, attributes (+7 more)

### Community 403 - "load_test.go"
Cohesion: 0.23
Nodes (14): TestTooManyRules(), load(), TestEmptyDocumentsAreSkipped(), TestFilesAndDirectories(), TestIssues(), TestMultiDocumentFile(), TestOrigin(), TestUnquotedDateStaysText() (+6 more)

### Community 404 - "diagram-zoom.js"
Cohesion: 0.30
Nodes (14): attachImages(), attachMermaid(), buildStandaloneSvgBlobUrl(), clampScale(), closeModal(), init(), makeFrame(), maybeWrapImage() (+6 more)

### Community 405 - "Difference"
Cohesion: 0.23
Nodes (13): change, decision(), noteOn(), translation(), Difference, Kind, Result, Way (+5 more)

### Community 406 - "body"
Cohesion: 0.14
Nodes (13): description, label, options, render, body, attributes, id, type (+5 more)

### Community 407 - "read_requirements"
Cohesion: 0.19
Nodes (4): RequirementTable, ThisRepository, read_requirements(), release_scope()

### Community 408 - "BuildTree"
Cohesion: 0.21
Nodes (11): 4.1 Types, 4.2 Loading, 4. Configuration model, shippedAnyService(), BuildTree(), Decode(), Kinds(), TestDecode() (+3 more)

### Community 409 - "body"
Cohesion: 0.15
Nodes (12): description, label, placeholder, body, attributes, id, type, validations (+4 more)

### Community 410 - "lan2"
Cohesion: 0.18
Nodes (13): lan2, wan2, range, dnsServers, leaseTime, ntpServers, range, end (+5 more)

### Community 411 - "body"
Cohesion: 0.17
Nodes (11): description, label, body, attributes, id, type, validations, description (+3 more)

### Community 412 - "songbirdObjects"
Cohesion: 0.22
Nodes (7): classharnessVariables, ctharnessVariables, _SongbirdClose(), songbirdMaps, songbirdObjects, songbirdPrograms, songbirdVariables

### Community 413 - "Random"
Cohesion: 0.29
Nodes (9): SplitService(), TestDiffAgreesWithExplain(), packet(), pick(), Random(), RandomModel(), randomObjects(), RandomQuery() (+1 more)

### Community 414 - "test_readme.py"
Cohesion: 0.27
Nodes (3): blocks(), read(), Readme

### Community 415 - "disableOffloads"
Cohesion: 0.33
Nodes (4): ethtool, nicFeatures, disableOffloads(), TestDisableOffloads()

### Community 416 - "dns"
Cohesion: 0.20
Nodes (10): dns64, failoverAfterTimeouts, listenOn, localDomain, localRecords, mode, upstreams, address (+2 more)

### Community 417 - "sb_classify_tuple"
Cohesion: 0.28
Nodes (4): sb_classify_cb(), sb_classify_tuple(), sb_ctz64(), sb_service_class()

### Community 418 - "parseharnessObjects"
Cohesion: 0.32
Nodes (5): _ParseharnessClose(), parseharnessMaps, parseharnessObjects, parseharnessPrograms, parseharnessVariables

### Community 419 - "loadSongbird"
Cohesion: 0.33
Nodes (6): TestSpecParsesUnprivileged(), TestLoadMapsAndStubPrograms(), loadParseharness(), loadParseharnessObjects(), loadSongbird(), loadSongbirdObjects()

### Community 420 - "Contributing to Songbird"
Cohesion: 0.29
Nodes (7): AI tools, Before you write code, Build and test, Contributing to Songbird, License, Pull requests, Where help counts now

### Community 421 - "sb_route_if"
Cohesion: 0.40
Nodes (3): sb_fib_out_if(), sb_route_if(), sb_source_if()

### Community 422 - "Brand assets"
Cohesion: 0.33
Nodes (5): Brand assets, Construction, Files, Palette, Usage notes

### Community 423 - "contact_links"
Cohesion: 0.33
Nodes (5): blank_issues_enabled, contact_links, about, name, url

### Community 424 - "TestS1InvalidCases"
Cohesion: 0.33
Nodes (5): isKnownRule(), readExpected(), TestS1EveryRuleHasACase(), TestS1InvalidCases(), expectation

### Community 425 - "ADR-0022: A Flow enters the main table when its originator confirms it"
Cohesion: 0.40
Nodes (5): ADR-0022: A Flow enters the main table when its originator confirms it, Consequences, Context, Decision, Options considered

### Community 426 - "ADR-0023: A full connection table does not break connections"
Cohesion: 0.40
Nodes (5): ADR-0023: A full connection table does not break connections, Consequences, Context, Decision, Options considered

### Community 427 - "rules"
Cohesion: 0.40
Nodes (5): deny, files, list-mode, rules, api

### Community 428 - "cli"
Cohesion: 0.40
Nodes (5): allow, deny, files, list-mode, cli

### Community 429 - "config"
Cohesion: 0.40
Nodes (5): allow, deny, files, list-mode, config

### Community 430 - "policy"
Cohesion: 0.40
Nodes (5): allow, deny, files, list-mode, policy

### Community 431 - "validate-compile"
Cohesion: 0.40
Nodes (5): validate-compile, allow, deny, files, list-mode

### Community 432 - "sb_parse_action"
Cohesion: 0.50
Nodes (4): sb_parse_action, SB_PARSE_DROP, SB_PARSE_OK, SB_PARSE_PASSTHROUGH

### Community 433 - "apply"
Cohesion: 0.50
Nodes (4): deny, files, list-mode, apply

### Community 434 - "driver"
Cohesion: 0.50
Nodes (4): deny, files, list-mode, driver

### Community 435 - "events"
Cohesion: 0.50
Nodes (4): deny, files, list-mode, events

### Community 436 - "observe"
Cohesion: 0.50
Nodes (4): deny, files, list-mode, observe

### Community 437 - "reconcile"
Cohesion: 0.50
Nodes (4): deny, files, list-mode, reconcile

### Community 438 - "validate-tests"
Cohesion: 0.50
Nodes (4): validate-tests, deny, files, list-mode

## Knowledge Gaps
- **135 isolated node(s):** `saddr`, `daddr`, `in_if`, `out_if`, `dport` (+130 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 2400 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **38 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Songbird – Control Plane, Detailed Design` connect `Songbird – Control Plane, Detailed Design` to `policy/explain.go`, `control-plane.md`, `LoadDocuments`, `format.go`, `BuildTree`?**
  _High betweenness centrality (0.012) - this node is a cross-community bridge._
- **What connects `saddr`, `daddr`, `in_if` to the rest of the system?**
  _135 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Project Documents and ADR Index` be split into smaller, more focused modules?**
  _Cohesion score 0.09057971014492754 - nodes in this community are weakly interconnected._
- **Why does `13. Change log` connect `LoadDocuments` to `model_test.go`, `Songbird – Control Plane, Detailed Design`, `testing.T`, `format.go`, `checker`, `BuildTree`?**
  _High betweenness centrality (0.007) - this node is a cross-community bridge._
- **Should `Data Plane Internals` be split into smaller, more focused modules?**
  _Cohesion score 0.14285714285714285 - nodes in this community are weakly interconnected._
- **Why does `Configuration schema README (v1alpha1)` connect `Project Documents and ADR Index` to `adr/README.md`, `TP Test Plan (docs/test-plan.md)`, `Validator Corpus`?**
  _High betweenness centrality (0.004) - this node is a cross-community bridge._
- **Should `Conntrack and Packaging` be split into smaller, more focused modules?**
  _Cohesion score 0.09956709956709957 - nodes in this community are weakly interconnected._