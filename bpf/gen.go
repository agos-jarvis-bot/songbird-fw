// Package bpf holds Songbird's eBPF C sources and bpf2go-generated Go bindings
// and embedded ELF objects (ADR-0016, detailed-design/data-plane.md §11).
//
// Regenerate with `go generate ./bpf/...` (requires clang and libbpf-dev).
package bpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Wextra -Werror" -target bpfel -type sb_meta -type bitmap -type ct_key -type ct_entry -type ct_pending_entry -type flow_event -type if_logical_key -type local_addr_key -type local_in_cfg -type ruleset_key -type lpm_policy_key -type ruleset_meta_val -type rule_name_key -type rule_name_val -type frag_v4_key -type dnat_cand_key -type dnat_cand_val -type blocklist_key -type counter_val -type gen_ctl_val -type gen_header_val -type drop_reason songbird ./c/songbird.bpf.c -- -I./c -I/usr/include/x86_64-linux-gnu
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Wextra -Werror" -target bpfel -type sb_parsed_pkt parseharness ./c/parser_harness.bpf.c -- -I./c -I/usr/include/x86_64-linux-gnu
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Wextra -Werror" -target bpfel -type sb_class_input -type sb_class_result -type ruleset_key -type lpm_policy_key -type bitmap -type gen_ctl_val classharness ./c/classifier_harness.bpf.c -- -I./c -I/usr/include/x86_64-linux-gnu
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Wextra -Werror" -target bpfel -type sb_test_ifs -type ruleset_key -type lpm_policy_key -type bitmap -type gen_ctl_val -type ct_key -type ct_entry -type ct_pending_entry -type flow_event -type ev_rl_val -type ct_timeouts_val ctharness ./c/conntrack_harness.bpf.c -- -I./c -I/usr/include/x86_64-linux-gnu
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Wextra -Werror" -target bpfel invharness ./c/invariants_harness.bpf.c -- -I./c -I/usr/include/x86_64-linux-gnu
