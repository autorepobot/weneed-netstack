// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

fn run(args: &[&str]) -> String {
    let args = args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let json = super::run(&args).expect("benchmark completed");
    assert!(json.trim_end().ends_with("\"hash_ok\":true}"), "{json}");
    json
}

#[test]
fn mixed_fragment_scenario_reports_effective_settings_and_absent_rtt() {
    let json = run(&["--engine", "udp", "--udp-mode", "u4", "--flows", "1", "--shards", "2",
        "--payload-bytes", "512", "--packets-per-flow", "8", "--udp-sharded", "--udp-batch"]);
    for field in ["\"flows\":8,", "\"shards\":1,", "\"runtime_threads\":2,", "\"payload_bytes\":3000,",
        "\"tcp_payload_bytes\":262144,", "\"packets_per_flow\":32,", "\"inflight\":null,",
        "\"batch_api\":false,", "\"transparent\":false,", "\"sharded_transparent\":false,",
        "\"rtt_p50_us\":null,", "\"rtt_p95_us\":null,", "\"rtt_p99_us\":null,"] {
        assert!(json.contains(field), "missing {field}: {json}");
    }
}

#[test]
fn smol_waits_for_real_link_events_in_both_directions() {
    for duplex in [false, true] {
        let mut args = vec!["--engine", "smol", "--rtt-ms", "10", "--payload-bytes", "32768",
            "--socket-buffer-bytes", "4096", "--timeout-seconds", "8"];
        if duplex { args.push("--full-duplex"); }
        run(&args);
    }
}

#[test]
fn tcp_mobile_report_matches_the_profile_used_by_the_runner() {
    let json = run(&["--engine", "self", "--mobile", "--socket-buffer-bytes", "4096"]);
    let limit = weneed_netstack_proto::budget::NetstackBudgetConfig::mobile().per_flow_max_rx_bytes;
    assert!(json.contains(&format!("\"socket_buffer_bytes\":{limit},")));
    assert!(json.contains("\"socket_buffer_option_bytes\":4096,"));
    let args = ["--engine", "smol", "--mobile"].map(str::to_owned);
    assert!(super::run(&args).unwrap_err().contains("mobile budget"));
}

#[test]
fn tcp_flow_bound_matches_the_last_distinct_client_port() {
    for engine in ["self", "smol"] {
        for (count, fits) in [("45536", true), ("45537", false)] {
            let args = ["--engine", engine, "--flows", count].map(str::to_owned);
            assert_eq!(super::parse_args(&args).is_ok(), fits);
        }
    }
}

#[test]
fn tcp_requires_a_filename_for_requested_output() {
    assert!(super::parse_args(&["--output".to_string()]).is_err());
}

#[test]
fn short_smol_flow_reports_the_passive_open_with_early_fin() {
    let json = run(&["--engine", "smol", "--rtt-ms", "40", "--flows", "4",
        "--payload-bytes", "16", "--timeout-seconds", "8"]);
    for key in ["connect_p50_ms", "connect_p95_ms", "connect_p99_ms"] {
        let field = format!("\"{key}\":");
        let (_, rest) = json.split_once(&field).expect("timing field");
        let (value, _) = rest.split_once(',').expect("field terminator");
        let elapsed = value.parse::<u64>().expect("millisecond timestamp");
        // Even the first one-way leg takes 20 ms on this simulated link.
        assert!(elapsed >= 20, "missing passive-open time: {json}");
    }
}

#[test]
fn mixed_scenario_wire_count_includes_the_injected_input() {
    let json = run(&["--engine", "udp", "--udp-mode", "u4", "--flows", "8", "--packets-per-flow", "512"]);
    let counter = |name: &str| {
        let prefix = format!("\"{name}\":");
        let (_, suffix) = json.split_once(&prefix).expect("reported counter");
        suffix.split(',').next().unwrap().parse::<u64>().unwrap()
    };
    let fragment_frames = 3 * counter("reassembled_ok");
    let injected = fragment_frames + counter("flood_packets_injected");
    // The window also includes ordinary TCP traffic and its acknowledgments.
    assert!(counter("wire_packets") > injected, "{json}");
}

#[test]
fn tcp_transfer_validates_the_effective_socket_buffer() {
    for engine in ["self", "smol"] {
        let args = ["--engine", engine, "--socket-buffer-bytes", "0"].map(str::to_owned);
        assert!(super::parse_args(&args).unwrap_err().contains("--socket-buffer-bytes"));
        let positive = ["--engine", engine, "--socket-buffer-bytes", "1"].map(str::to_owned);
        assert!(super::parse_args(&positive).is_ok());
    }
    // The mobile runner obtains its effective limits from the mobile budget profile.
    let mobile = ["--mobile", "--socket-buffer-bytes", "0"].map(str::to_owned);
    assert!(super::parse_args(&mobile).is_ok());
}

#[test]
fn repeated_engine_selects_the_last_backend_before_parsing_its_flags() {
    let args = ["--engine", "udp", "--engine", "self", "--udp-mode", "u1", "--packets-per-flow", "1"]
        .map(str::to_owned);
    assert!(super::run(&args).is_err_and(|s| s.contains("--udp-mode")));
}

#[test]
fn repeated_output_writes_only_the_last_requested_destination() {
    for engine in ["self", "udp"] {
        let base = std::env::temp_dir().join(format!("weneed-cli-{}-{engine}", std::process::id()));
        let first = base.with_extension("first");
        let last = base.with_extension("last");
        let mut args = vec!["--engine", engine, "--payload-bytes", "16", "--output",
            first.to_str().unwrap(), "--output", last.to_str().unwrap()];
        if engine == "udp" { args.extend(["--packets-per-flow", "1"]); }
        let json = run(&args);
        let a = std::fs::read_to_string(&first).ok();
        let b = std::fs::read_to_string(&last).ok();
        let _ = std::fs::remove_file(first);
        let _ = std::fs::remove_file(last);
        assert!(a.is_none());
        assert_eq!(b.as_deref().map(str::trim_end), Some(json.as_str()));
    }
}

#[test]
fn flag_like_path_is_consumed_as_an_option_value() {
    let args = ["--output", "--engine", "--mobile", "--engine", "self"].map(str::to_owned);
    assert_eq!(super::last_option(&args, "--output"), Some("--engine"));
    assert_eq!(super::last_option(&args, "--engine"), Some("self"));
}

#[test]
fn both_tcp_benchmarks_use_and_report_the_bounded_ack_delay() {
    for engine in ["self", "smol"] {
        for (option, expected) in [("0", 0), ("40", 40), ("499", 499), ("500", 499), ("18446744073709551615", 499)] {
            let args = ["--engine", engine, "--ack-delay-ms", option].map(str::to_owned);
            assert_eq!(super::parse_args(&args).unwrap().ack_delay_ms, expected);
        }
    }
}
