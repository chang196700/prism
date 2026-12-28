use serde_json::Value;
use std::{
    path::Path,
    process::{Command, Output},
};
fn invoke(args: &[&str], exit: i32) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_prism"))
        .args(args)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(exit),
        "{args:?} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}
fn json(out: Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap()
}
#[test]
fn get_and_inspect() {
    let get = invoke(&["get", "samples/header64le.elf", "header.entry"], 0);
    assert_eq!(get.stdout, b"4198400\n");
    assert!(get.stderr.is_empty());
    let r = json(invoke(
        &["inspect", "samples/split.png", "--output", "json"],
        0,
    ));
    assert_eq!(r["version"], 1);
    assert_eq!(r["format"], "png");
    assert_eq!(r["validation"], "passed");
    assert!(r.get("diagnostics").is_none());
    let l = json(invoke(
        &[
            "locate",
            "samples/ipv4-tcp.bin",
            "-f",
            "ipv4",
            "0x0",
            "--bit",
            "1",
            "-o",
            "json",
        ],
        0,
    ));
    assert!(
        l["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["path"] == "ipv4.version")
    );
    assert!(
        !l["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["path"] == "ipv4.ihl")
    );
    let c = json(invoke(
        &["get", "samples/log.json", "tag", "-f", "json", "-o", "json"],
        0,
    ));
    assert_eq!(c["fields"].as_array().unwrap().len(), 2);
}
#[test]
fn ci_channels_and_codes() {
    let out = invoke(
        &[
            "hex",
            "01 03 00 00 00 0a c5 fc",
            "--format",
            "modbus-rtu",
            "--output",
            "ndjson",
        ],
        3,
    );
    let rows = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rows.first().unwrap()["type"], "report");
    assert_eq!(rows.last().unwrap()["data"]["exit_code"], 3);
    assert!(rows.iter().all(|r| r["type"] != "diagnostic"));
    let error: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(error["data"]["code"], "rtu.crc");
    assert_eq!(error["data"]["offset"], 6);
    for (args, code) in [
        (vec!["hex", "01Z"], 2),
        (vec!["get", "samples/split.png", "unknown"], 3),
        (vec!["inspect", "samples/absent"], 4),
        (vec!["inspect", "samples"], 5),
        (vec!["inspect", "samples/frame.bin"], 5),
        (vec!["inspect", "samples/split.png", "--max-fields", "1"], 6),
        (
            vec![
                "inspect",
                "samples/frame.bin",
                "--schema",
                "samples/log.json",
            ],
            7,
        ),
        (
            vec!["validate", "samples/segment.tcp", "--format", "tcp"],
            5,
        ),
        (
            vec![
                "hex",
                "01",
                "--format",
                "json",
                "--schema",
                "samples/frame.ksy",
            ],
            2,
        ),
    ] {
        let out = invoke(&args, code);
        assert!(!out.stderr.is_empty(), "{args:?}");
    }
    let d = json(invoke(&["hex", "31 03 00 00 00 0a c5 cd", "-o", "json"], 5));
    assert_eq!(d["detection"]["candidates"].as_array().unwrap().len(), 0);
    assert_eq!(d["status"], "needs_selection");
    assert_eq!(d["exit_code"], 5);
}
#[test]
fn explicit_schema_has_its_own_field_paths() {
    let s = json(invoke(
        &[
            "get",
            "samples/header32be.elf",
            "header.entry_point",
            "--schema",
            "@ksy/elf",
            "-o",
            "json",
        ],
        0,
    ));
    assert_eq!(s["fields"][0]["value"], 0x401000);
    assert_eq!(s["schema"]["dialect"], "ksy");
    for f in ["samples/frame.ksy", "samples/frame.prism"] {
        let r = json(invoke(
            &[
                "get",
                "samples/frame.bin",
                "length",
                "--schema",
                f,
                "-o",
                "json",
            ],
            0,
        ));
        assert_eq!(r["fields"][0]["value"], 2);
        assert_eq!(r["fields"][0]["spans"][0]["bit"], 4);
    }
}
#[test]
fn batch_errors_and_safe_output() {
    let out = invoke(
        &[
            "validate",
            "samples/split.png",
            "samples/absent",
            "samples/arm64.macho",
            "-o",
            "json",
        ],
        4,
    );
    assert!(!out.stderr.is_empty());
    let list = json(out);
    assert_eq!(list[0]["validation"], "passed");
    assert_eq!(list[1]["exit_code"], 4);
    assert_eq!(list[2]["format"], "mach-o");
    let before = std::fs::read("../../samples/log.json").unwrap();
    invoke(
        &["inspect", "samples/split.png", "--out", "samples/log.json"],
        8,
    );
    assert_eq!(before, std::fs::read("../../samples/log.json").unwrap());
    let diff = json(invoke(
        &[
            "diff",
            "samples/request.rtu",
            "samples/response.rtu",
            "--structured",
            "-f",
            "modbus-rtu",
            "-o",
            "json",
        ],
        0,
    ));
    assert!(
        diff["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "quantity")
    );
    assert!(!diff["ranges"].as_array().unwrap().is_empty());
}
#[test]
fn language_and_terminal_safety() {
    let out = invoke(
        &[
            "validate",
            "samples/log.json",
            "-f",
            "json",
            "--lang",
            "zh-CN",
        ],
        0,
    );
    assert!(String::from_utf8(out.stdout).unwrap().contains("通过"));
    let a = invoke(
        &[
            "inspect",
            "samples/log.json",
            "-f",
            "json",
            "--lang",
            "zh-CN",
            "-o",
            "json",
        ],
        0,
    );
    let b = invoke(
        &["inspect", "samples/log.json", "-f", "json", "-o", "json"],
        0,
    );
    assert_eq!(a.stdout, b.stdout);
    let escaped = invoke(
        &[
            "hex",
            "7b 22 5c 75 30 30 31 62 5b 32 4a 22 3a 31 7d",
            "--format",
            "json",
        ],
        0,
    );
    assert!(!escaped.stdout.contains(&0x1b));
    #[cfg(feature = "tui")]
    {
        let out = invoke(&["tui", "samples/split.png"], 5);
        assert!(out.stdout.is_empty() && !out.stderr.contains(&0x1b));
    }
}

#[test]
fn progress_does_not_change_results() {
    let out = invoke(
        &["inspect", "samples/split.png", "--progress", "-o", "json"],
        0,
    );
    let plain = invoke(&["inspect", "samples/split.png", "-o", "json"], 0);
    assert_eq!(out.stdout, plain.stdout);
    let rows = String::from_utf8(out.stderr)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect::<Vec<_>>();
    assert!(rows.iter().all(|row| row["type"] == "progress"));
    assert_eq!(rows.first().unwrap()["data"]["stage"], "inspect");
    let end = &rows.last().unwrap()["data"];
    assert_eq!(end["stage"], "done");
    assert_eq!(end["fields"], json(plain)["usage"]["field_count"]);
}

#[test]
fn definition_and_data_coordinates_stay_machine_readable() {
    let output = invoke(
        &[
            "hex",
            "A2 41 42 00",
            "--schema",
            "samples/frame.prism",
            "-o",
            "json",
        ],
        3,
    );
    let info: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(info["data"]["definition"]["line"], 5);
    assert_eq!(info["data"]["definition"]["column"], 3);
    assert_eq!(info["data"]["offset"], 3);
    assert_eq!(json(output)["status"], "invalid");
    let ok = json(invoke(
        &[
            "validate",
            "samples/frame.bin",
            "--schema",
            "samples/frame.ksy",
            "--rules",
            "samples/frame.rules",
            "-o",
            "json",
        ],
        0,
    ));
    assert_eq!(ok["schema"]["rules"][0]["name"], "length_ok");
    assert_eq!(ok["checks"][1]["rule_index"], 0);
    assert_eq!(ok["checks"][2]["rule_index"], 1);
}

#[test]
fn copied_executable_requires_no_description_directory() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("prism-standalone-{}-{now}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let dir = fs::canonicalize(dir).unwrap();
    let exe = dir.join(format!("prism{}", std::env::consts::EXE_SUFFIX));
    fs::copy(env!("CARGO_BIN_EXE_prism"), &exe).unwrap();
    let call = |args: &[&str], exit: i32| {
        let out = Command::new(&exe)
            .args(args)
            .current_dir(&dir)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(exit),
            "{args:?} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };
    let list = json(call(&["formats", "-o", "json"], 0));
    for entry in list["data"].as_array().unwrap() {
        assert_eq!(entry["storage"], "embedded");
        assert_eq!(entry["dialect"], "prism");
        assert_eq!(entry["exact"].as_str().unwrap().len(), 64);
        assert_eq!(entry["no_alloc"], true);
    }
    let samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples");
    let cases = include_str!("../../../fixtures/catalog.tsv")
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<_> = line.split('\t').collect();
            (f[0], f[1], f[3] == "1", f[4].parse().unwrap())
        });
    assert_eq!(
        cases.clone().count(),
        list["data"].as_array().unwrap().len()
    );
    for (id, file, auto, modules) in cases.chain([
        ("mach-o", "universal.macho", true, 0),
        ("pe", "header64.pe", true, 0),
    ]) {
        fs::copy(samples.join(file), dir.join("input")).unwrap();
        let explicit = json(call(&["inspect", "input", "-f", id, "-o", "json"], 0));
        assert_eq!(explicit["format"], id);
        assert_eq!(explicit["schema"]["storage"], "embedded");
        if auto {
            let automatic = json(call(&["inspect", "input", "-o", "json"], 0));
            assert_eq!(automatic["fields"], explicit["fields"]);
            assert_eq!(automatic["schema"], explicit["schema"]);
        } else {
            let unknown = json(call(&["inspect", "input", "-o", "json"], 5));
            assert_eq!(unknown["detection"]["candidates"], serde_json::json!([]));
            assert!(unknown["fields"].as_array().unwrap().is_empty());
        }
        if modules > 0 {
            let ksy = format!("@ksy/{id}");
            let offline = json(call(
                &[
                    "inspect", "input", "--schema", &ksy, "--expand", "-o", "json",
                ],
                0,
            ));
            assert_eq!(offline["schema"]["dialect"], "ksy");
            assert_eq!(
                offline["schema"]["modules"].as_array().unwrap().len(),
                modules
            );
        }
    }
    fs::remove_file(dir.join("input")).unwrap();
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    // A layout with the same ID must only run on explicit request.
    fs::create_dir(dir.join("formats")).unwrap();
    fs::write(
        dir.join("formats/modbus-rtu.prism"),
        "layout modbus-rtu {\nfield root.alternative = uint(0,1,0)\n}",
    )
    .unwrap();
    let input = "01 03 00 00 00 0A C5 CD";
    let default = json(call(&["hex", input, "-f", "modbus", "-o", "json"], 0));
    assert_eq!(default["fields"][0]["name"], "unit_id");
    let external = json(call(
        &[
            "hex",
            input,
            "--schema",
            "formats/modbus-rtu.prism",
            "-o",
            "json",
        ],
        0,
    ));
    assert_eq!(external["fields"][0]["name"], "alternative");
    call(&["hex", input, "--schema", "@ksy/nonexistent"], 7);
    call(&["hex", input, "--schema", "missing.prism"], 7);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn signatures_only_and_explicit_format_selection() {
    let mz = "4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00 b8 00 00 00";
    let out = invoke(&["hex", mz], 5);
    let message = String::from_utf8(out.stderr).unwrap();
    assert!(out.stdout.is_empty() && message.contains("format.unknown"));
    assert!(message.contains("--format") && !message.contains("ipv4"));
    for (file, explicit) in [
        ("ipv4-tcp.bin", "ipv4"),
        ("request.rtu", "modbus"),
        ("log.json", "json"),
        ("segment.tcp", "tcp"),
    ] {
        let file = format!("samples/{file}");
        let d = json(invoke(&["detect", &file, "-o", "json"], 5));
        assert!(d["selected"].is_null());
        assert_eq!(d["data"]["candidates"], serde_json::json!([]));
        invoke(&["inspect", &file, "-f", explicit], 0);
    }
    let file = "samples/universal.macho";
    for flag in ["mach", "macho", "mach-o"] {
        let r = json(invoke(&["inspect", file, "-f", flag, "-o", "json"], 0));
        assert_eq!(r["format"], "mach-o");
    }
    let auto = json(invoke(&["detect", file, "-o", "json"], 0));
    assert_eq!(auto["selected"], "mach-o");
    assert_eq!(
        invoke(&["get", file, "slices[1].header.architecture"], 0).stdout,
        b"\"arm64\"\n"
    );
    let bad = invoke(&["hex", "00000000", "-f", "mach", "--lang", "zh-CN"], 3);
    assert!(
        String::from_utf8(bad.stderr)
            .unwrap()
            .contains("Mach-O 文件签名无效")
    );
}

#[test]
fn layout_parameters_and_ambiguous_signatures_never_select_silently() {
    let r = json(invoke(
        &[
            "inspect",
            "samples/dns.pcapng",
            "--param",
            "decode_packets=0",
            "-f",
            "pcap-ng",
            "-o",
            "json",
        ],
        0,
    ));
    assert_eq!(r["format"], "pcapng");
    assert_eq!(
        r["schema"]["parameters"],
        serde_json::json!([["decode_packets", 0]])
    );
    assert!(
        r["fields"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| !v["path"].as_str().unwrap().contains(".dns"))
    );
    let r = invoke(
        &[
            "get",
            "samples/request.mbap",
            "quantity",
            "-f",
            "mbtcp",
            "--param",
            "direction=0x1",
        ],
        0,
    );
    assert_eq!(r.stdout, b"10\n");
    for (args, exit) in [
        (
            vec!["inspect", "samples/dns.pcap", "--param", "decode_dns=0"],
            2,
        ),
        (
            vec![
                "inspect",
                "samples/dns.pcap",
                "-f",
                "pcap",
                "--param",
                "bad",
            ],
            2,
        ),
        (
            vec![
                "inspect",
                "samples/dns.pcap",
                "-f",
                "pcap",
                "--param",
                "unknown=0",
            ],
            7,
        ),
        (
            vec![
                "inspect",
                "samples/dns.pcap",
                "-f",
                "pcap",
                "--param",
                "decode_dns=0",
                "--param",
                "decode_dns=1",
            ],
            7,
        ),
    ] {
        invoke(&args, exit);
    }
    let mut bytes = std::fs::read("../../samples/header32.pe").unwrap();
    bytes[257..263].copy_from_slice(b"ustar\0");
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let ambiguous = invoke(&["hex", &hex], 5);
    assert!(ambiguous.stdout.is_empty());
    let stderr = String::from_utf8(ambiguous.stderr).unwrap();
    assert!(
        stderr.contains("--format") && stderr.contains("tar") && stderr.contains("pe"),
        "{stderr}"
    );
    let z = invoke(&["hex", "4d5a0000", "-f", "pe", "--lang", "zh-CN"], 3);
    assert!(
        String::from_utf8(z.stderr)
            .unwrap()
            .contains("输入意外结束")
    );
    let z = invoke(&["hex", "00000000", "-f", "pe", "--lang", "zh-CN"], 3);
    assert!(
        String::from_utf8(z.stderr)
            .unwrap()
            .contains("缺少 DOS 签名")
    );
}
