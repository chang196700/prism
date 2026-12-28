//! Small independent wire examples. The distributed layout is exercised through
//! the same registry, event sink and span indexes as other embedded formats.
#![cfg(feature = "macho")]

use prism::{
    Limits, Memory, Reader, Report, Session, Source, formats, inspect, inspect_bytes, run,
};

const ARM: &[u8] = include_bytes!("../../../samples/arm64.macho");
const FAT: &[u8] = include_bytes!("../../../samples/universal.macho");

fn words(values: &[u32], little: bool) -> Vec<u8> {
    values
        .iter()
        .flat_map(|v| {
            if little {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            }
        })
        .collect()
}
fn image(wide: bool, little: bool, count: u32, commands: &[u8]) -> Vec<u8> {
    let mut bytes = words(
        &[
            if wide { 0xfeedfacf } else { 0xfeedface },
            match (wide, little) {
                (false, false) => 18,
                (true, false) => 0x01000012,
                (false, true) => 7,
                (true, true) => 0x0100000c,
            },
            0,
            1,
            count,
            commands.len() as u32,
            0,
        ],
        little,
    );
    if wide {
        bytes.extend([0; 4]);
    }
    bytes.extend(commands);
    bytes
}
fn valid(bytes: &[u8]) -> Report {
    let r = inspect_bytes(bytes, None);
    assert_eq!(
        r.data.format.as_deref(),
        Some("mach-o"),
        "{:?}",
        r.diagnostics
    );
    assert_eq!(r.validation_exit(), 0, "{:?}", r.diagnostics);
    r
}
fn bad(bytes: &[u8], expected: &str) {
    let r = inspect_bytes(bytes, Some("mach-o"));
    assert_eq!(r.exit_code, 3, "{:?}", r.diagnostics);
    assert!(
        r.diagnostics.iter().any(|d| d.code == expected),
        "{expected}: {:?}",
        r.diagnostics
    );
    for field in r.data.fields() {
        assert!(field.spans.iter().all(|s| s.end() <= bytes.len() as u64));
    }
}

#[test]
fn architecture_names_ignore_capability_bits_and_keep_x1_subtypes() {
    for (subtype, name) in [
        (0_u32, "arm64"),
        (0x80000002, "arm64e"),
        (3, "arm64.x1"),
        (0x8000000c, "arm64e.x1"),
    ] {
        let mut bytes = image(true, true, 0, &[]);
        bytes[8..12].copy_from_slice(&subtype.to_le_bytes());
        let r = valid(&bytes);
        assert_eq!(r.data.get("header.architecture")[0].value, name);
        assert_eq!(r.data.get("header.cpusubtype")[0].value, subtype);
    }
}

#[test]
fn thin_headers_and_sections_cover_both_widths_and_byte_orders() {
    for (wide, le, arch) in [
        (false, false, "ppc"),
        (true, false, "ppc64"),
        (false, true, "i386"),
        (true, true, "arm64"),
    ] {
        let command_bytes = if wide { 152 } else { 124 };
        let data_at = if wide { 184 } else { 152 };
        let mut command = words(&[if wide { 25 } else { 1 }, command_bytes], le);
        // Exactly sixteen bytes is a valid segment name with no trailing NUL.
        command.extend(b"__12345678901234");
        let number = |v: u32| match (wide, le) {
            (false, _) => words(&[v], le),
            (true, true) => words(&[v, 0], le),
            (true, false) => words(&[0, v], le),
        };
        for v in [0, 4, data_at, 4] {
            command.extend(number(v))
        }
        command.extend(words(&[3, 3, 1, 0], le));
        command.extend(b"__item");
        command.extend([0; 10]);
        command.extend(b"__12345678901234");
        command.extend(number(0));
        command.extend(number(4));
        command.extend(words(&[data_at, 2, 0, 0, 0, 0, 0], le));
        if wide {
            command.extend([0; 4]);
        }
        let mut bytes = image(wide, le, 1, &command);
        bytes.extend(b"data");
        let r = valid(&bytes);
        assert_eq!(r.data.get("header.is_64")[0].value, wide);
        assert_eq!(r.data.get("header.little_endian")[0].value, le);
        assert_eq!(r.data.get("header.architecture")[0].value, arch);
        assert_eq!(
            r.data.get("load_commands[0].segname")[0].value,
            "__12345678901234"
        );
        assert_eq!(
            r.data.get("load_commands[0].sections[0].sectname")[0].value,
            "__item"
        );
        assert_eq!(
            r.data.get("load_commands[0].sections[0].data")[0].spans[0].offset,
            u64::from(data_at)
        );
    }
}

#[test]
fn universal_offsets_use_the_outer_file_and_names_link_to_their_storage() {
    let s = Session::new(Memory(FAT), Reader::Auto, Limits::default());
    assert_eq!(s.report().validation_exit(), 0);
    assert_eq!(s.get("fat_header.nfat_arch")[0].value, 2);
    for (i, base, arch) in [(0, 64u64, "x86_64"), (1, 384, "arm64")] {
        let get = |path: &str| s.get(&format!("slices[{i}].{path}"))[0];
        assert_eq!(get("header.architecture").value, arch);
        assert_eq!(get("header.cputype").spans[0].offset, base + 4);
        assert_eq!(get("load_commands[0].sections[0].offset").value, 264);
        let data = get("load_commands[0].sections[0].data");
        assert!(s.locate(base + 264, None).contains(&data));
        let mut bytes = [0; 6];
        s.read_field(data.id, 0, &mut bytes).unwrap();
        assert_eq!(&bytes, b"Prism!");
        let name = get("load_commands[3].symbols[0].name");
        assert_eq!(name.value, "_value");
        assert_eq!(name.spans[0].offset, base + 289);
        assert!(
            s.report()
                .data
                .links()
                .iter()
                .any(|l| l.from == name.id && l.to == get("load_commands[3].strings").id)
        );
        assert!(
            s.report()
                .data
                .links()
                .iter()
                .any(|l| l.from == s.get(&format!("slices[{i}]"))[0].id
                    && l.to == s.get(&format!("architectures[{i}]"))[0].id)
        );
    }
    // Architecture table order may differ from file order.
    let mut reversed = FAT.to_owned();
    reversed[8..48].rotate_left(20);
    assert_eq!(
        valid(&reversed).data.get("slices[0].header.architecture")[0].value,
        "arm64"
    );
}

#[test]
fn fat32_and_fat64_endian_is_independent_of_member_endian() {
    for wide in [false, true] {
        for le in [false, true] {
            let mut bytes = words(
                &[if wide { 0xcafebabf } else { 0xcafebabe }, 1, 0x0100000c, 0],
                le,
            );
            if wide {
                for n in [64u64, ARM.len() as u64] {
                    bytes.extend(if le { n.to_le_bytes() } else { n.to_be_bytes() });
                }
                bytes.extend(words(&[6, 0], le));
            } else {
                bytes.extend(words(&[64, ARM.len() as u32, 6], le));
            }
            bytes.resize(64, 0);
            bytes.extend(ARM);
            let r = valid(&bytes);
            assert_eq!(
                r.data.get("slices[0].header.architecture")[0].value,
                "arm64"
            );
            assert_eq!(
                r.data.get("architectures[0].size")[0].spans[0].len,
                if wide { 8 } else { 4 }
            );
        }
    }
    // The JVM class marker shares the first four bytes of a fat header.
    let mut class = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61, 0, 32, 7, 0];
    class.resize(8192, 0);
    for buf in [&class[..4], &class[..16], &class[..]] {
        let r = inspect_bytes(buf, None);
        assert_eq!(r.exit_code, 5);
        assert!(r.data.detection.unwrap().candidates.is_empty());
    }
}

#[test]
fn fat64_above_four_gib_reads_only_the_needed_ranges() {
    const AT: u64 = 0x1_0000_4000;
    struct Sparse(Vec<u8>);
    impl Source for Sparse {
        fn len(&self) -> u64 {
            AT + ARM.len() as u64
        }
        fn read_at(&self, at: u64, dst: &mut [u8]) -> prism::Result<()> {
            prism::core::check_range(at, dst.len() as u64, self.len())?;
            let src = if at < AT {
                assert!(at + dst.len() as u64 <= 4096);
                &self.0[at as usize..]
            } else {
                &ARM[(at - AT) as usize..]
            };
            dst.copy_from_slice(&src[..dst.len()]);
            Ok(())
        }
    }
    let mut header = words(
        &[
            0xcafebabf,
            1,
            0x0100000c,
            0,
            1,
            0x4000,
            0,
            ARM.len() as u32,
            14,
            0,
        ],
        false,
    );
    header.resize(4096, 0);
    let r = inspect(&Sparse(header), None, Limits::default());
    assert_eq!(r.validation_exit(), 0, "{:?}", r.diagnostics);
    assert_eq!(
        r.data.get("slices[0].load_commands[0].data")[0].spans[0].offset,
        AT + 264
    );
    assert!(r.data.usage.read < 8192);
}

#[test]
fn truncated_and_cross_slice_tables_are_rejected_before_dereferencing() {
    for cut in 0..FAT.len() {
        bad(
            &FAT[..cut],
            if cut < 8 {
                "input.truncated"
            } else if cut < 48 {
                "macho.arch_count"
            } else {
                "macho.slice"
            },
        );
    }
    for (at, value, code) in [
        (4, 0, "macho.arch_count"),
        (4, u32::MAX, "macho.arch_count"),
        (16, 8, "macho.slice"),
        (24, 64, "macho.align"),
        (36, 64, "macho.overlap"),
        (8, 7, "macho.cpu"),
        (20, 4, "input.truncated"),
    ] {
        let mut bytes = FAT.to_owned();
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
        bad(&bytes, code);
    }
    for (at, value, code) in [
        (0, 0u32, "macho.magic"),
        (16, u32::MAX, "macho.commands"),
        (20, 1024, "macho.commands"),
        (16, 3, "macho.command_total"),
        (36, 0, "macho.cmdsize"),
        (36, 151, "macho.cmdsize"),
        (36, 240, "macho.cmdsize"),
        (36, 16, "macho.command_size"),
        (96, 2, "macho.sections"),
        (80, 33, "macho.segment_data"),
        (152, 288, "macho.section_data"),
        (164, 99, "macho.relocations"),
        (204, 30, "macho.tools"),
        (248, 292, "macho.symtab"),
        (256, 292, "macho.strtab"),
        (272, 9, "macho.name_index"),
    ] {
        let mut bytes = FAT.to_owned();
        bytes[64 + at..68 + at].copy_from_slice(&value.to_le_bytes());
        bad(&bytes, code);
    }
    let mut bytes = ARM.to_owned();
    bytes[295] = b'!';
    bad(&bytes, "macho.name");
}

#[test]
fn zero_fill_and_symbol_previews_do_not_fabricate_ranges() {
    for kind in [1u32, 12, 18] {
        let mut bytes = ARM.to_owned();
        bytes[168..172].copy_from_slice(&kind.to_le_bytes());
        bytes[152..156].fill(0);
        bytes[144..152].copy_from_slice(&u64::MAX.to_le_bytes());
        let r = valid(&bytes);
        assert!(r.data.get("load_commands[0].sections[0].data").is_empty());
    }
    let desc = formats::find("mach").unwrap();
    let r = run(
        &Memory(ARM),
        &desc.with_parameters(&[("symbol_limit", 0)]),
        Limits::default(),
    );
    assert_eq!(r.validation_exit(), 0);
    assert!(r.data.get("load_commands[3].symbols[0]").is_empty());
    assert_eq!(
        r.data.get("load_commands[3].symbols_truncated")[0].value,
        true
    );
    assert_eq!(r.data.get("load_commands[3].symbols")[0].spans[0].len, 16);
}

#[test]
fn command_relative_paths_and_image_relative_data_use_different_bases() {
    let mut commands = words(&[0x80000028, 24, 152, 0, 1024, 0], true);
    commands.extend(words(&[12, 40, 24, 0, 0x10000, 0x10000], true));
    commands.extend(b"libdemo.dylib\0\0\0");
    commands.extend(words(&[0x8000001c, 24, 12], true));
    commands.extend(b"@loader\0\0\0\0\0");
    commands.extend(words(&[0x1d, 16, 152, 4], true));
    commands.extend(words(&[0x777, 16, 42, 43], true));
    let mut bytes = image(true, true, 5, &commands);
    assert_eq!(bytes.len(), 152);
    bytes.extend(b"data");
    let r = valid(&bytes);
    assert_eq!(r.data.get("load_commands[0].entry")[0].spans[0].offset, 152);
    assert_eq!(
        r.data.get("load_commands[1].name")[0].value,
        "libdemo.dylib"
    );
    assert_eq!(r.data.get("load_commands[2].path")[0].value, "@loader");
    assert_eq!(r.data.get("load_commands[3].data")[0].spans[0].len, 4);
    assert_eq!(
        r.data.get("load_commands[4].payload")[0].spans[0].offset,
        144
    );
    for (at, word, issue) in [
        (40, 156u32, "macho.entry"),
        (64, 23, "macho.string_offset"),
        (104, 24, "macho.string_offset"),
        (132, 8, "macho.data"),
    ] {
        let mut broken = bytes.clone();
        broken[at..at + 4].copy_from_slice(&word.to_le_bytes());
        bad(&broken, issue);
    }
    bytes[108..120].fill(b'A');
    bad(&bytes, "macho.string");
}

#[test]
fn dylib_use_marker_requires_the_extended_path_offset() {
    for le in [true, false] {
        let mut command = words(&[12, 40, 28, 0x1a741800, 1, 2, 9], le);
        command.extend(b"libX.dylib\0\0");
        let r = valid(&image(true, le, 1, &command));
        assert_eq!(r.data.get("load_commands[0].flags")[0].value, 9);
        assert_eq!(r.data.get("load_commands[0].name")[0].value, "libX.dylib");
        assert!(r.data.get("load_commands[0].timestamp").is_empty());
        let mut old = words(&[12, 40, 24, 0x1a741800, 1, 2], le);
        old.extend(b"libdemo.dylib\0\0\0");
        let r = valid(&image(true, le, 1, &old));
        assert!(r.data.get("load_commands[0].flags").is_empty());
        assert_eq!(
            r.data.get("load_commands[0].timestamp")[0].value,
            0x1a741800
        );
    }
}

#[test]
fn count_and_size_validation_precedes_variable_length_reads() {
    for (command, issue) in [
        (vec![0x19, 8], "macho.command_size"),
        (vec![1, 8], "macho.segment_width"),
        (vec![0x80000028, 8], "macho.command_size"),
        (vec![12, 8], "macho.command_size"),
        (vec![0x32, 24, 1, 0, 0, u32::MAX], "macho.tools"),
        (vec![5, 16, 1, u32::MAX], "macho.thread"),
        (vec![0x31, 8], "macho.command_size"),
        (vec![0x1b, 8], "macho.command_size"),
        (vec![2, 8], "macho.command_size"),
        (vec![0xb, 8], "macho.command_size"),
        (vec![0x80000022, 8], "macho.command_size"),
        (vec![0x80000033, 8], "macho.command_size"),
        (vec![0x2c, 8], "macho.command_size"),
    ] {
        bad(&image(true, true, 1, &words(&command, true)), issue);
    }
    let mut commands = vec![5, 24, 4, 2, 1, 2, 0x80000022, 48, 32, 8];
    commands.extend([0; 8]);
    commands.extend([0x80000034, 16, 56, 48]);
    let r = valid(&image(true, true, 3, &words(&commands, true)));
    assert_eq!(r.data.get("load_commands[0].states[0].flavor")[0].value, 4);
    assert_eq!(r.data.get("load_commands[1].rebase")[0].spans[0].offset, 32);
    assert_eq!(r.data.get("load_commands[2].data")[0].spans[0].len, 48);
}

#[test]
fn archive_members_are_opaque_and_nested_wrappers_do_not_recurse() {
    let mut bytes = words(&[0xcafebabe, 1, 7, 3, 32, 8, 5], false);
    bytes.resize(32, 0);
    bytes.extend(b"!<arch>\n");
    let r = inspect_bytes(&bytes, None);
    assert_eq!(r.exit_code, 0);
    assert_eq!(r.validation_exit(), 5);
    assert_eq!(r.data.get("slices[0].archive")[0].spans[0].len, 8);
    assert_eq!(r.diagnostics[0].code, "macho.archive");
    bytes[32..36].copy_from_slice(&0xcafebabeu32.to_be_bytes());
    bad(&bytes, "macho.magic");
}
