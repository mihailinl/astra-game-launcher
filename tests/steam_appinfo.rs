// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Steam's `appinfo.vdf`, v28 and v29, built here byte by byte: the launch entry for an OS, and
//! a truncated or corrupt file answering `None` instead of panicking.

mod common;

use std::path::Path;

use astra_game_launcher::{
    ANTI_CHEAT_SIGNATURES, Accept, CatalogueTrouble, Ctx, ONLINE_CATEGORIES, Platform,
    VAC_CATEGORY, VALVE_ANTI_CHEAT, appinfo_in, catalogue_trouble, codes, games_of, install,
    installed, launch_executable, launch_programs, online_codes, online_game, plan_install,
    prepare_launch, store_categories, store_categories_of, uninstall, vac_verdict,
    valve_anti_cheat, valve_anti_cheat_of,
};
use common::*;
use sha2::Digest;

const V28: u32 = 0x0756_4428;
const V29: u32 = 0x0756_4429;
const V42: u32 = 0x0756_442A;
const APP: u32 = 2_527_500;

/// A KeyValues value, with every type the format documents.
enum V {
    Obj(Vec<(&'static str, V)>),
    Str(&'static str),
    I32(i32),
    F32(f32),
    Ptr(u32),
    WStr(&'static str),
    Color(u32),
    U64(u64),
    I64(i64),
}

use V::*;

/// Encodes KeyValues: inline keys (v28) or indices into `table` (v29).
struct Enc<'t> {
    out: Vec<u8>,
    table: Option<&'t mut Vec<String>>,
}

impl Enc<'_> {
    fn key(&mut self, k: &str) {
        match &mut self.table {
            None => {
                self.out.extend_from_slice(k.as_bytes());
                self.out.push(0);
            }
            Some(t) => {
                let i = t.iter().position(|s| s == k).unwrap_or_else(|| {
                    t.push(k.to_owned());
                    t.len() - 1
                });
                self.out.extend_from_slice(&(i as u32).to_le_bytes());
            }
        }
    }

    fn object(&mut self, entries: &[(&str, V)]) {
        for (k, v) in entries {
            let ty: u8 = match v {
                Obj(_) => 0x00,
                Str(_) => 0x01,
                I32(_) => 0x02,
                F32(_) => 0x03,
                Ptr(_) => 0x04,
                WStr(_) => 0x05,
                Color(_) => 0x06,
                U64(_) => 0x07,
                I64(_) => 0x0A,
            };
            self.out.push(ty);
            self.key(k);
            match v {
                Obj(children) => self.object(children),
                Str(s) => {
                    self.out.extend_from_slice(s.as_bytes());
                    self.out.push(0);
                }
                I32(n) => self.out.extend_from_slice(&n.to_le_bytes()),
                F32(n) => self.out.extend_from_slice(&n.to_le_bytes()),
                Ptr(n) | Color(n) => self.out.extend_from_slice(&n.to_le_bytes()),
                WStr(s) => {
                    for u in s.encode_utf16().chain([0]) {
                        self.out.extend_from_slice(&u.to_le_bytes());
                    }
                }
                U64(n) => self.out.extend_from_slice(&n.to_le_bytes()),
                I64(n) => self.out.extend_from_slice(&n.to_le_bytes()),
            }
        }
        self.out.push(0x08);
    }
}

/// An app's KeyValues: `appinfo` with `common`, and `config/launch` when `launch` is given.
fn app(appid: u32, launch: Option<Vec<(&'static str, V)>>) -> Vec<(&'static str, V)> {
    let mut appinfo = vec![
        ("appid", I32(appid as i32)),
        (
            "common",
            Obj(vec![
                ("name", Str("A game")),
                ("type", Str("Game")),
                ("review_percentage", F32(0.93)),
                ("icon_ptr", Ptr(7)),
                ("wide_name", WStr("Игра")),
                ("tint", Color(0xff00ff)),
                ("gameid", U64(u64::MAX)),
                ("signed", I64(-5)),
            ]),
        ),
    ];
    if let Some(l) = launch {
        appinfo.push((
            "config",
            Obj(vec![("installdir", Str("Game")), ("launch", Obj(l))]),
        ));
    }
    vec![("appinfo", Obj(appinfo))]
}

fn entry(exe: &'static str, kind: Option<&'static str>, config: Vec<(&'static str, V)>) -> V {
    let mut e = vec![("executable", Str(exe))];
    if let Some(k) = kind {
        e.push(("type", Str(k)));
    }
    if !config.is_empty() {
        e.push(("config", Obj(config)));
    }
    Obj(e)
}

/// Steam's real shape for a game with a Windows and a Linux build, plus the entries that must
/// NOT be picked: another type, a beta branch, a URL, another OS.
fn launch_config() -> Vec<(&'static str, V)> {
    vec![
        (
            "0",
            entry(
                "steam://open/tools",
                Some("default"),
                vec![("oslist", Str("windows"))],
            ),
        ),
        (
            "1",
            entry(
                r"Tools\Editor.exe",
                Some("editor"),
                vec![("oslist", Str("windows"))],
            ),
        ),
        (
            "2",
            entry(
                r"bin\x64\Beta.exe",
                Some("default"),
                vec![("oslist", Str("windows")), ("BetaKey", Str("preview"))],
            ),
        ),
        (
            "3",
            entry(
                r"MiSideFull.exe",
                Some("default"),
                vec![("oslist", Str("windows")), ("osarch", Str("64"))],
            ),
        ),
        (
            "4",
            entry("Game.x86_64", None, vec![("oslist", Str("linux"))]),
        ),
        (
            "5",
            entry("Game.app", Some("default"), vec![("oslist", Str("macos"))]),
        ),
    ]
}

/// A whole file. Returns the bytes and where the app `APP` ends in them.
fn file(magic: u32, apps: &[(u32, Vec<(&'static str, V)>)]) -> (Vec<u8>, usize) {
    let v29 = magic == V29;
    let mut table: Vec<String> = Vec::new();
    let mut out = Vec::new();
    out.extend_from_slice(&magic.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // universe
    if v29 {
        out.extend_from_slice(&0i64.to_le_bytes()); // patched below
    }
    let mut app_end = 0;
    for (id, kv) in apps {
        let mut e = Enc {
            out: Vec::new(),
            table: if v29 { Some(&mut table) } else { None },
        };
        e.object(kv);
        let body = e.out;
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&(60 + body.len() as u32).to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes()); // info_state
        out.extend_from_slice(&1_700_000_000u32.to_le_bytes()); // last_updated
        out.extend_from_slice(&0u64.to_le_bytes()); // pics_token
        out.extend_from_slice(&[0xAB; 20]); // sha1
        out.extend_from_slice(&42u32.to_le_bytes()); // change_number
        out.extend_from_slice(&[0xCD; 20]); // binary sha1
        out.extend_from_slice(&body);
        if *id == APP {
            app_end = out.len();
        }
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    if v29 {
        let at = out.len() as i64;
        out[8..16].copy_from_slice(&at.to_le_bytes());
        out.extend_from_slice(&(table.len() as u32).to_le_bytes());
        for s in &table {
            out.extend_from_slice(s.as_bytes());
            out.push(0);
        }
    }
    (out, app_end)
}

/// The catalogue of `steam_root` as the client of November 2026 keeps it: every app in the shard
/// `shard` names for it, the string table and the data laid out as [`file`]'s KeyValues are.
/// Returns the path the readers take (`appinfo.vdf`, which does not exist).
#[allow(clippy::type_complexity)]
fn shards(
    steam_root: &Path,
    apps: &[(u32, &'static str, Vec<(&'static str, V)>)],
) -> std::path::PathBuf {
    let dir = steam_root.join("appcache").join("appinfo");
    std::fs::create_dir_all(&dir).unwrap();
    for n in 0..=0xffu32 {
        let name = format!("{n:02x}");
        let (mut index, mut data, mut table) = (Vec::new(), Vec::new(), Vec::new());
        let mut count = 0u32;
        for (id, _, kv) in apps.iter().filter(|(_, shard, _)| *shard == name) {
            let mut e = Enc {
                out: Vec::new(),
                table: Some(&mut table),
            };
            e.object(kv);
            let summary = [0x5A; 64];
            for field in [
                *id,
                data.len() as u32,
                20 + e.out.len() as u32,
                summary.len() as u32,
            ] {
                index.extend_from_slice(&field.to_le_bytes());
            }
            index.extend_from_slice(&summary);
            data.extend_from_slice(&sha1::Sha1::digest(&e.out));
            data.extend_from_slice(&e.out);
            count += 1;
        }
        let strings: Vec<u8> = table
            .iter()
            .flat_map(|s: &String| s.bytes().chain([0]))
            .collect();
        let mut out = Vec::new();
        for field in [
            V42,
            1,
            n,
            256,
            count,
            index.len() as u32,
            table.len() as u32,
            strings.len() as u32,
            data.len() as u32,
            crc32fast::hash(&[index.clone(), strings.clone()].concat()),
        ] {
            out.extend_from_slice(&field.to_le_bytes());
        }
        out.extend_from_slice(&crc32fast::hash(&out).to_le_bytes());
        out.extend_from_slice(&index);
        out.extend_from_slice(&strings);
        out.extend_from_slice(&data);
        std::fs::write(dir.join(format!("appinfo_{name}.vdf")), out).unwrap();
    }
    steam_root.join("appcache").join("appinfo.vdf")
}

/// Apps and the shard a real client keeps each in (2026-12-22).
const IN_SHARD: &[(u32, &str)] = &[
    (730, "2e"),
    (365670, "4c"),
    (431960, "72"),
    (3853440, "9f"),
    (2527500, "bb"),
    (892970, "d8"),
];

fn shard(appid: u32) -> &'static str {
    IN_SHARD.iter().find(|(id, _)| *id == appid).unwrap().1
}

fn standard(magic: u32) -> (Vec<u8>, usize) {
    file(
        magic,
        &[
            (10, app(10, None)),
            (APP, app(APP, Some(launch_config()))),
            (
                999_999,
                app(
                    999_999,
                    Some(vec![("0", entry("Other.exe", Some("default"), vec![]))]),
                ),
            ),
        ],
    )
}

fn ask(dir: &Tmp, bytes: &[u8], appid: u32, os: &str) -> Option<String> {
    let path = dir.join("appinfo.vdf");
    std::fs::write(&path, bytes).unwrap();
    launch_executable(&path, appid, os)
}

/// One pass answers many apps, the same as asking each one alone; an app with no fitting entry
/// (or absent from the file) is simply not in the map.
#[test]
fn many_apps_in_one_pass_agree_with_one_at_a_time() {
    for magic in [V28, V29] {
        let t = Tmp::new("appinfo-batch");
        let (bytes, _) = standard(magic);
        let path = t.join("appinfo.vdf");
        std::fs::write(&path, &bytes).unwrap();
        let all =
            astra_game_launcher::launch_executables(&path, &[APP, 999_999, 10, 12_345], "windows");
        assert_eq!(all.get(&APP).map(String::as_str), Some("MiSideFull.exe"));
        assert_eq!(all.get(&999_999).map(String::as_str), Some("Other.exe"));
        assert!(!all.contains_key(&10) && !all.contains_key(&12_345));
        for id in [APP, 999_999, 10, 12_345] {
            assert_eq!(
                all.get(&id).cloned(),
                launch_executable(&path, id, "windows")
            );
        }
    }
}

#[test]
fn both_versions_give_each_os_its_launch_entry() {
    for magic in [V28, V29] {
        let t = Tmp::new("appinfo");
        let (bytes, _) = standard(magic);
        let v = format!("{magic:#x}");
        assert_eq!(
            ask(&t, &bytes, APP, "windows").as_deref(),
            Some("MiSideFull.exe"),
            "{v}"
        );
        assert_eq!(
            ask(&t, &bytes, APP, "linux").as_deref(),
            Some("Game.x86_64"),
            "{v}"
        );
        assert_eq!(
            ask(&t, &bytes, APP, "LINUX").as_deref(),
            Some("Game.x86_64"),
            "{v}"
        );
        assert_eq!(
            ask(&t, &bytes, APP, "macos").as_deref(),
            Some("Game.app"),
            "{v}"
        );
        // An entry with no oslist runs everywhere.
        assert_eq!(
            ask(&t, &bytes, 999_999, "linux").as_deref(),
            Some("Other.exe"),
            "{v}"
        );
        // No launch config; not in the file.
        assert_eq!(ask(&t, &bytes, 10, "windows"), None, "{v}");
        assert_eq!(ask(&t, &bytes, 12_345, "windows"), None, "{v}");
    }
}

#[test]
fn windows_separators_become_slashes() {
    let t = Tmp::new("appinfo-sep");
    let launch = vec![("0", entry(r"bin\x64\Game.exe", Some("default"), vec![]))];
    for magic in [V28, V29] {
        let (bytes, _) = file(magic, &[(APP, app(APP, Some(launch_config_of(&launch))))]);
        assert_eq!(
            ask(&t, &bytes, APP, "windows").as_deref(),
            Some("bin/x64/Game.exe")
        );
    }
}

/// `launch_config_of` rebuilds an entry list (V is not Clone).
fn launch_config_of(l: &[(&'static str, V)]) -> Vec<(&'static str, V)> {
    l.iter()
        .map(|(k, v)| {
            let V::Obj(fields) = v else { unreachable!() };
            let fields = fields
                .iter()
                .map(|(fk, fv)| match fv {
                    Str(s) => (*fk, Str(s)),
                    _ => unreachable!(),
                })
                .collect();
            (*k, Obj(fields))
        })
        .collect()
}

/// When no `default` entry fits: a launch option (PEAK offers only `option1`-`option3` on
/// Windows), then a beta branch's entry. A tool or a server never.
#[test]
fn the_fallbacks_come_in_order() {
    let t = Tmp::new("appinfo-fallback");
    // A default entry beats a launch option listed before it.
    let launch = vec![
        (
            "0",
            entry(
                "Dx12.exe",
                Some("option1"),
                vec![("oslist", Str("windows"))],
            ),
        ),
        (
            "1",
            entry(
                "Game.exe",
                Some("Default"),
                vec![("oslist", Str("windows"))],
            ),
        ),
    ];
    let (bytes, _) = file(V29, &[(APP, app(APP, Some(launch)))]);
    assert_eq!(ask(&t, &bytes, APP, "windows").as_deref(), Some("Game.exe"));

    let launch = vec![
        (
            "0",
            entry(
                "Server.exe",
                Some("server"),
                vec![("oslist", Str("windows"))],
            ),
        ),
        (
            "1",
            entry(
                "Beta.exe",
                Some("default"),
                vec![("oslist", Str("windows")), ("betakey", Str("b"))],
            ),
        ),
        (
            "2",
            entry(
                "Dx12.exe",
                Some("option1"),
                vec![("oslist", Str("windows"))],
            ),
        ),
    ];
    let (bytes, _) = file(V29, &[(APP, app(APP, Some(launch)))]);
    assert_eq!(ask(&t, &bytes, APP, "windows").as_deref(), Some("Dx12.exe"));

    let launch = vec![
        (
            "0",
            entry(
                "Server.exe",
                Some("server"),
                vec![("oslist", Str("windows"))],
            ),
        ),
        (
            "1",
            entry(
                "Beta.exe",
                Some("default"),
                vec![("oslist", Str("windows")), ("betakey", Str("b"))],
            ),
        ),
    ];
    let (bytes, _) = file(V29, &[(APP, app(APP, Some(launch)))]);
    assert_eq!(ask(&t, &bytes, APP, "windows").as_deref(), Some("Beta.exe"));

    let launch = vec![(
        "0",
        entry(
            "Server.exe",
            Some("server"),
            vec![("oslist", Str("windows"))],
        ),
    )];
    let (bytes, _) = file(V29, &[(APP, app(APP, Some(launch)))]);
    assert_eq!(ask(&t, &bytes, APP, "windows"), None);
}

/// Every strict prefix of the file: `None` whenever the app's record is cut, never a panic. A v29
/// file needs its string table, at the very end, so any cut at all is `None`.
#[test]
fn a_truncated_file_gives_none() {
    let t = Tmp::new("appinfo-cut");
    let path = t.join("appinfo.vdf");
    for magic in [V28, V29] {
        let (bytes, app_end) = standard(magic);
        for len in 0..bytes.len() {
            std::fs::write(&path, &bytes[..len]).unwrap();
            let got = launch_executable(&path, APP, "windows");
            if magic == V29 || len < app_end {
                assert_eq!(got, None, "{magic:#x} cut at {len}");
            }
        }
    }
}

/// Every byte of the file overwritten, one at a time, with values that break lengths, types and
/// indices: never a panic. And the corruptions that must be refused are.
#[test]
fn a_corrupt_file_gives_none_not_a_panic() {
    let t = Tmp::new("appinfo-bad");
    let path = t.join("appinfo.vdf");
    for magic in [V28, V29] {
        let (bytes, _) = standard(magic);
        for at in 0..bytes.len() {
            for value in [0x00, 0x01, 0x08, 0x0B, 0x7F, 0xFF] {
                let mut b = bytes.clone();
                b[at] = value;
                std::fs::write(&path, &b).unwrap();
                let _ = launch_executable(&path, APP, "windows");
            }
        }
        let refused = |b: &[u8], why: &str| {
            std::fs::write(&path, b).unwrap();
            assert_eq!(
                launch_executable(&path, APP, "windows"),
                None,
                "{magic:#x}: {why}"
            );
        };
        let mut b = bytes.clone();
        b[0] = 0x27; // v27 and anything else
        refused(&b, "an unknown magic");
        // The first app's size field, made huge, then too small for its header.
        let mut b = bytes.clone();
        let size_at = if magic == V29 { 20 } else { 12 };
        b[size_at..size_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        refused(&b, "a size past the end");
        let mut b = bytes.clone();
        b[size_at..size_at + 4].copy_from_slice(&59u32.to_le_bytes());
        refused(&b, "a size below the header");
        if magic == V29 {
            let mut b = bytes.clone();
            let past = b.len() as i64 + 1;
            b[8..16].copy_from_slice(&past.to_le_bytes());
            refused(&b, "a string table past the end");
            let mut b = bytes.clone();
            b[8..16].copy_from_slice(&(-1i64).to_le_bytes());
            refused(&b, "a negative string table offset");
            // The table's count, larger than the strings it holds.
            let at = i64::from_le_bytes(bytes[8..16].try_into().unwrap()) as usize;
            let mut b = bytes.clone();
            b[at..at + 4].copy_from_slice(&1_000u32.to_le_bytes());
            refused(&b, "a string count past the table");
        }
    }
}

/// An app record whose KeyValues hold an unknown type byte, or a v29 key index past the table.
#[test]
fn an_unknown_type_or_key_index_gives_none() {
    let t = Tmp::new("appinfo-type");
    let path = t.join("appinfo.vdf");
    for magic in [V28, V29] {
        let (bytes, app_end) = standard(magic);
        // The KeyValues' first byte opens `appinfo` (0x00). Find the target app's body: it ends
        // at `app_end`, and its first type byte sits right after the 68 bytes of record header.
        let body_at = find_record(&bytes, magic, APP) + 68;
        assert_eq!(bytes[body_at], 0x00);
        let mut b = bytes.clone();
        b[body_at] = 0x09;
        std::fs::write(&path, &b).unwrap();
        assert_eq!(launch_executable(&path, APP, "windows"), None, "type 0x09");
        if magic == V29 {
            let mut b = bytes.clone();
            b[body_at + 1..body_at + 5].copy_from_slice(&u32::MAX.to_le_bytes());
            std::fs::write(&path, &b).unwrap();
            assert_eq!(launch_executable(&path, APP, "windows"), None, "key index");
        }
        assert!(app_end > body_at);
    }
}

/// Where the record of `appid` starts (its appid field).
fn find_record(bytes: &[u8], magic: u32, appid: u32) -> usize {
    let mut at = if magic == V29 { 16 } else { 8 };
    loop {
        let id = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let size = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
        if id == appid {
            return at;
        }
        at += 8 + size;
    }
}

#[test]
fn a_missing_file_gives_none() {
    assert_eq!(
        launch_executable(Path::new("/nonexistent/appinfo.vdf"), APP, "windows"),
        None
    );
}

/// An app whose `common/category` is `cats`, with a launch entry beside it.
fn app_with_categories(appid: u32, cats: Vec<(&'static str, V)>) -> Vec<(&'static str, V)> {
    vec![(
        "appinfo",
        Obj(vec![
            ("appid", I32(appid as i32)),
            (
                "common",
                Obj(vec![
                    ("name", Str("A game")),
                    ("category", Obj(cats)),
                    ("type", Str("Game")),
                ]),
            ),
            (
                "config",
                Obj(vec![
                    ("installdir", Str("Game")),
                    ("launch", Obj(launch_config())),
                ]),
            ),
        ]),
    )]
}

const VAC: u32 = 4_000_011;
const VAC_INT: u32 = 4_000_012;
const CLEAR: u32 = 4_000_013;
const ZERO: u32 = 4_000_014;
const SPARSE: u32 = 4_000_015;
const ABSENT: u32 = 4_000_016;
/// `common` with no `category` object at all.
const NO_CATEGORY: u32 = 4_000_010;

fn vac_file(magic: u32) -> Vec<u8> {
    file(
        magic,
        &[
            (NO_CATEGORY, app(NO_CATEGORY, None)),
            (
                VAC,
                app_with_categories(
                    VAC,
                    vec![
                        ("category_1", Str("1")),
                        ("category_8", Str("1")),
                        ("category_22", Str("1")),
                    ],
                ),
            ),
            (
                VAC_INT,
                app_with_categories(VAC_INT, vec![("category_8", I32(1))]),
            ),
            (
                CLEAR,
                app_with_categories(
                    CLEAR,
                    vec![("category_1", Str("1")), ("category_29", Str("1"))],
                ),
            ),
            (
                ZERO,
                app_with_categories(ZERO, vec![("CATEGORY_8", Str("0"))]),
            ),
            (
                SPARSE,
                vec![("appinfo", Obj(vec![("appid", I32(SPARSE as i32))]))],
            ),
        ],
    )
    .0
}

#[test]
fn valve_anti_cheat_is_category_8_and_unknown_is_never_no() {
    for magic in [V28, V29] {
        let dir = Tmp::new("vac");
        let path = dir.join("appinfo.vdf");
        std::fs::write(&path, vac_file(magic)).unwrap();
        assert_eq!(
            valve_anti_cheat(&path, NO_CATEGORY),
            None,
            "common without category: not known"
        );
        assert_eq!(valve_anti_cheat(&path, VAC), Some(true));
        // One pass over many apps agrees with asking one at a time; unknown ones are absent.
        let all = [NO_CATEGORY, VAC, VAC_INT, CLEAR, ZERO, SPARSE, ABSENT];
        let many = valve_anti_cheat_of(&path, &all);
        for id in all {
            assert_eq!(many.get(&id).copied(), valve_anti_cheat(&path, id), "{id}");
        }
        assert_eq!(many.len(), 4);
        assert_eq!(
            valve_anti_cheat(&path, VAC_INT),
            Some(true),
            "an int flag counts"
        );
        assert_eq!(valve_anti_cheat(&path, CLEAR), Some(false));
        assert_eq!(
            valve_anti_cheat(&path, ZERO),
            Some(false),
            "a zero flag is off"
        );
        assert_eq!(
            valve_anti_cheat(&path, SPARSE),
            None,
            "no common: not known"
        );
        assert_eq!(
            valve_anti_cheat(&path, ABSENT),
            None,
            "not in the file: not known"
        );
        // The launch subtree is still read beside the categories.
        assert_eq!(
            launch_executable(&path, VAC, "windows").as_deref(),
            Some("MiSideFull.exe")
        );
    }
    assert_eq!(
        valve_anti_cheat(Path::new("/nonexistent/appinfo.vdf"), VAC),
        None
    );
}

/// A catalogue that answers for no app says why, in both layouts, and one that merely lacks the
/// apps asked for is no trouble. Mutation: `return None` at the first shard, readable or not.
#[test]
fn a_catalogue_that_cannot_be_read_says_why() {
    let why = |path: &Path| catalogue_trouble(path);
    let single = Tmp::new("trouble-single");
    let path = single.join("appinfo.vdf");
    assert_eq!(why(&path), Some(CatalogueTrouble::Missing));
    for magic in [V28, V29] {
        std::fs::write(&path, standard(magic).0).unwrap();
        assert_eq!(why(&path), None, "{magic:#x}");
    }
    std::fs::write(&path, standard(V42 + 1).0).unwrap();
    assert_eq!(why(&path), Some(CatalogueTrouble::UnknownFormat(V42 + 1)));
    for cut in [0, 3, 9] {
        std::fs::write(&path, &standard(V29).0[..cut]).unwrap();
        assert_eq!(why(&path), Some(CatalogueTrouble::Damaged), "{cut} bytes");
    }

    let steam = Tmp::new("trouble-shards");
    let path = shards(steam.path(), &[(APP, shard(APP), app(APP, None))]);
    assert_eq!(why(&path), None);
    let dir = steam.path().join("appcache").join("appinfo");
    let each = |change: &dyn Fn(&mut Vec<u8>)| {
        for shard in std::fs::read_dir(&dir).unwrap() {
            let shard = shard.unwrap().path();
            let mut bytes = std::fs::read(&shard).unwrap();
            change(&mut bytes);
            std::fs::write(&shard, bytes).unwrap();
        }
    };
    let whole = std::fs::read(dir.join("appinfo_07.vdf")).unwrap();
    each(&|bytes| bytes[40] ^= 1);
    assert_eq!(why(&path), Some(CatalogueTrouble::Damaged));
    std::fs::write(dir.join("appinfo_07.vdf"), &whole).unwrap();
    assert_eq!(why(&path), None, "one good shard is a catalogue");
    each(&|bytes| bytes[..4].copy_from_slice(&(V42 + 1).to_le_bytes()));
    assert_eq!(why(&path), Some(CatalogueTrouble::UnknownFormat(V42 + 1)));
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(
        why(&path),
        Some(CatalogueTrouble::Missing),
        "an empty folder"
    );
}

/// The client of November 2026 keeps 256 shards and deletes `appinfo.vdf`: the readers answer
/// from the shards at the same path. A shard that is cut, damaged, half-written or gone leaves its
/// own apps NOT KNOWN: never "no VAC", whatever an older single file beside them still says.
#[test]
fn the_shards_answer_and_a_damaged_one_never_says_no() {
    let steam = Tmp::new("shards");
    assert_eq!(appinfo_in(steam.path()), None, "no catalogue at all");
    const CS2: u32 = 730;
    const VALHEIM: u32 = 892_970;
    let path = shards(
        steam.path(),
        &[
            (APP, shard(APP), app(APP, Some(launch_config()))),
            (
                CS2,
                shard(CS2),
                app_with_categories(CS2, vec![("category_8", Str("1"))]),
            ),
            (
                VALHEIM,
                shard(VALHEIM),
                app_with_categories(VALHEIM, vec![("category_1", Str("1"))]),
            ),
        ],
    );
    assert_eq!(appinfo_in(steam.path()).as_deref(), Some(path.as_path()));
    let os_entry = |os| ask(&Tmp::new("whole"), &standard(V29).0, APP, os);
    for os in ["windows", "linux"] {
        assert!(os_entry(os).is_some());
        assert_eq!(launch_executable(&path, APP, os), os_entry(os), "{os}");
    }
    assert_eq!(
        valve_anti_cheat_of(&path, &[CS2, VALHEIM, 10]),
        [(CS2, true), (VALHEIM, false)].into()
    );

    // An older single file beside the shards, which says the VAC game has none: not asked.
    let clear = |id| (id, app_with_categories(id, vec![("category_1", Str("1"))]));
    std::fs::write(&path, file(V29, &[clear(CS2), clear(VAC)]).0).unwrap();
    assert_eq!(valve_anti_cheat(&path, CS2), Some(true));
    assert_eq!(valve_anti_cheat(&path, VAC), None, "in no shard");
    // The other way round, a client from before the shards ran again: its file may refuse.
    std::fs::write(&path, vac_file(V29)).unwrap();
    assert_eq!(
        valve_anti_cheat(&path, VAC),
        Some(true),
        "flagged by either"
    );
    assert_eq!(valve_anti_cheat(&path, VALHEIM), Some(false));
    std::fs::write(&path, file(V29, &[clear(CS2), clear(VAC)]).0).unwrap();

    let shard_file = |id| {
        let name = format!("appinfo_{}.vdf", shard(id));
        steam.join("appcache").join("appinfo").join(name)
    };
    let vac = shard_file(CS2);
    let whole = std::fs::read(&vac).unwrap();
    for cut in 0..whole.len() {
        std::fs::write(&vac, &whole[..cut]).unwrap();
        assert_eq!(valve_anti_cheat(&path, CS2), None, "cut at {cut}");
        // Steam has made the file its new size and not written the rest yet.
        let mut half = whole.clone();
        half[cut..].fill(0);
        if half != whole {
            std::fs::write(&vac, &half).unwrap();
            assert_ne!(valve_anti_cheat(&path, CS2), Some(false), "half at {cut}");
        }
    }
    for at in 0..whole.len() {
        for bits in [0x01, 0x80, 0xff] {
            let mut bent = whole.clone();
            bent[at] ^= bits;
            std::fs::write(&vac, &bent).unwrap();
            assert_eq!(valve_anti_cheat(&path, CS2), None, "{bits:#x} at {at}");
        }
    }
    // The same damage with the checksums over it made right again: the app's own digest is what
    // refuses it, and an index that names the app twice is refused whole.
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let seal = |b: &mut Vec<u8>| {
        let end = 44 + (u32_at(b, 20) + u32_at(b, 28)) as usize;
        let crc = crc32fast::hash(&b[44..end]);
        b[36..40].copy_from_slice(&crc.to_le_bytes());
        let crc = crc32fast::hash(&b[..40]);
        b[40..44].copy_from_slice(&crc.to_le_bytes());
    };
    let data_at = 44 + (u32_at(&whole, 20) + u32_at(&whole, 28)) as usize;
    for at in data_at..whole.len() {
        let mut bent = whole.clone();
        bent[at] ^= 0x01;
        seal(&mut bent);
        std::fs::write(&vac, &bent).unwrap();
        assert_eq!(valve_anti_cheat(&path, CS2), None, "digest, at {at}");
    }
    let record = whole[44..44 + u32_at(&whole, 20) as usize].to_vec();
    let mut twice = whole.clone();
    twice.splice(44..44, record.iter().copied());
    twice[16..20].copy_from_slice(&2u32.to_le_bytes());
    twice[20..24].copy_from_slice(&(2 * record.len() as u32).to_le_bytes());
    seal(&mut twice);
    std::fs::write(&vac, &twice).unwrap();
    assert_eq!(valve_anti_cheat(&path, CS2), None, "named twice");
    // One app whose size cannot hold a digest costs itself, not the shard's other apps.
    let mut short = whole.clone();
    let other = 80u32; // in the same shard
    let mut lone = record.clone();
    lone[..4].copy_from_slice(&other.to_le_bytes());
    lone[8..12].copy_from_slice(&3u32.to_le_bytes());
    short.splice(44..44, lone);
    short[16..20].copy_from_slice(&2u32.to_le_bytes());
    short[20..24].copy_from_slice(&(2 * record.len() as u32).to_le_bytes());
    seal(&mut short);
    std::fs::write(&vac, &short).unwrap();
    let both = valve_anti_cheat_of(&path, &[CS2, other]);
    assert_eq!(both, [(CS2, true)].into(), "{other} is too short");
    // Another shard's bytes under this name, then no such file at all.
    std::fs::copy(shard_file(VALHEIM), &vac).unwrap();
    assert_eq!(valve_anti_cheat(&path, CS2), None);
    std::fs::remove_file(&vac).unwrap();
    assert_eq!(valve_anti_cheat(&path, CS2), None);
    assert_eq!(
        valve_anti_cheat(&path, VALHEIM),
        Some(false),
        "its own shard is whole"
    );
    std::fs::write(&vac, &whole).unwrap();
    assert_eq!(valve_anti_cheat(&path, CS2), Some(true));

    // A client before the shards: the single file answers.
    std::fs::remove_dir_all(steam.join("appcache").join("appinfo")).unwrap();
    std::fs::write(&path, vac_file(V29)).unwrap();
    assert_eq!(appinfo_in(steam.path()).as_deref(), Some(path.as_path()));
    assert_eq!(valve_anti_cheat(&path, VAC), Some(true));
}

/// Steam rewrites its catalogue while it runs: whatever moment a read falls on, the VAC game is
/// flagged or not known.
#[test]
fn a_catalogue_rewritten_while_it_is_read_never_says_no() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const CS2: u32 = 730;
    let steam = Tmp::new("rewritten");
    let vac = || app_with_categories(CS2, vec![("category_8", Str("1"))]);
    let path = shards(steam.path(), &[(CS2, shard(CS2), vac())]);
    let name = format!("appinfo_{}.vdf", shard(CS2));
    let file = steam.join("appcache").join("appinfo").join(name);
    let whole = std::fs::read(&file).unwrap();
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            use std::io::Write;
            while !done.load(Ordering::Relaxed) {
                // In place, in pieces, as a writer that takes no care would.
                let mut f = std::fs::File::create(&file).unwrap();
                for piece in whole.chunks(17) {
                    f.write_all(piece).unwrap();
                }
            }
        });
        let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < until {
            let said = valve_anti_cheat(&path, CS2);
            if said == Some(false) {
                done.store(true, Ordering::Relaxed);
                panic!("a VAC game read as clear");
            }
        }
        done.store(true, Ordering::Relaxed);
    });
    assert_eq!(valve_anti_cheat(&path, CS2), Some(true), "and it settles");
}

/// What a real client says of real apps (2026-12-22): software is no game, whatever it is sold
/// as, and an app Steam says nothing of is not known.
#[test]
fn software_is_no_game() {
    let typed = |id: u32, kind: &'static str, genres: &[i32]| {
        let genres = genres
            .iter()
            .enumerate()
            .map(|(i, g)| {
                let key: &'static str = Box::leak(i.to_string().into_boxed_str());
                (key, I32(*g))
            })
            .collect();
        let common = vec![("type", Str(kind)), ("genres", Obj(genres))];
        (id, vec![("appinfo", Obj(vec![("common", Obj(common))]))])
    };
    let dir = Tmp::new("kinds");
    let path = dir.join("appinfo.vdf");
    let apps = [
        typed(892_970, "Game", &[1, 25, 23, 3]), // Valheim
        typed(823_130, "game", &[1, 23, 37]),    // Totally Accurate Battlegrounds
        typed(3_619_560, "Demo", &[]),           // EXTERMINATION SHIP Demo
        typed(1_260_310, "Game", &[54, 56]),     // ASTRA-256 Assembler, a teaching game
        typed(431_960, "Application", &[4, 23, 51, 53, 55, 57]), // Wallpaper Engine
        typed(365_670, "Application", &[51, 53, 58]), // Blender
        typed(3_301_060, "Game", &[37, 51, 57]), // Desktop Mate
        typed(228_980, "Tool", &[]),             // Steamworks Common Redistributables
        (10, vec![("appinfo", Obj(vec![("appid", I32(10))]))]),
    ];
    std::fs::write(&path, file(V29, &apps).0).unwrap();
    let ids: Vec<u32> = apps.iter().map(|(id, _)| *id).chain([11]).collect();
    assert_eq!(
        games_of(&path, &ids),
        [
            (892_970, true),
            (823_130, true),
            (3_619_560, true),
            (1_260_310, true),
            (431_960, false),
            (365_670, false),
            (3_301_060, false),
            (228_980, false),
        ]
        .into()
    );
}

/// An online game's categories, as a hostile file may spell them: out of order, an int, a
/// non-zero string, an object; keys that are no category (`category_08`, `category_+5`,
/// `category_x`, past `u32`); a zero flag; and a second key for one id after the first.
const ONLINE: u32 = 4_000_020;

fn online_file(magic: u32) -> Vec<u8> {
    file(
        magic,
        &[(
            ONLINE,
            app_with_categories(
                ONLINE,
                vec![
                    ("category_20", Str("1")),
                    ("CATEGORY_49", I32(1)),
                    ("category_36", Obj(vec![])),
                    ("category_08", Str("1")),
                    ("category_+5", Str("1")),
                    ("category_x", Str("1")),
                    ("category_4294967296", Str("1")),
                    ("category_4294967295", Str(" 2 ")),
                    ("category_7", Str(" 0 ")),
                    ("category_1", Str("0")),
                    ("category_1", Str("1")),
                    ("category_2", Str("1")),
                    ("category_2", Str("0")),
                ],
            ),
        )],
    )
    .0
}

/// `store_categories`: every `category_<id>` Steam lists, ascending, under VAC's bounds and with
/// VAC's "not known"; `online_game` the online ones by `ONLINE_CATEGORIES`, in its order. VAC is
/// exactly `VAC_CATEGORY` among them, on every app of both files.
#[test]
fn store_categories_are_every_listed_id_and_unknown_is_never_none_listed() {
    assert_eq!(VAC_CATEGORY, 8);
    assert_eq!(
        ONLINE_CATEGORIES,
        [(36, "online-pvp"), (49, "pvp"), (20, "mmo")],
        "the ids Steam's store API names Online PvP, PvP and MMO (src/steam_appinfo.rs)"
    );
    for magic in [V28, V29] {
        let dir = Tmp::new("categories");
        let vac = dir.join("vac.vdf");
        std::fs::write(&vac, vac_file(magic)).unwrap();
        let online = dir.join("online.vdf");
        std::fs::write(&online, online_file(magic)).unwrap();

        assert_eq!(store_categories(&vac, VAC), Some(vec![1, 8, 22]));
        assert_eq!(store_categories(&vac, VAC_INT), Some(vec![8]));
        assert_eq!(store_categories(&vac, CLEAR), Some(vec![1, 29]));
        assert_eq!(
            store_categories(&vac, ZERO),
            Some(vec![]),
            "a zero flag lists nothing"
        );
        for unknown in [NO_CATEGORY, SPARSE, ABSENT] {
            assert_eq!(store_categories(&vac, unknown), None, "{unknown}");
            assert_eq!(online_game(&vac, unknown), None, "{unknown}");
        }
        assert_eq!(
            online_game(&vac, CLEAR),
            Some(vec![]),
            "known, and none applies"
        );
        assert_eq!(
            store_categories(&online, ONLINE),
            Some(vec![2, 20, 36, 49, 4_294_967_295]),
            "the first key for an id counts: category_1 is off, category_2 on"
        );
        assert_eq!(
            online_game(&online, ONLINE),
            Some(vec!["online-pvp", "pvp", "mmo"])
        );
        assert_eq!(valve_anti_cheat(&online, ONLINE), Some(false));
        assert_eq!(online_codes(&[20, 1]), ["mmo"]);
        assert_eq!(online_codes(&[37, 50, 21]), Vec::<&str>::new());

        // One pass agrees with one at a time; VAC is category 8 among them, everywhere.
        let all = [NO_CATEGORY, VAC, VAC_INT, CLEAR, ZERO, SPARSE, ABSENT];
        let many = store_categories_of(&vac, &all);
        assert_eq!(many.len(), 4);
        for id in all {
            assert_eq!(many.get(&id).cloned(), store_categories(&vac, id), "{id}");
            assert_eq!(
                valve_anti_cheat(&vac, id),
                store_categories(&vac, id).map(|c| c.contains(&VAC_CATEGORY)),
                "{id}"
            );
        }
        assert_eq!(
            store_categories(Path::new("/nonexistent/appinfo.vdf"), VAC),
            None
        );
    }
}

/// What this desk's real `appinfo.vdf` (v29, 683 apps, read 2026-11-01) holds for six apps:
/// each one's every `category_<id>`, and what Steam's store pages say of the game — its online
/// codes and whether VAC protects it — written out here, never derived from `ONLINE_CATEGORIES`
/// or `VAC_CATEGORY`, so a wrong id in either table turns the tests below red.
/// One app as this desk's real `appinfo.vdf` holds it, and what its store page says.
struct Recorded {
    appid: u32,
    name: &'static str,
    categories: &'static [u32],
    online: &'static [&'static str],
    vac: bool,
}

const RECORDED: &[Recorded] = &[
    Recorded {
        appid: 578080,
        name: "PUBG: BATTLEGROUNDS",
        categories: &[1, 15, 18, 36, 41, 42, 49, 62, 68, 69, 70],
        online: &["online-pvp", "pvp"],
        vac: false,
    },
    Recorded {
        appid: 252490,
        name: "Rust",
        categories: &[
            1, 8, 9, 15, 20, 22, 27, 29, 30, 35, 36, 38, 42, 45, 46, 49, 64, 65, 66, 67, 68, 69,
            70, 78,
        ],
        online: &["online-pvp", "pvp", "mmo"],
        vac: true,
    },
    Recorded {
        appid: 221100,
        name: "DayZ",
        categories: &[1, 8, 9, 20, 22, 23, 29, 30, 36, 38, 45, 46, 49],
        online: &["online-pvp", "pvp", "mmo"],
        vac: true,
    },
    Recorded {
        appid: 1172470,
        name: "Apex Legends",
        categories: &[1, 9, 22, 28, 29, 35, 36, 38, 45, 46, 49, 55, 57, 58, 72, 74],
        online: &["online-pvp", "pvp"],
        vac: false,
    },
    Recorded {
        appid: 1407200,
        name: "World of Tanks",
        categories: &[1, 20, 22, 29, 35, 36, 45, 46, 49, 62, 66, 68, 69, 70, 74],
        online: &["online-pvp", "pvp", "mmo"],
        vac: false,
    },
    Recorded {
        appid: 320,
        name: "Half-Life 2: Deathmatch",
        categories: &[1, 8, 16, 45, 46, 62, 68, 69, 70, 74],
        online: &[],
        vac: true,
    },
];

/// [`RECORDED`] laid in a file of the version it was read from, as Steam writes the flags.
fn recorded_file() -> Vec<u8> {
    let apps: Vec<(u32, Vec<(&'static str, V)>)> = RECORDED
        .iter()
        .map(|r| {
            let flags = r
                .categories
                .iter()
                .map(|c| {
                    let key: &'static str = Box::leak(format!("category_{c}").into_boxed_str());
                    (key, Str("1"))
                })
                .collect();
            (r.appid, app_with_categories(r.appid, flags))
        })
        .collect();
    file(V29, &apps).0
}

/// K16 on real data, every run: the six apps' recorded categories read as their store pages say
/// — the online codes, VAC — and planning on any of them refuses only for VAC, never for being
/// an online game (that is the daemon's offer rule, and no table outside `src/steam_appinfo.rs`
/// may make it a refusal).
#[test]
fn the_categories_of_real_apps_read_as_their_store_pages_say() {
    let dir = Tmp::new("recorded-appinfo");
    let path = dir.join("appinfo.vdf");
    std::fs::write(&path, recorded_file()).unwrap();
    let game = Tmp::new("recorded-game");
    unity_game(game.path(), "Some Game");
    let profiles = Tmp::new("recorded-profiles");
    for Recorded {
        appid,
        name,
        categories: cats,
        online,
        vac,
    } in RECORDED
    {
        assert_eq!(
            store_categories(&path, *appid).as_deref(),
            Some(*cats),
            "{name}"
        );
        assert_eq!(online_game(&path, *appid), Some(online.to_vec()), "{name}");
        assert_eq!(valve_anti_cheat(&path, *appid), Some(*vac), "{name}");
        let mut t = target(
            game.path(),
            "Some Game.exe",
            Some(*appid),
            Platform::Windows,
        );
        t.steam_appinfo = Some(path.clone());
        match plan_install(&runner(), &t, &profiles.join("p")) {
            Ok(plan) => {
                assert!(!vac && plan.vac_checked, "{name}: {:?}", plan.warnings);
            }
            // VAC, from the recorded file; or, where this machine's own Steam knows the app
            // (every appinfo is read), the anti-cheat its launch entries start (Apex Legends:
            // EA Javelin's `EAAntiCheat.GameServiceLauncher.exe`). Never an online code.
            Err(e) => {
                let kind = e.param("kind");
                assert_eq!(e.code, codes::ANTI_CHEAT, "{name}");
                assert!(
                    (*vac && kind == Some(VALVE_ANTI_CHEAT))
                        || ANTI_CHEAT_SIGNATURES.iter().any(|s| Some(s.code) == kind),
                    "{name}: {kind:?}"
                );
            }
        }
    }
}

/// The readers against a REAL `appinfo.vdf`, run only when `AGL_REAL_APPINFO` names one (Steam's
/// own `appcache/appinfo.vdf`); `AGL_REAL_APPIDS` (comma-separated, default `320`, Half-Life 2:
/// Deathmatch) names the apps. Each must be known, and what it reads must be what Steam's store
/// says of the game: [`RECORDED`]'s answers for the apps it holds, and `AGL_REAL_EXPECT`'s for
/// any (`<appid>=<code>,<code>;…`, an empty list for none: `252490=online-pvp,pvp,mmo;320=`).
/// An app neither names is printed, never judged by the table under test. Run against this
/// desk's file: `AGL_REAL_APPINFO=~/.local/share/Steam/appcache/appinfo.vdf
/// AGL_REAL_APPIDS=578080,252490,221100,1172470,1407200,320` (what [`RECORDED`] holds).
/// Category 20 (MMO) was confirmed through Steam's store API (`ONLINE_CATEGORIES`' doc), which no
/// test calls.
#[test]
fn a_real_appinfo_reads_as_its_categories_say() {
    let Some(path) = std::env::var_os("AGL_REAL_APPINFO") else {
        eprintln!(
            "skipped a_real_appinfo_reads_as_its_categories_say: AGL_REAL_APPINFO is not set"
        );
        return;
    };
    let path = std::path::PathBuf::from(path);
    assert!(
        path.is_file() || path.with_extension("").is_dir(),
        "AGL_REAL_APPINFO names no file, nor the shards beside it: {}",
        path.display()
    );
    let ids: Vec<u32> = std::env::var("AGL_REAL_APPIDS")
        .unwrap_or_else(|_| "320".to_owned())
        .split(',')
        .map(|s| {
            s.trim()
                .parse()
                .expect("AGL_REAL_APPIDS: appids, comma-separated")
        })
        .collect();
    let mut expect: std::collections::BTreeMap<u32, Vec<String>> = RECORDED
        .iter()
        .map(|r| (r.appid, r.online.iter().map(|c| (*c).to_owned()).collect()))
        .collect();
    for pair in std::env::var("AGL_REAL_EXPECT")
        .unwrap_or_default()
        .split(';')
        .filter(|p| !p.trim().is_empty())
    {
        let (id, codes) = pair
            .split_once('=')
            .expect("AGL_REAL_EXPECT: <appid>=<code>,<code>;…");
        let id: u32 = id.trim().parse().expect("AGL_REAL_EXPECT: an appid");
        let codes = codes
            .split(',')
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
            .collect();
        expect.insert(id, codes);
    }
    let many = store_categories_of(&path, &ids);
    for id in &ids {
        let cats = store_categories(&path, *id)
            .unwrap_or_else(|| panic!("appid {id}: no categories in {}", path.display()));
        let online = online_game(&path, *id);
        let vac = valve_anti_cheat(&path, *id);
        eprintln!("appid {id}: categories {cats:?}, online {online:?}, vac {vac:?}");
        assert_eq!(many.get(id), Some(&cats), "{id}");
        if let Some(want) = expect.get(id) {
            let got: Option<Vec<String>> =
                online.map(|o| o.iter().map(|c| (*c).to_owned()).collect());
            assert_eq!(got.as_ref(), Some(want), "{id}: what Steam's store says");
        }
        if let Some(r) = RECORDED.iter().find(|r| r.appid == *id) {
            assert_eq!(vac, Some(r.vac), "{id}: VAC, as Steam's store says");
        }
    }
}

#[test]
fn the_plan_refuses_a_vac_game_and_says_when_it_could_not_check() {
    let world = Tmp::new("vac-world");
    let path = world.join("appinfo.vdf");
    std::fs::write(&path, vac_file(V29)).unwrap();
    let game = Tmp::new("game");
    unity_game(game.path(), "Some Game");
    let profiles = Tmp::new("profiles");
    let plan = |appid: Option<u32>, appinfo: &Path| {
        let mut t = target(game.path(), "Some Game.exe", appid, Platform::Windows);
        t.steam_appinfo = Some(appinfo.to_path_buf());
        plan_install(&runner(), &t, &profiles.join("p"))
    };
    let unchecked =
        |p: &astra_game_launcher::InstallPlan| p.warnings.iter().any(|w| w == "vac-unchecked");

    for appid in [VAC, VAC_INT] {
        let e = plan(Some(appid), &path).unwrap_err();
        assert_eq!(e.code, codes::ANTI_CHEAT, "{appid}");
        assert_eq!(e.param("kind"), Some(VALVE_ANTI_CHEAT), "{appid}");
    }
    let clear = plan(Some(CLEAR), &path).unwrap();
    assert!(!unchecked(&clear), "{:?}", clear.warnings);
    // Steam could not answer: not refused on that ground, and the plan says so.
    for (appid, appinfo) in [
        (ABSENT, path.as_path()),
        (SPARSE, path.as_path()),
        (VAC, Path::new("/nonexistent/appinfo.vdf")),
    ] {
        let p = plan(Some(appid), appinfo).unwrap();
        assert!(unchecked(&p), "{appid}: {:?}", p.warnings);
    }
    // No appid from the caller nor the manifest: unchecked, never clear.
    let none = plan(None, &path).unwrap();
    assert!(unchecked(&none) && !none.vac_checked);
    assert!(clear.vac_checked);
}

fn with_manifest_appid(appid: u32) -> astra_game_launcher::GiPackage {
    let m = runner_manifest("").replacen(
        "[target]\n",
        &format!("[target]\nsteam_appid = {appid}\n"),
        1,
    );
    open(&runner_zip(&m)).unwrap()
}

#[test]
fn the_manifests_appid_may_refuse_but_never_clears() {
    let world = Tmp::new("vac-manifest");
    let path = world.join("appinfo.vdf");
    std::fs::write(&path, vac_file(V28)).unwrap();
    let game = Tmp::new("game");
    unity_game(game.path(), "Some Game");
    let profiles = Tmp::new("profiles");
    let mut t = target(game.path(), "Some Game.exe", None, Platform::Windows);
    t.steam_appinfo = Some(path.clone());

    let e = plan_install(&with_manifest_appid(VAC), &t, &profiles.join("p")).unwrap_err();
    assert_eq!(
        (e.code, e.param("kind")),
        (codes::ANTI_CHEAT, Some(VALVE_ANTI_CHEAT))
    );
    // A manifest naming a clear app does not make an unknown game clear.
    let p = plan_install(&with_manifest_appid(CLEAR), &t, &profiles.join("p")).unwrap();
    assert!(!p.vac_checked);
}

/// `<lib>/steamapps/common/Some Game` with an `appmanifest_<appid>.acf` naming it.
fn library_game(lib: &Path, appid: u32, installdir_named: &str) -> std::path::PathBuf {
    let dir = lib.join("steamapps/common/Some Game");
    unity_game(&dir, "Some Game");
    std::fs::write(
        lib.join(format!("steamapps/appmanifest_{appid}.acf")),
        format!("\"AppState\"\n{{\n\t\"appid\"\t\t\"{appid}\"\n\t\"installdir\"\t\t\"{installdir_named}\"\n}}\n"),
    )
    .unwrap();
    dir
}

#[test]
fn the_game_folder_proves_its_appid_and_the_caller_must_agree() {
    let world = Tmp::new("vac-folder");
    let path = world.join("appinfo.vdf");
    std::fs::write(&path, vac_file(V29)).unwrap();
    let profiles = Tmp::new("profiles");
    let at = |dir: &Path, appid: Option<u32>| {
        let mut t = target(dir, "Some Game.exe", appid, Platform::Windows);
        t.steam_appinfo = Some(path.clone());
        t
    };

    let lib = Tmp::new("lib");
    let dir = library_game(lib.path(), CLEAR, "Some Game");
    assert_eq!(
        astra_game_launcher::steam_appid_of_dir(&dir).unwrap(),
        Some(CLEAR)
    );
    // No --appid: the folder's appmanifest makes it a checked, clear Steam app.
    let p = plan_install(&runner(), &at(&dir, None), &profiles.join("a")).unwrap();
    assert!(p.vac_checked);
    // A caller naming another app is refused, VAC or not.
    let e = plan_install(&runner(), &at(&dir, Some(VAC)), &profiles.join("a")).unwrap_err();
    assert_eq!(
        (e.code, e.param("field")),
        (codes::GAME_MISMATCH, Some("steam_appid"))
    );

    // An appmanifest whose installdir is another folder proves nothing.
    let lib2 = Tmp::new("lib2");
    let dir2 = library_game(lib2.path(), CLEAR, "Another Game");
    let p = plan_install(&runner(), &at(&dir2, None), &profiles.join("b")).unwrap();
    assert!(!p.vac_checked);

    // The folder proves a VAC app: refused with no --appid at all.
    let lib3 = Tmp::new("lib3");
    let dir3 = library_game(lib3.path(), VAC, "Some Game");
    let e = plan_install(&runner(), &at(&dir3, None), &profiles.join("c")).unwrap_err();
    assert_eq!(e.param("kind"), Some(VALVE_ANTI_CHEAT));
}

#[test]
fn games_sharing_one_folder_take_the_callers_appid_when_it_is_one_of_them() {
    let world = Tmp::new("vac-shared");
    let path = world.join("appinfo.vdf");
    std::fs::write(&path, vac_file(V29)).unwrap();
    let profiles = Tmp::new("profiles");
    // Two apps install into one folder, as GoldSrc games do into `common/Half-Life`.
    let lib = Tmp::new("lib-shared");
    let dir = library_game(lib.path(), CLEAR, "Some Game");
    library_game(lib.path(), ZERO, "Some Game");
    assert_eq!(
        astra_game_launcher::steam_appids_of_dir(&dir),
        vec![CLEAR, ZERO]
    );
    let at = |appid: Option<u32>| {
        let mut t = target(&dir, "Some Game.exe", appid, Platform::Windows);
        t.steam_appinfo = Some(path.clone());
        t
    };
    let p = plan_install(&runner(), &at(Some(CLEAR)), &profiles.join("a")).unwrap();
    assert!(p.vac_checked);
    for caller in [None, Some(VAC)] {
        let e = plan_install(&runner(), &at(caller), &profiles.join("a")).unwrap_err();
        assert_eq!(
            (e.code, e.param("field")),
            (codes::GAME_MISMATCH, Some("steam_appid")),
            "{caller:?}"
        );
    }
}

#[test]
fn any_appinfo_flagging_vac_refuses_whatever_answers_first() {
    let world = Tmp::new("vac-many");
    let clear = world.join("clear.vdf");
    let flagged = world.join("flagged.vdf");
    std::fs::write(&clear, vac_file(V28)).unwrap();
    std::fs::write(
        &flagged,
        file(
            V29,
            &[(
                CLEAR,
                app_with_categories(CLEAR, vec![("category_8", Str("1"))]),
            )],
        )
        .0,
    )
    .unwrap();
    for files in [
        vec![clear.clone(), flagged.clone()],
        vec![flagged.clone(), clear.clone()],
    ] {
        let e = vac_verdict(&files, Some(CLEAR), None).unwrap_err();
        assert_eq!(e.param("kind"), Some(VALVE_ANTI_CHEAT));
        // The manifest's appid refuses the same way, and only refuses.
        assert!(vac_verdict(&files, None, Some(CLEAR)).is_err());
    }
    assert!(vac_verdict(&[clear.clone(), clear.clone()], Some(CLEAR), None).unwrap());
    assert!(!vac_verdict(std::slice::from_ref(&clear), None, Some(CLEAR)).unwrap());
    assert!(!vac_verdict(&[clear], Some(ABSENT), None).unwrap());
}

#[test]
fn an_unchecked_plan_needs_its_own_accept_and_play_checks_vac_again() {
    let world = Tmp::new("vac-accept");
    let path = world.join("appinfo.vdf");
    std::fs::write(&path, vac_file(V29)).unwrap();
    let game = Tmp::new("game");
    unity_game(game.path(), "Some Game");
    let profiles = Tmp::new("profiles");
    let at = |appid: u32| {
        let mut t = target(game.path(), "Some Game.exe", Some(appid), Platform::Windows);
        t.steam_appinfo = Some(path.clone());
        t
    };

    // Unread: a plain "yes" is not enough.
    let pkg = runner();
    let unread = plan_install(&pkg, &at(ABSENT), &profiles.join("u")).unwrap();
    assert!(!unread.vac_checked);
    let e = install(
        &pkg,
        &unread,
        &at(ABSENT),
        Accept::default(),
        &Ctx::silent(),
    )
    .unwrap_err();
    assert_eq!(e.code, codes::VAC_UNCHECKED);
    assert!(
        !profiles.join("u").join("BepInEx").exists(),
        "nothing placed"
    );
    install(&pkg, &unread, &at(ABSENT), ACCEPT, &Ctx::silent()).unwrap();
    assert!(
        installed(&profiles.join("u"))
            .unwrap()
            .unwrap()
            .vac_unchecked_accepted
    );
    // Accepted at install: an unread flag does not stop Play.
    prepare_launch(
        &profiles.join("u"),
        &at(ABSENT),
        &vars(),
        fake_steam(),
        &no_markers(),
    )
    .unwrap();
    uninstall(&profiles.join("u"), &at(ABSENT)).unwrap();

    // Read and clear: installs with no extra accept.
    let checked = plan_install(&pkg, &at(CLEAR), &profiles.join("c")).unwrap();
    assert!(checked.vac_checked);
    install(
        &pkg,
        &checked,
        &at(CLEAR),
        Accept::default(),
        &Ctx::silent(),
    )
    .unwrap();
    let steam = fake_steam();
    prepare_launch(
        &profiles.join("c"),
        &at(CLEAR),
        &vars(),
        steam,
        &no_markers(),
    )
    .unwrap();

    // The ledger keeps the person's acceptance only where one was given.
    assert!(
        !installed(&profiles.join("c"))
            .unwrap()
            .unwrap()
            .vac_unchecked_accepted
    );
    // An accept passed with a CHECKED plan is not recorded: it promised nothing for later.
    let checked2 = plan_install(&pkg, &at(CLEAR), &profiles.join("c2")).unwrap();
    install(&pkg, &checked2, &at(CLEAR), ACCEPT, &Ctx::silent()).unwrap();
    assert!(
        !installed(&profiles.join("c2"))
            .unwrap()
            .unwrap()
            .vac_unchecked_accepted
    );
    // Another folder or program than the ledger's: Play refuses.
    let other = Tmp::new("other-game");
    unity_game(other.path(), "Some Game");
    let mut elsewhere = at(CLEAR);
    elsewhere.dir = other.path().to_path_buf();
    let e = prepare_launch(
        &profiles.join("c"),
        &elsewhere,
        &vars(),
        steam,
        &no_markers(),
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.param("field")),
        (codes::GAME_MISMATCH, Some("dir"))
    );
    std::fs::write(game.join("Other.exe"), b"MZ").unwrap();
    let mut other_exe = at(CLEAR);
    other_exe.exe = "Other.exe".into();
    let e = prepare_launch(
        &profiles.join("c"),
        &other_exe,
        &vars(),
        steam,
        &no_markers(),
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.param("field")),
        (codes::GAME_MISMATCH, Some("exe"))
    );

    // Steam's appinfo cannot be read now, and nobody accepted an unread flag for this install.
    std::fs::rename(&path, world.join("away.vdf")).unwrap();
    let e = prepare_launch(
        &profiles.join("c"),
        &at(CLEAR),
        &vars(),
        steam,
        &no_markers(),
    )
    .unwrap_err();
    assert_eq!(e.code, codes::VAC_UNCHECKED);
    std::fs::rename(world.join("away.vdf"), &path).unwrap();

    // Steam flags the game VAC afterwards: Play refuses.
    let flagged = file(
        V29,
        &[(
            CLEAR,
            app_with_categories(CLEAR, vec![("category_8", Str("1"))]),
        )],
    )
    .0;
    std::fs::write(&path, flagged).unwrap();
    let e = prepare_launch(
        &profiles.join("c"),
        &at(CLEAR),
        &vars(),
        steam,
        &no_markers(),
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.param("kind")),
        (codes::ANTI_CHEAT, Some(VALVE_ANTI_CHEAT))
    );
}

/// The person's acceptance at install covers an UNREAD VAC flag and nothing else: an install
/// accepted while Steam's appinfo could not be read plays while it still cannot, and while it
/// reads clear; once Steam flags the game VAC, Play refuses it (`valve-anti-cheat`) whatever was
/// accepted, as planning would. The ledger records only that acceptance
/// (`vac_unchecked_accepted`), never a "VAC accepted": there is no such thing to accept.
///
/// Mutation (watched red): Play skipping `vac_check` when `vac_unchecked_accepted` is set.
#[test]
fn an_accepted_unread_flag_never_covers_a_vac_flag_at_play() {
    let world = Tmp::new("vac-later");
    let path = world.join("appinfo.vdf");
    let game = Tmp::new("game");
    unity_game(game.path(), "Some Game");
    let profiles = Tmp::new("profiles");
    let mut at = target(game.path(), "Some Game.exe", Some(CLEAR), Platform::Windows);
    at.steam_appinfo = Some(path.clone());
    let steam = fake_steam();
    let play = || prepare_launch(&profiles.join("p"), &at, &vars(), steam, &no_markers());

    // Nothing to read at install: accepted, recorded, and it plays.
    let pkg = runner();
    let plan = plan_install(&pkg, &at, &profiles.join("p")).unwrap();
    assert!(!plan.vac_checked);
    install(&pkg, &plan, &at, ACCEPT, &Ctx::silent()).unwrap();
    assert!(
        installed(&profiles.join("p"))
            .unwrap()
            .unwrap()
            .vac_unchecked_accepted
    );
    play().unwrap();
    // Read and clear: it plays.
    std::fs::write(&path, vac_file(V29)).unwrap();
    play().unwrap();
    // Flagged VAC since: refused, the acceptance notwithstanding.
    let flagged = file(
        V29,
        &[(
            CLEAR,
            app_with_categories(CLEAR, vec![("category_8", Str("1"))]),
        )],
    )
    .0;
    std::fs::write(&path, flagged).unwrap();
    let e = play().unwrap_err();
    assert_eq!(
        (e.code, e.param("kind")),
        (codes::ANTI_CHEAT, Some(VALVE_ANTI_CHEAT))
    );
}

/// `launch_programs` lists every entry a person may be started with on an OS — the default, a
/// beta branch's (every one while the branch is not known), an `option<N>` — never another type,
/// a URL or another OS's, each once, in the file's order; `None` for an app with no launch
/// config, one not in the file, and a file cut short.
#[test]
fn launch_programs_lists_every_entry_a_person_may_start() {
    for magic in [V28, V29] {
        let (bytes, app_end) = standard(magic);
        let world = Tmp::new("launch-programs");
        let path = world.join("appinfo.vdf");
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            launch_programs(&path, APP, "windows", None),
            Some(vec![
                "bin/x64/Beta.exe".to_owned(),
                "MiSideFull.exe".to_owned()
            ])
        );
        assert_eq!(
            launch_programs(&path, APP, "LINUX", None),
            Some(vec!["Game.x86_64".to_owned()])
        );
        assert_eq!(
            launch_programs(&path, APP, "macos", None),
            Some(vec!["Game.app".to_owned()])
        );
        assert_eq!(
            launch_programs(&path, 10, "windows", None),
            None,
            "no launch config"
        );
        assert_eq!(
            launch_programs(&path, 12_345, "windows", None),
            None,
            "not in the file"
        );
        std::fs::write(&path, &bytes[..app_end - 3]).unwrap();
        assert_eq!(
            launch_programs(&path, APP, "windows", None),
            None,
            "cut short"
        );
    }
    // Each program once, whatever its letter case; `option<N>` and `none` count.
    let world = Tmp::new("launch-programs-options");
    let path = world.join("appinfo.vdf");
    let launch = vec![
        ("0", entry("Game.exe", Some("default"), vec![])),
        ("1", entry("GAME.EXE", Some("option1"), vec![])),
        ("2", entry("Safe.exe", Some("none"), vec![])),
        ("3", entry("Server.exe", Some("server"), vec![])),
    ];
    std::fs::write(&path, file(V29, &[(APP, app(APP, Some(launch)))]).0).unwrap();
    assert_eq!(
        launch_programs(&path, APP, "windows", None),
        Some(vec!["Game.exe".to_owned(), "Safe.exe".to_owned()])
    );
}

/// **A beta branch's launch entries count only on that branch** (0.5.2). `config/BetaKey` is a
/// list in real files, separated by commas (this desk's Space Marine 2 PTS: `"dev_test,
/// test_pts"`) or by spaces (Apex Legends: `"r5dev non_rebase_build r5-260 …"`),
/// matched ignoring case against the branches the app is on; the default branch answers to
/// `public` and `default` alike (Schedule I ties its own program to `default`), and a key spelled
/// `-<branch>` (The Backrooms Deluxe 2's `-staging`) counts on every branch. An entry tied to no
/// branch always counts, and with the branch not known (`None`) every entry does.
///
/// Mutation (watched red): `launch_programs` without its `on_branch` filter.
#[test]
fn a_beta_branchs_entries_count_only_on_that_branch() {
    let world = Tmp::new("launch-programs-betas");
    let path = world.join("appinfo.vdf");
    let beta = |key: &'static str| vec![("oslist", Str("windows")), ("BetaKey", Str(key))];
    let launch = vec![
        ("0", entry("Game.exe", Some("default"), vec![])),
        (
            "1",
            entry("Pts.exe", Some("default"), beta("dev_test, TEST_pts")),
        ),
        ("2", entry("Public.exe", Some("option1"), beta("public"))),
        ("3", entry("Default.exe", Some("option2"), beta("default"))),
        ("4", entry("NotStaging.exe", Some("none"), beta("-staging"))),
        ("5", entry("Blank.exe", Some("option3"), beta(" , "))),
        (
            "6",
            entry(
                "R5.exe",
                Some("option4"),
                beta("r5dev non_rebase_build\tr5-310"),
            ),
        ),
    ];
    std::fs::write(&path, file(V29, &[(APP, app(APP, Some(launch)))]).0).unwrap();
    let on = |branches: &[&str]| {
        let branches: Vec<String> = branches.iter().map(|b| (*b).to_owned()).collect();
        launch_programs(&path, APP, "windows", Some(&branches))
    };
    let names = |n: &[&str]| Some(n.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>());
    let default_branch = names(&[
        "Game.exe",
        "Public.exe",
        "Default.exe",
        "NotStaging.exe",
        "Blank.exe",
    ]);
    assert_eq!(on(&["public"]), default_branch);
    assert_eq!(on(&["Default"]), default_branch);
    assert_eq!(
        on(&["test_pts"]),
        names(&["Game.exe", "Pts.exe", "NotStaging.exe", "Blank.exe"])
    );
    assert_eq!(
        on(&["public", "dev_test"]),
        names(&[
            "Game.exe",
            "Pts.exe",
            "Public.exe",
            "Default.exe",
            "NotStaging.exe",
            "Blank.exe",
        ]),
        "moving between branches: both count"
    );
    assert_eq!(
        on(&["other"]),
        names(&["Game.exe", "NotStaging.exe", "Blank.exe"])
    );
    assert_eq!(
        on(&["non_rebase_build"]),
        names(&["Game.exe", "NotStaging.exe", "Blank.exe", "R5.exe"]),
        "a list separated by spaces"
    );
    assert_eq!(
        launch_programs(&path, APP, "windows", None),
        names(&[
            "Game.exe",
            "Pts.exe",
            "Public.exe",
            "Default.exe",
            "NotStaging.exe",
            "Blank.exe",
            "R5.exe",
        ]),
        "not known: every entry"
    );
}

/// The app the launch-entry tests use; no real Steam holds it.
const LAUNCHES: u32 = 4_000_030;

/// **An anti-cheat Steam will start, before its files land** (0.5.2). Steam rewrites an app's
/// launch entries from its servers when the app changes, before it downloads the update's
/// depot; an update that adds Easy Anti-Cheat points the entry at `start_protected_game.exe`
/// while the folder does not hold it yet. Plan and Play refuse it as that anti-cheat, through the
/// one gate both ask, by the signatures' names (a file, or a folder on the way) and the
/// catalogue's markers; a refused Play writes nothing. Only the game's OS counts (Windows here),
/// and a launch entry of a game's kind: a server's does not.
///
/// Mutation (watched red): `refuse_anti_cheat` without its launch-entry loop.
#[test]
fn an_anti_cheat_steams_launch_entry_names_is_refused_before_its_files_land() {
    use astra_game_launcher::{AntiCheatMarker, AntiCheatMarkerKind, EngineSet, plan_install_in};
    let world = Tmp::new("launch-ac");
    let path = world.join("appinfo.vdf");
    let game = Tmp::new("launch-ac-game");
    unity_game(game.path(), "Some Game");
    let profiles = Tmp::new("launch-ac-profiles");
    let mut at = target(
        game.path(),
        "Some Game.exe",
        Some(LAUNCHES),
        Platform::Windows,
    );
    at.steam_appinfo = Some(path.clone());
    let steam = fake_steam();
    let launches = |entries: Vec<(&'static str, V)>| {
        std::fs::write(
            &path,
            file(V29, &[(LAUNCHES, app(LAUNCHES, Some(entries)))]).0,
        )
        .unwrap();
    };
    let plain = || vec![("0", entry("Some Game.exe", Some("default"), vec![]))];
    launches(plain());
    plan_and_install(&runner(), &at, &profiles.join("p"));
    let none = EngineSet::empty();
    let play = |set: &EngineSet| {
        prepare_launch(&profiles.join("p"), &at, &vars(), steam, set)
            .err()
            .map(|e| (e.code.to_owned(), e.params.get("kind").cloned()))
    };
    let plan = |set: &EngineSet| {
        let fresh = Tmp::new("launch-ac-plan");
        plan_install_in(
            &runner(),
            &at,
            &fresh.join("p"),
            set,
            astra_game_launcher::Provenance::FirstParty,
            None,
        )
        .err()
        .map(|e| (e.code.to_owned(), e.params.get("kind").cloned()))
    };
    let anti_cheat = |kind: &str| Some((codes::ANTI_CHEAT.to_owned(), Some(kind.to_owned())));
    assert_eq!(play(&none), None, "the game's own program: it plays");

    let snapshot_all = || (snapshot(&profiles.join("p")), snapshot(game.path()));
    for (exe, kind) in [
        ("start_protected_game.exe", "easy-anti-cheat"),
        (
            r"EasyAntiCheat\EasyAntiCheat_EOS_Setup.exe",
            "easy-anti-cheat",
        ),
        ("EAAntiCheat.GameServiceLauncher.exe", "ea-javelin"),
        ("BEService_x64.exe", "battleye"),
        ("BattlEye/Launcher.exe", "battleye"),
    ] {
        // As the default entry, and as a second option beside the game's own program.
        for entries in [
            vec![("0", entry(exe, Some("default"), vec![]))],
            vec![
                ("0", entry("Some Game.exe", Some("default"), vec![])),
                (
                    "1",
                    entry(exe, Some("option1"), vec![("oslist", Str("windows"))]),
                ),
            ],
        ] {
            launches(entries);
            let before = snapshot_all();
            assert_eq!(play(&none), anti_cheat(kind), "{exe}");
            assert!(
                snapshot_all() == before,
                "a refused Play wrote nothing ({exe})"
            );
            assert_eq!(plan(&none), anti_cheat(kind), "{exe}: planning refuses too");
        }
    }
    // A catalogue marker names a launch entry's program too.
    launches(vec![(
        "0",
        entry(r"bin\Guard.exe", Some("default"), vec![]),
    )]);
    assert_eq!(play(&none), None);
    let guard = EngineSet::empty().with_anti_cheat_markers(vec![AntiCheatMarker {
        kind: AntiCheatMarkerKind::ProcessName,
        value: "guard.exe".to_owned(),
    }]);
    assert_eq!(play(&guard), anti_cheat(codes::LISTED_ANTI_CHEAT));
    // Another OS's entry, and a server's, do not count for a Windows game.
    launches(vec![
        ("0", entry("Some Game.exe", Some("default"), vec![])),
        (
            "1",
            entry(
                "start_protected_game.exe",
                Some("default"),
                vec![("oslist", Str("linux"))],
            ),
        ),
        ("2", entry("BEService.exe", Some("server"), vec![])),
    ]);
    assert_eq!(play(&none), None);
    // Back to the game's own program: it plays.
    launches(plain());
    assert_eq!(play(&none), None);
}

/// **A beta's bootstrapper refuses only a person on that beta** (0.5.2). A public test branch
/// whose launch entry moved to `start_protected_game.exe` refuses Play and planning for a person
/// on it — the branch Steam's manifest names under `UserConfig` (chosen) or `MountedConfig` (in
/// the folder) — and nobody on the default branch, whose folder is clean. Outside any Steam
/// library the branch is not known, and the entry refuses (the safe side).
///
/// Mutation (watched red): `refuse_anti_cheat` passing `None` for the branches.
#[test]
fn a_betas_bootstrapper_refuses_only_a_person_on_that_beta() {
    use astra_game_launcher::{EngineSet, plan_install_in, steam_app_branches};
    let world = Tmp::new("launch-beta");
    let path = world.join("appinfo.vdf");
    let lib = Tmp::new("launch-beta-lib");
    let dir = lib.join("steamapps/common/Some Game");
    unity_game(&dir, "Some Game");
    let manifest = lib.join(&format!("steamapps/appmanifest_{LAUNCHES}.acf"));
    let on = |user: &str, mounted: &str| {
        let beta = |b: &str| {
            if b.is_empty() {
                String::new()
            } else {
                format!("\t\t\"BetaKey\"\t\t\"{b}\"\n")
            }
        };
        std::fs::write(
            &manifest,
            format!(
                "\"AppState\"\n{{\n\t\"appid\"\t\t\"{LAUNCHES}\"\n\t\"StateFlags\"\t\t\"4\"\n\t\"installdir\"\t\t\"Some Game\"\n\t\"UserConfig\"\n\t{{\n\t\t\"language\"\t\t\"english\"\n{}\t}}\n\t\"MountedConfig\"\n\t{{\n\t\t\"language\"\t\t\"english\"\n{}\t}}\n}}\n",
                beta(user),
                beta(mounted)
            ),
        )
        .unwrap();
    };
    on("", "");
    let launches = |beta_exe: &'static str| {
        let entries = vec![
            ("0", entry("Some Game.exe", Some("default"), vec![])),
            (
                "1",
                entry(
                    beta_exe,
                    Some("default"),
                    vec![
                        ("oslist", Str("windows")),
                        ("BetaKey", Str("public_test, qa")),
                    ],
                ),
            ),
        ];
        std::fs::write(
            &path,
            file(V29, &[(LAUNCHES, app(LAUNCHES, Some(entries)))]).0,
        )
        .unwrap();
    };
    launches("Some Game.exe");
    let profiles = Tmp::new("launch-beta-profiles");
    let mut at = target(&dir, "Some Game.exe", Some(LAUNCHES), Platform::Windows);
    at.steam_appinfo = Some(path.clone());
    plan_and_install(&runner(), &at, &profiles.join("p"));
    let steam = fake_steam();
    let none = EngineSet::empty();
    let play = |at: &astra_game_launcher::GameTarget| {
        prepare_launch(&profiles.join("p"), at, &vars(), steam, &none)
            .err()
            .map(|e| (e.code.to_owned(), e.params.get("kind").cloned()))
    };
    let plan = |at: &astra_game_launcher::GameTarget| {
        let fresh = Tmp::new("launch-beta-plan");
        plan_install_in(
            &runner(),
            at,
            &fresh.join("p"),
            &none,
            astra_game_launcher::Provenance::FirstParty,
            None,
        )
        .err()
        .map(|e| (e.code.to_owned(), e.params.get("kind").cloned()))
    };
    let eac = Some((
        codes::ANTI_CHEAT.to_owned(),
        Some("easy-anti-cheat".to_owned()),
    ));
    assert_eq!(play(&at), None, "nothing tied to a beta yet");

    // The public test branch moved to Easy Anti-Cheat's bootstrapper.
    launches("start_protected_game.exe");
    assert_eq!(
        steam_app_branches(&dir, LAUNCHES),
        Some(vec!["public".to_owned()])
    );
    assert_eq!(play(&at), None, "the default branch: it plays");
    assert_eq!(plan(&at), None, "and plans");
    for (user, mounted) in [
        ("public_test", "public_test"),
        ("QA", ""),
        ("", "public_test"),
    ] {
        on(user, mounted);
        assert_eq!(play(&at), eac, "on {user:?} / {mounted:?}");
        assert_eq!(plan(&at), eac, "planning, on {user:?} / {mounted:?}");
    }
    on("other_beta", "other_beta");
    assert_eq!(play(&at), None, "another beta: it plays");
    on("", "");
    assert_eq!(play(&at), None);

    // The same game outside any Steam library: the branch is not known, and the entry refuses.
    let loose = Tmp::new("launch-beta-loose");
    unity_game(loose.path(), "Some Game");
    let mut away = target(
        loose.path(),
        "Some Game.exe",
        Some(LAUNCHES),
        Platform::Windows,
    );
    away.steam_appinfo = Some(path.clone());
    assert_eq!(steam_app_branches(loose.path(), LAUNCHES), None);
    assert_eq!(plan(&away), eac, "not known: refused");
}
