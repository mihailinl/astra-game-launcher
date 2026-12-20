// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The command-line program. Every error is printed as `{code, params}` JSON on stdout and
//! exits 1; with `--json`, results are JSON too.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use astra_game_launcher::{
    self as gl, Ctx, Detection, ExePick, GameTarget, GiPackage, InstallPlan, LauncherError,
    Platform, codes,
};
use serde_json::{Value, json};

const USAGE: &str =
    "astra-game-launcher: put a game-integration mod into a game and launch the game with it.

USAGE
  astra-game-launcher detect <game-dir> [--hint <rel-exe>] [--appid N] [--steam-root <dir>]
                             [--json]
  astra-game-launcher inspect <zip> --sha256 <hex> [--json]
  astra-game-launcher plan <zip> --sha256 <hex> --game <dir> --exe <rel> [--appid N]
                           [--proton-prefix P] [--platform windows|linux-proton|linux-native]
                           [--steam-root <dir>] --profile <dir> [--user-pack-root <dir>]
                           [--anti-cheat-off <appid>:<kind>:<program>]… [--json]
  astra-game-launcher install <same as plan> --yes [--accept-vac-unchecked] [--json]
  astra-game-launcher launch --profile <dir> --game <dir> --exe <rel> [--appid N]
                             [--proton-prefix P] [--platform …] [--steam <path>]
                             [--var k=v]… [--vars-stdin] [--anti-cheat-off …]… [--dry-run]
                             [--json]
  astra-game-launcher uninstall --profile <dir> --game <dir> --exe <rel> [--proton-prefix P]
                                [--platform …] [--json]
  astra-game-launcher mods --profile <dir> --game <dir> --exe <rel> [--appid N] [--platform …]
                           [--choose without | --choose with --source <root>] [--json]
  astra-game-launcher fetch <url> --sha256 <hex> -o <file> [--json]
  astra-game-launcher --version

NOTES
  `--version` prints the crate version and this build's source tree sha256 — the same hash a
  release tag publishes and the README's one-liner recomputes from a clone, so what Astra
  compiled in can be checked against what GitHub built from source.
  `detect --appid N` reads what Steam launches for the app from Steam's appinfo.vdf (in
  --steam-root, or Steam's usual places) and uses it when it passes the engine rules;
  `--hint` names that program directly.
  On Linux a game whose exe ends in .exe runs under Proton; its prefix defaults to
  <library>/steamapps/compatdata/<appid>/pfx.
  `plan`/`install` with `--appid N` refuse a game Steam flags as Valve Anti-Cheat protected
  (appinfo's `common/category` lists store category 8), read from --steam-root or Steam's usual
  places (both: a wrong --steam-root does not switch Steam's usual places off). The appid is
  --appid, else the manifest's. When nothing answers, the plan says `vac-unchecked` and
  `install` needs --accept-vac-unchecked besides --yes. `launch` checks VAC again, and the
  game's anti-cheat right before it starts Steam; it refuses `game-update-pending` while Steam
  has an update for the game it has not finished (appmanifest's StateFlags).
  `plan`/`install --user-pack-root <dir>` names the desktop companion's user root (Astra's
  <config>/companion/pack, the engine's ASTRA_USER_PACK): an integration that brings its own
  animation packs (`${astra_pack_inbox}`) puts them in <dir>/inbox/packs/<id>/, and is refused
  (`pack-inbox-unavailable`) without it. Uninstall writes the packs' tombstones there. Its
  accessory packs (`${astra_accessories}`) go to <dir>/accessories/<pack>/ (refused,
  `accessories-unavailable`, without it); uninstall removes them again.
  `--anti-cheat-off <appid>:<kind>:<program>` vouches that the game with that trusted appid lets
  the player turn the anti-cheat `kind` (a folder signature's code, `easy-anti-cheat`) off, and
  that `program` (relative to --game) runs it so: on Windows that one kind is then not refused,
  and `launch` starts the program itself instead of asking Steam. Every other anti-cheat signal
  still refuses. Astra passes its own rows; the command line takes them for a check by hand.
  `launch --dry-run` prepares everything (INI keys, the Proton overrides, which uninstall
  reverts) and prints the command without starting it.
  `mods` lists the player's own mods for the game (r2modman, Thunderstore Mod Manager, Gale, a
  BepInEx in the game folder) and whether the installed integration can play together with
  them; `--choose` remembers the answer `launch` reads (it answers `mods-choice-needed` until
  then, when some can).
  `--vars-stdin` reads `k=v` lines or a JSON object from stdin, so a token stays out of `ps`.
  Errors print {\"code\", \"params\"} as JSON on stdout and exit 1.
";

struct Args {
    positional: Vec<String>,
    opts: BTreeMap<String, Vec<String>>,
    flags: BTreeSet<String>,
}

fn usage(detail: impl Into<String>) -> LauncherError {
    LauncherError::new(codes::USAGE).with("detail", detail)
}

impl Args {
    fn parse(argv: &[String], with_value: &[&str], flags: &[&str]) -> Result<Args, LauncherError> {
        let mut a = Args {
            positional: Vec::new(),
            opts: BTreeMap::new(),
            flags: BTreeSet::new(),
        };
        let mut it = argv.iter();
        while let Some(arg) = it.next() {
            if arg.starts_with('-') && arg.len() > 1 {
                let (name, inline) = match arg.split_once('=') {
                    Some((n, v)) => (n.to_owned(), Some(v.to_owned())),
                    None => (arg.clone(), None),
                };
                if with_value.contains(&name.as_str()) {
                    let value = match inline {
                        Some(v) => v,
                        None => it
                            .next()
                            .cloned()
                            .ok_or_else(|| usage(format!("{name} needs a value")))?,
                    };
                    a.opts.entry(name).or_default().push(value);
                } else if flags.contains(&name.as_str()) && inline.is_none() {
                    a.flags.insert(name);
                } else {
                    return Err(usage(format!("unknown option {name}")));
                }
            } else {
                a.positional.push(arg.clone());
            }
        }
        Ok(a)
    }

    fn one(&self, name: &str) -> Option<&str> {
        self.opts
            .get(name)
            .and_then(|v| v.last())
            .map(String::as_str)
    }

    fn need(&self, name: &str) -> Result<&str, LauncherError> {
        self.one(name)
            .ok_or_else(|| usage(format!("{name} is required")))
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }

    fn positional(&self, n: usize, what: &str) -> Result<&str, LauncherError> {
        self.positional
            .get(n)
            .map(String::as_str)
            .ok_or_else(|| usage(format!("{what} is required")))
    }
}

/// What a command returns: JSON for `--json`, text otherwise.
struct Output {
    json: Value,
    text: String,
}

fn to_json<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

const GAME_OPTS: &[&str] = &[
    "--game",
    "--exe",
    "--appid",
    "--proton-prefix",
    "--platform",
    "--steam-root",
];

fn game_target(a: &Args) -> Result<GameTarget, LauncherError> {
    let dir = PathBuf::from(a.need("--game")?);
    let exe = PathBuf::from(a.need("--exe")?);
    let steam_appid = match a.one("--appid") {
        Some(s) => Some(
            s.parse::<u32>()
                .map_err(|_| usage("--appid must be a number"))?,
        ),
        None => None,
    };
    let proton_prefix = || {
        a.one("--proton-prefix")
            .map(PathBuf::from)
            .or_else(|| steam_appid.and_then(|id| gl::proton_prefix_for(&dir, id)))
    };
    let platform = match a.one("--platform") {
        Some("windows") => Platform::Windows,
        Some("linux-proton") => Platform::LinuxProton {
            prefix: proton_prefix(),
        },
        Some("linux-native") => Platform::LinuxNative,
        Some(other) => return Err(usage(format!("unknown platform {other}"))),
        None if cfg!(windows) => Platform::Windows,
        None if exe
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe")) =>
        {
            Platform::LinuxProton {
                prefix: proton_prefix(),
            }
        }
        None => Platform::LinuxNative,
    };
    Ok(GameTarget {
        dir,
        exe,
        steam_appid,
        platform,
        steam_appinfo: a
            .one("--steam-root")
            .map(|r| PathBuf::from(r).join("appcache").join("appinfo.vdf")),
    })
}

fn open_package(a: &Args) -> Result<GiPackage, LauncherError> {
    let path = PathBuf::from(a.positional(1, "<zip>")?);
    let sha = a.need("--sha256")?;
    let io = |e: std::io::Error| LauncherError::io(e).with("path", path.display().to_string());
    let len = std::fs::metadata(&path).map_err(io)?.len();
    let limit = gl::Limits::default().max_zip_bytes;
    if len > limit {
        return Err(LauncherError::new(codes::TOO_LARGE)
            .with("bytes", len.to_string())
            .with("limit", limit.to_string()));
    }
    let bytes = std::fs::read(&path).map_err(io)?;
    GiPackage::open(&bytes, sha)
}

fn code_of<T: serde::Serialize>(v: &T) -> String {
    json!(v).as_str().unwrap_or("").to_owned()
}

fn detection_text(d: &Detection, hints: &[String]) -> String {
    let shown = |p: &Option<PathBuf>| {
        p.as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "-".into())
    };
    let exe = shown(&d.exe);
    let ac = if d.anti_cheat.is_empty() {
        "none".into()
    } else {
        d.anti_cheat.join(", ")
    };
    let mut s = String::new();
    let _ = writeln!(
        s,
        "engine:     {} ({})",
        d.engine.code(),
        code_of(&d.confidence)
    );
    let _ = writeln!(s, "binary:     {}", code_of(&d.binary));
    let _ = writeln!(s, "exe:        {exe}");
    // How the program was told from the others beside it, when the rule had to choose.
    let pick = match d.exe_pick {
        None => String::new(),
        Some(ExePick::LaunchConfig) => " (exe: the one Steam launches)".into(),
        Some(ExePick::Only) => " (exe: the only program in Binaries/Win64)".into(),
        Some(ExePick::Largest) => " (exe: the largest program in Binaries/Win64)".into(),
    };
    let _ = writeln!(s, "evidence:   {}{pick}", shown(&d.evidence));
    let hint = match (hints, d.hint_used) {
        ([], _) => "-".to_owned(),
        (_, true) => format!(
            "{} (used)",
            d.exe
                .as_ref()
                .map_or_else(String::new, |p| p.display().to_string())
        ),
        (h, false) => format!("{} (ignored: not a game by the rules)", h.join(", ")),
    };
    let _ = writeln!(s, "hint:       {hint}");
    let _ = writeln!(s, "anti-cheat: {ac}");
    s
}

/// `detect`: the hints asked for (`--hint`, then what Steam launches for `--appid`, the OS this
/// game runs as first), each tried until one passes the rules.
fn detect_cmd(a: &Args) -> Result<Output, LauncherError> {
    let dir = PathBuf::from(a.positional(1, "<game-dir>")?);
    let mut hints: Vec<String> = a.one("--hint").map(str::to_owned).into_iter().collect();
    if let Some(id) = a.one("--appid") {
        let id = id
            .parse::<u32>()
            .map_err(|_| usage("--appid must be a number"))?;
        let roots = match a.one("--steam-root") {
            Some(r) => vec![PathBuf::from(r)],
            None => gl::steam_roots(),
        };
        let appinfo = roots
            .iter()
            .map(|r| r.join("appcache").join("appinfo.vdf"))
            .find(|p| p.is_file());
        // On Linux a game with a Proton prefix runs its Windows build.
        let proton = gl::proton_prefix_for(&dir, id).is_some_and(|p| p.is_dir());
        let oses: &[&str] = if cfg!(windows) {
            &["windows"]
        } else if proton {
            &["windows", "linux"]
        } else {
            &["linux", "windows"]
        };
        if let Some(appinfo) = appinfo {
            for os in oses {
                if let Some(h) = gl::launch_executable(&appinfo, id, os)
                    && !hints.contains(&h)
                {
                    hints.push(h);
                }
            }
        }
    }
    let mut found = None;
    for h in &hints {
        let d = gl::detect_with(&dir, Some(h))?;
        if d.hint_used {
            found = Some(d);
            break;
        }
    }
    let d = match found {
        Some(d) => d,
        None => gl::detect(&dir)?,
    };
    Ok(Output {
        text: detection_text(&d, &hints),
        json: to_json(&d),
    })
}

fn plan_text(p: &InstallPlan) -> String {
    let mut s = String::new();
    let i = &p.integration;
    let license = if i.license.is_empty() {
        "-"
    } else {
        &i.license
    };
    let _ = writeln!(s, "{} {} ({})", i.name, i.version, i.id);
    let _ = writeln!(
        s,
        "  authors: {}   license: {license}",
        i.authors.join(", ")
    );
    if let Some(r) = &i.repo {
        let _ = writeln!(s, "  repo: {r}");
    }
    let _ = writeln!(s, "  zip sha256: {}", p.source_sha256);
    if let Some(r) = &p.replaces {
        let _ = writeln!(s, "  replaces: {} {}", r.name, r.version);
    }
    let _ = writeln!(
        s,
        "profile: {}  ({} files, {} bytes)",
        p.profile_dir.display(),
        p.profile_files,
        p.profile_bytes
    );
    let _ = writeln!(s, "beside the game's exe, in {}:", p.game_dir.display());
    for g in &p.game_files {
        let _ = writeln!(
            s,
            "  {:<18} {}  sha256 {}",
            g.action.code(),
            g.rel_path,
            g.sha256
        );
    }
    for f in &p.former_files {
        let _ = writeln!(
            s,
            "  {:<18} {}  (left by an older Astra: {})",
            "remove",
            f.rel_path,
            serde_json::to_value(f.kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default()
        );
    }
    if let Some(inbox) = &p.pack_inbox {
        let _ = writeln!(s, "for the desktop companion, in {}:", inbox.dir.display());
        for f in &inbox.files {
            let _ = writeln!(s, "  {:<18} {}  uid {}", "pack", f.name, f.uid);
        }
    }
    if let Some(acc) = &p.accessories {
        for pack in &acc.packs {
            let _ = writeln!(
                s,
                "for the desktop companion to wear, in {}:",
                pack.dir.display()
            );
            for f in &pack.files {
                let _ = writeln!(s, "  {:<18} {}", "accessory", f.rel);
            }
        }
    }
    let _ = writeln!(
        s,
        "launch args: {}",
        serde_json::to_string(&p.launch_args).unwrap_or_default()
    );
    for (dll, v) in &p.proton_overrides {
        let _ = writeln!(s, "proton dll override: {dll}={v}");
    }
    if let Some(all) = gl::wine_dll_overrides(&p.proton_overrides) {
        let _ = writeln!(s, "WINEDLLOVERRIDES={all}");
    }
    let _ = writeln!(
        s,
        "valve anti-cheat: {}",
        if p.vac_checked {
            "checked, clear"
        } else {
            "NOT CHECKED (install needs --accept-vac-unchecked)"
        }
    );
    let _ = writeln!(s, "warnings: {}", p.warnings.join(", "));
    s
}

fn read_vars(a: &Args) -> Result<BTreeMap<String, String>, LauncherError> {
    let mut vars = BTreeMap::new();
    if a.flag("--vars-stdin") {
        let mut input = String::new();
        std::io::stdin()
            .read_to_string(&mut input)
            .map_err(LauncherError::io)?;
        if input.trim_start().starts_with('{') {
            let obj: BTreeMap<String, String> =
                serde_json::from_str(&input).map_err(|e| usage(format!("--vars-stdin: {e}")))?;
            vars.extend(obj);
        } else {
            for line in input.lines() {
                let line = line.strip_suffix('\r').unwrap_or(line);
                if line.trim().is_empty() {
                    continue;
                }
                let (k, v) = line
                    .split_once('=')
                    .ok_or_else(|| usage("--vars-stdin: k=v lines"))?;
                vars.insert(k.to_owned(), v.to_owned());
            }
        }
    }
    for kv in a.opts.get("--var").into_iter().flatten() {
        let (k, v) = kv.split_once('=').ok_or_else(|| usage("--var takes k=v"))?;
        vars.insert(k.to_owned(), v.to_owned());
    }
    Ok(vars)
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), LauncherError> {
    let name = path
        .file_name()
        .ok_or_else(|| usage("-o names no file"))?
        .to_string_lossy()
        .into_owned();
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".{name}.part-{}", std::process::id()));
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(LauncherError::io(e).with("path", path.display().to_string()));
    }
    Ok(())
}

/// The set `plan`, `install` and `launch` hand the launcher: no descriptors, no markers, and each
/// `--anti-cheat-off <appid>:<kind>:<program>` row (`EngineSet::with_anti_cheat_off`).
fn anti_cheat_off(a: &Args) -> Result<gl::EngineSet, LauncherError> {
    let mut rows = Vec::new();
    for v in a.opts.get("--anti-cheat-off").into_iter().flatten() {
        let mut parts = v.splitn(3, ':');
        let (Some(appid), Some(kind), Some(program)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(usage("--anti-cheat-off takes <appid>:<kind>:<program>"));
        };
        let appid = appid
            .parse()
            .map_err(|_| usage("--anti-cheat-off: the appid is a number"))?;
        if !gl::ANTI_CHEAT_SIGNATURES.iter().any(|s| s.code == kind) {
            return Err(usage(format!(
                "--anti-cheat-off: {kind} is no folder signature's code"
            )));
        }
        rows.push(gl::AntiCheatOff {
            appid,
            kind: kind.to_owned(),
            program: program.replace('\\', "/"),
        });
    }
    Ok(gl::EngineSet::empty().with_anti_cheat_off(rows))
}

fn run(argv: &[String]) -> Result<Output, LauncherError> {
    let cmd = argv.first().map(String::as_str).unwrap_or("help");
    match cmd {
        "detect" => detect_cmd(&Args::parse(
            argv,
            &["--hint", "--appid", "--steam-root"],
            &["--json"],
        )?),
        "inspect" => {
            let a = Args::parse(argv, &["--sha256"], &["--json"])?;
            let s = open_package(&a)?.summary();
            let text = format!("{}\n", serde_json::to_string_pretty(&s).unwrap_or_default());
            Ok(Output {
                json: to_json(&s),
                text,
            })
        }
        "plan" | "install" => {
            let mut opts = vec![
                "--sha256",
                "--profile",
                "--user-pack-root",
                "--anti-cheat-off",
            ];
            opts.extend_from_slice(GAME_OPTS);
            let a = Args::parse(argv, &opts, &["--json", "--yes", "--accept-vac-unchecked"])?;
            let pkg = open_package(&a)?;
            let game = game_target(&a)?;
            let engines = anti_cheat_off(&a)?;
            // `plan_install`'s planning (row 18 of the debt file: first-party, no descriptors),
            // with the companion's user root when one is named.
            let plan = gl::plan_install_with_user_pack_root(
                &pkg,
                &game,
                Path::new(a.need("--profile")?),
                &engines,
                gl::Provenance::FirstParty,
                None,
                a.one("--user-pack-root").map(Path::new),
            )?;
            if cmd == "plan" {
                return Ok(Output {
                    text: plan_text(&plan),
                    json: to_json(&plan),
                });
            }
            if !a.flag("--yes") {
                if !a.flag("--json") {
                    eprint!("{}", plan_text(&plan));
                }
                return Err(LauncherError::new(codes::CONSENT_REQUIRED));
            }
            let quiet = a.flag("--json");
            let progress = move |p: gl::Progress| {
                if !quiet {
                    eprintln!("{} {}/{}", p.stage, p.done, p.total);
                }
            };
            let never = || false;
            let ctx = Ctx {
                cancel: &never,
                progress: &progress,
            };
            let accept = gl::Accept {
                vac_unchecked: a.flag("--accept-vac-unchecked"),
            };
            let ledger = gl::install_in(&pkg, &plan, &game, accept, &engines, &ctx)?;
            let text = format!(
                "{}installed: {} profile files, {} game files\n",
                plan_text(&plan),
                ledger.files.len(),
                ledger.game_files.len()
            );
            Ok(Output {
                json: json!({ "plan": plan, "ledger": ledger }),
                text,
            })
        }
        "launch" => {
            let mut opts = vec!["--profile", "--steam", "--var", "--anti-cheat-off"];
            opts.extend_from_slice(GAME_OPTS);
            let a = Args::parse(argv, &opts, &["--json", "--vars-stdin", "--dry-run"])?;
            let game = game_target(&a)?;
            let vars = read_vars(&a)?;
            // `--steam` names a native Steam; otherwise a native one on PATH, else Flathub's.
            let steam = a
                .one("--steam")
                .map(gl::SteamCommand::native)
                .or_else(gl::find_steam_command);
            // The command line holds no catalogue: no markers, as `plan` and `install` here.
            // The folder signatures, kernel drivers and VAC are checked all the same; only the
            // `--anti-cheat-off` rows the caller vouches for are given.
            let markers = anti_cheat_off(&a)?;
            let plan = gl::prepare_launch(
                Path::new(a.need("--profile")?),
                &game,
                &vars,
                steam.as_ref(),
                &markers,
            )?;
            let dry = a.flag("--dry-run");
            if !dry {
                // Checked again right before the start, with the same (empty) set.
                gl::launch(&plan, &gl::StdSpawn, &markers)?;
            }
            let mut text = format!(
                "{} {}\n{}\n",
                plan.program.display(),
                serde_json::to_string(&plan.args).unwrap_or_default(),
                if dry {
                    "(dry run: not started)"
                } else {
                    "started"
                }
            );
            if !plan.warnings.is_empty() {
                let _ = writeln!(text, "warnings: {}", plan.warnings.join(", "));
            }
            Ok(Output {
                json: json!({ "process": plan, "started": !dry }),
                text,
            })
        }
        "uninstall" => {
            let mut opts = vec!["--profile"];
            opts.extend_from_slice(GAME_OPTS);
            let a = Args::parse(argv, &opts, &["--json"])?;
            let game = game_target(&a)?;
            let r = gl::uninstall(Path::new(a.need("--profile")?), &game)?;
            let mut text = format!(
                "removed: {:?}\nrestored: {:?}\nkept (changed since): {:?}\nprofile files removed: {}\nproton override restored: {}\n",
                r.removed, r.restored, r.kept, r.profile_files_removed, r.proton_restored
            );
            if let Some(p) = &r.pack_inbox {
                let _ = writeln!(
                    text,
                    "companion packs: tombstones {:?}, held for another install {:?}, removed unread {:?}{}",
                    p.tombstones,
                    p.held,
                    p.removed,
                    p.skipped
                        .as_deref()
                        .map(|w| format!(" (skipped: {w})"))
                        .unwrap_or_default()
                );
            }
            if let Some(a) = &r.accessories {
                let _ = writeln!(
                    text,
                    "companion accessories: removed {:?}, kept (changed since) {:?}, held for another install {:?}, folders removed {:?}{}",
                    a.removed,
                    a.kept,
                    a.held,
                    a.packs_removed,
                    a.skipped
                        .as_deref()
                        .map(|w| format!(" (skipped: {w})"))
                        .unwrap_or_default()
                );
            }
            Ok(Output {
                json: to_json(&r),
                text,
            })
        }
        "mods" => {
            let mut opts = vec!["--profile", "--choose", "--source"];
            opts.extend_from_slice(GAME_OPTS);
            let a = Args::parse(argv, &opts, &["--json"])?;
            let game = game_target(&a)?;
            let profile = Path::new(a.need("--profile")?);
            let sources = gl::discover_mods(&game, profile);
            let choice = match a.one("--choose") {
                None => None,
                Some("without") => Some(gl::Choice {
                    choice: gl::ChoiceKind::Without,
                    source: None,
                    added_roots: Vec::new(),
                }),
                Some("with") => {
                    let source = Path::new(a.need("--source")?);
                    // Judged by its spelling before anything touches it: on Windows merely
                    // asking about a share opens an SMB session with the user's credentials.
                    gl::check_local_path(source)?;
                    let want = std::fs::canonicalize(source).map_err(|e| {
                        LauncherError::io(e).with("path", source.display().to_string())
                    })?;
                    let s = sources
                        .iter()
                        .find(|s| std::fs::canonicalize(&s.root).is_ok_and(|r| r == want))
                        .ok_or_else(|| usage("--source names none of the mods found"))?;
                    Some(gl::Choice {
                        choice: gl::ChoiceKind::With,
                        source: Some(gl::ChoiceSource::of(s)),
                        added_roots: Vec::new(),
                    })
                }
                Some(other) => return Err(usage(format!("--choose {other}: with or without"))),
            };
            if let Some(c) = &choice {
                gl::set_mods_choice(profile, c.clone())?;
            }
            let chosen = gl::mods_choice(profile)?;
            let mut text = String::new();
            for src in &sources {
                let _ = writeln!(
                    text,
                    "{} «{}» {} mods, {} {}: {}",
                    src.manager.code(),
                    src.profile,
                    src.mods,
                    src.loader.kind.code(),
                    src.loader.version.as_deref().unwrap_or("?"),
                    match &src.playable {
                        Ok(()) => "can play together".to_owned(),
                        Err(u) => serde_json::to_string(u).unwrap_or_default(),
                    }
                );
                let _ = writeln!(text, "  {}", src.root.display());
            }
            if sources.is_empty() {
                text.push_str("no mods found\n");
            }
            let _ = writeln!(
                text,
                "choice: {}",
                chosen
                    .as_ref()
                    .map(|c| serde_json::to_string(c).unwrap_or_default())
                    .unwrap_or_else(|| "not asked yet".to_owned())
            );
            Ok(Output {
                json: json!({ "sources": sources, "choice": chosen }),
                text,
            })
        }
        "fetch" => {
            let a = Args::parse(argv, &["--sha256", "-o"], &["--json"])?;
            let url = a.positional(1, "<url>")?;
            let out = PathBuf::from(a.need("-o")?);
            let fetcher = gl::UreqFetch::default();
            let bytes =
                gl::fetch_verified(&fetcher, url, a.need("--sha256")?, gl::MAX_DOWNLOAD_BYTES)?;
            write_file_atomic(&out, &bytes)?;
            let text = format!(
                "{} ({} bytes, sha256 verified)\n",
                out.display(),
                bytes.len()
            );
            Ok(Output {
                json: json!({ "path": out, "bytes": bytes.len() }),
                text,
            })
        }
        "version" | "--version" | "-V" => {
            let text = format!(
                "astra-game-launcher {} (source tree sha256 {})\n",
                gl::VERSION,
                gl::SOURCE_TREE_SHA256
            );
            Ok(Output {
                json: json!({
                    "version": gl::VERSION,
                    "source_tree_sha256": gl::SOURCE_TREE_SHA256,
                }),
                text,
            })
        }
        "help" | "--help" | "-h" => Ok(Output {
            json: json!({ "usage": USAGE }),
            text: USAGE.to_owned(),
        }),
        other => Err(usage(format!("unknown command {other}"))),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let json_out = argv.iter().any(|a| a == "--json");
    match run(&argv) {
        Ok(out) => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out.json).unwrap_or_default()
                );
            } else {
                print!("{}", out.text);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("{}", serde_json::to_string(&e).unwrap_or_default());
            if !json_out {
                eprintln!("error: {e}");
            }
            ExitCode::from(1)
        }
    }
}
