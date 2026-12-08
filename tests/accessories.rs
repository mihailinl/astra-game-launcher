// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `${astra_accessories}` (`src/accessories.rs`; astra-companion `docs/integration-packs.md` §1
//! and §3): a game integration's accessory packs go to `<user root>/accessories/<pack>/`, the root
//! the caller names; what a pack holds is checked when the package is opened; a folder that is not
//! this integration's is never written into; the models land before `accessories.toml`; an
//! uninstall removes what is still ours unless another install holds the pack; launchers before
//! it refuse both the manifest and the ledger.

mod common;

use std::cell::{Cell, RefCell};
use std::fs;
use std::path::{Path, PathBuf};

use astra_game_launcher::{
    Ctx, EngineSet, GameTarget, GiPackage, InstallPlan, Ledger, Platform, Progress, Provenance,
    UninstallReport, codes, install, plan_install, plan_install_with_user_pack_root, uninstall,
};
use common::*;

const GAME: &str = "Some Game";
const HELMET: &[u8] = b"glTF\x02\x00\x00\x00 an iron helmet";
const BOOT: &[u8] = b"glTF\x02\x00\x00\x00 an iron boot";
/// The design's example, shortened: two items share one model, which sits in a subfolder.
const TOML: &str = "schema = 1\n\n[[items]]\nid = \"iron_helmet\"\nfile = \"iron_helmet.glb\"\nbone = \"head\"\npos = [0.0, 0.135, -0.01]\n\n[[items]]\nid = \"iron_boot_left\"\nfile = \"boots/iron_boot.glb\"\nbone = \"leftFoot\"\n\n[[items]]\nid = \"iron_boot_right\"\nfile = \"boots/iron_boot.glb\"\nbone = \"rightFoot\"\n\n[[outfits]]\nname = \"iron_armor\"\nitems = [\"iron_helmet\", \"iron_boot_left\", \"iron_boot_right\"]\n";
const HELMET_ONLY: &str =
    "schema = 1\n\n[[items]]\nid = \"iron_helmet\"\nfile = \"iron_helmet.glb\"\nbone = \"head\"\n";
const INTO: &str = "\n[[files]]\nfrom = \"accessories/mc/**\"\nto = \"${astra_accessories}/mc/\"\n";

/// The runner, with `rules` (more `[[files]]`) and its zip's `extra` files.
fn with_files(rules: &str, version: &str, extra: &[(&str, &[u8])]) -> Vec<u8> {
    let m = runner_manifest(rules).replacen(
        "version = \"1.0.0\"",
        &format!("version = \"{version}\""),
        1,
    );
    let mut entries = vec![
        E::File("astra-gi.toml", m.as_bytes()),
        E::File("winhttp.dll", WINHTTP),
        E::File("doorstop_config.ini", DOORSTOP_INI),
        E::File("BepInEx/core/BepInEx.Preloader.dll", PRELOADER),
        E::File("BepInEx/core/BepInEx.dll", CORE_DLL),
    ];
    for (name, bytes) in extra {
        entries.push(E::File(name, bytes));
    }
    zip(&entries)
}

/// The pack `mc` as a release ships it, with `toml`.
fn mc(toml: &str) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("accessories/mc/iron_helmet.glb", HELMET.to_vec()),
        ("accessories/mc/boots/iron_boot.glb", BOOT.to_vec()),
        ("accessories/mc/accessories.toml", toml.as_bytes().to_vec()),
    ]
}

fn zip_of(rules: &str, version: &str, files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (*n, b.as_slice())).collect();
    with_files(rules, version, &refs)
}

fn armour(version: &str) -> GiPackage {
    open(&zip_of(INTO, version, &mc(TOML))).unwrap()
}

/// [`armour`]'s pack `mc`, from ANOTHER integration.
fn foreign_armour() -> GiPackage {
    let m = runner_manifest(INTO).replacen("id = \"test.unity\"", "id = \"other.thing\"", 1);
    let mut entries = vec![
        E::File("astra-gi.toml", m.as_bytes()),
        E::File("winhttp.dll", WINHTTP),
        E::File("doorstop_config.ini", DOORSTOP_INI),
        E::File("BepInEx/core/BepInEx.Preloader.dll", PRELOADER),
        E::File("BepInEx/core/BepInEx.dll", CORE_DLL),
    ];
    let files = mc(TOML);
    entries.extend(files.iter().map(|(n, b)| E::File(n, b)));
    open(&zip(&entries)).unwrap()
}

/// (code, reason) of opening a zip with `rules` and `files`.
fn refused(rules: &str, files: &[(&str, Vec<u8>)]) -> (String, Option<String>) {
    let e = open(&zip_of(rules, "1.0.0", files)).unwrap_err();
    (e.code.to_owned(), e.param("reason").map(str::to_owned))
}

struct World {
    game: Tmp,
    profiles: Tmp,
    companion: Tmp,
}

impl World {
    fn new() -> World {
        let game = Tmp::new("game");
        unity_game(game.path(), GAME);
        World {
            game,
            profiles: Tmp::new("profiles"),
            companion: Tmp::new("companion"),
        }
    }

    /// A second game with its own profile, whose installs place into `root` too.
    fn beside() -> World {
        let w = World {
            game: Tmp::new("game-b"),
            profiles: Tmp::new("profiles-b"),
            companion: Tmp::new("unused"),
        };
        unity_game(w.game.path(), GAME);
        w
    }

    fn profile(&self) -> PathBuf {
        self.profiles.join("p")
    }

    /// The companion's user root: not made yet, as on a machine where it never ran.
    fn root(&self) -> PathBuf {
        self.companion.join("pack")
    }

    fn pack(&self) -> PathBuf {
        self.root().join("accessories/mc")
    }

    fn target(&self) -> GameTarget {
        target(
            self.game.path(),
            &format!("{GAME}.exe"),
            None,
            Platform::Windows,
        )
    }

    fn plan_into(
        &self,
        pkg: &GiPackage,
        root: Option<&Path>,
    ) -> astra_game_launcher::Result<InstallPlan> {
        plan_install_with_user_pack_root(
            pkg,
            &self.target(),
            &self.profile(),
            &EngineSet::empty(),
            Provenance::FirstParty,
            None,
            root,
        )
    }

    fn plan(&self, pkg: &GiPackage) -> astra_game_launcher::Result<InstallPlan> {
        self.plan_into(pkg, Some(&self.root()))
    }

    fn install_into(&self, pkg: &GiPackage, root: &Path) -> Ledger {
        let plan = self.plan_into(pkg, Some(root)).unwrap();
        install(pkg, &plan, &self.target(), ACCEPT, &Ctx::silent()).unwrap()
    }

    fn install(&self, pkg: &GiPackage) -> Ledger {
        self.install_into(pkg, &self.root())
    }

    fn uninstall(&self) -> UninstallReport {
        uninstall(&self.profile(), &self.target()).unwrap()
    }

    /// Every name below the pack's folder, `/`-separated, the launcher's dot-led holds included.
    fn names(&self) -> Vec<String> {
        fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) {
            let Ok(d) = fs::read_dir(dir) else {
                return;
            };
            for e in d.flatten() {
                let name = format!("{prefix}{}", e.file_name().to_string_lossy());
                if e.file_type().unwrap().is_dir() {
                    walk(&e.path(), &format!("{name}/"), out);
                } else {
                    out.push(name);
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.pack(), "", &mut out);
        out.sort();
        out
    }

    fn holds(&self) -> usize {
        self.names()
            .iter()
            .filter(|n| n.ends_with(".holds"))
            .count()
    }

    /// Every `file` the `accessories.toml` on disk names is there: what the engine needs.
    fn toml_names_only_what_is_there(&self) {
        let Ok(text) = fs::read_to_string(self.pack().join("accessories.toml")) else {
            return;
        };
        let t: toml::Table = toml::from_str(&text).unwrap();
        for item in t["items"].as_array().unwrap() {
            let f = item["file"].as_str().unwrap();
            assert!(
                self.pack().join(f).is_file(),
                "{f} is named and gone: {:?}",
                self.names()
            );
        }
    }

    /// [`World::names`] without the holds.
    fn files(&self) -> Vec<String> {
        self.names()
            .into_iter()
            .filter(|n| !n.ends_with(".holds"))
            .collect()
    }
}

fn ledger_json(profile: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(profile.join("astra-launcher-ledger.json")).unwrap()).unwrap()
}

/// `${astra_accessories}/mc/` resolves to `<user root>/accessories/mc/`: the plan says where and
/// in which order (the models, `accessories.toml` last), planning writes nothing, the install
/// places every file there with one hold beside them, the ledger (schema 6) records them, and the
/// uninstall takes the folder away again.
#[test]
fn a_pack_goes_into_the_companions_accessories_and_comes_out_again() {
    let w = World::new();
    let pkg = armour("1.0.0");
    let plan = w.plan(&pkg).unwrap();
    let acc = plan.accessories.as_ref().expect("the plan names the pack");
    assert_eq!(acc.user_root, w.root());
    assert_eq!(acc.packs.len(), 1);
    assert_eq!(acc.packs[0].pack, "mc");
    assert_eq!(acc.packs[0].dir, w.pack());
    let order: Vec<&str> = acc.packs[0].files.iter().map(|f| f.rel.as_str()).collect();
    assert_eq!(
        order,
        ["iron_helmet.glb", "boots/iron_boot.glb", "accessories.toml"]
    );
    assert_eq!(acc.packs[0].files[0].sha256, sha(HELMET));
    assert!(!w.root().exists(), "planning writes nothing");
    assert!(plan.pack_inbox.is_none());

    let l = install(&pkg, &plan, &w.target(), ACCEPT, &Ctx::silent()).unwrap();
    assert_eq!(fs::read(w.pack().join("iron_helmet.glb")).unwrap(), HELMET);
    assert_eq!(
        fs::read(w.pack().join("boots/iron_boot.glb")).unwrap(),
        BOOT
    );
    assert_eq!(
        fs::read_to_string(w.pack().join("accessories.toml")).unwrap(),
        TOML
    );
    assert_eq!(w.holds(), 1);
    assert!(
        w.names()
            .iter()
            .filter(|n| n.starts_with('.'))
            .all(|n| n.ends_with(".holds")),
        "no temporary file left: {:?}",
        w.names()
    );
    // Never among the profile's own files.
    assert!(!l.files.iter().any(|f| f.rel.contains("accessories")));
    let record = l.accessories.as_ref().unwrap();
    assert_eq!(record.user_root, w.root());
    assert_eq!(record.packs[0].files.len(), 3);
    assert_eq!(ledger_json(&w.profile())["schema"], 6);

    let r = w.uninstall();
    let a = r.accessories.expect("the report says what it did there");
    assert_eq!(a.removed.len(), 3, "{a:?}");
    assert!(a.kept.is_empty() && a.held.is_empty() && a.skipped.is_none());
    assert_eq!(a.packs_removed, ["mc"]);
    assert!(!w.pack().exists(), "the folder goes once it is empty");
    assert!(
        w.root().join("accessories").is_dir(),
        "the engine's own folder stays"
    );
}

/// The models land before `accessories.toml`, so the engine never reads a toml naming a model not
/// there yet. Observed through the install's progress (the seam it reports through after each
/// file): until the last step of the stage, no `accessories.toml` exists.
#[test]
fn the_toml_is_written_after_every_model() {
    let w = World::new();
    let pkg = armour("1.0.0");
    let plan = w.plan(&pkg).unwrap();
    let toml = w.pack().join("accessories.toml");
    let seen = RefCell::new(Vec::new());
    let progress = |p: Progress| {
        if p.stage == "accessories" {
            seen.borrow_mut().push((p.done, p.total, toml.exists()));
        }
    };
    let never = || false;
    let ctx = Ctx {
        cancel: &never,
        progress: &progress,
    };
    install(&pkg, &plan, &w.target(), ACCEPT, &ctx).unwrap();
    assert_eq!(*seen.borrow(), [(1, 3, false), (2, 3, false), (3, 3, true)]);
}

/// What a pack may hold, refused when the package is opened with the file and the reason.
#[test]
fn a_pack_holds_its_toml_and_the_models_it_names_and_nothing_else() {
    let invalid = |reason: &str| {
        (
            codes::ACCESSORY_PACK_INVALID.to_owned(),
            Some(reason.to_owned()),
        )
    };
    let with = |extra: (&'static str, Vec<u8>)| {
        let mut f = mc(TOML);
        f.push(extra);
        f
    };
    // A stray file, in any folder of the pack; a toml anywhere but the pack's top is one.
    assert_eq!(
        refused(INTO, &with(("accessories/mc/readme.txt", b"hi".to_vec()))),
        invalid("stray-file")
    );
    assert_eq!(
        refused(
            INTO,
            &with((
                "accessories/mc/boots/accessories.toml",
                b"schema = 1".to_vec()
            ))
        ),
        invalid("stray-file")
    );
    // A model no item names.
    assert_eq!(
        refused(INTO, &with(("accessories/mc/spare.glb", HELMET.to_vec()))),
        invalid("unnamed")
    );
    // A dot-led name, which the engine would never read.
    assert_eq!(
        refused(INTO, &with(("accessories/mc/.hidden.glb", HELMET.to_vec()))),
        invalid("dot-led")
    );
    // A toml naming a file the pack does not place (here: a case variant of one it does).
    let e = open(&zip_of(
        INTO,
        "1.0.0",
        &mc(&TOML.replace("\"iron_helmet.glb\"", "\"Iron_Helmet.glb\"")),
    ))
    .unwrap_err();
    assert_eq!(e.code, codes::ACCESSORY_PACK_INVALID);
    assert_eq!(e.param("reason"), Some("file-missing"));
    assert_eq!(e.param("missing"), Some("Iron_Helmet.glb"));
    assert_eq!(e.param("file"), Some("accessories/mc/accessories.toml"));
    assert_eq!(e.param("pack"), Some("mc"));
    // A model that is not a glTF binary.
    let mut f = mc(TOML);
    f[0].1 = b"not a model at all".to_vec();
    let e = open(&zip_of(INTO, "1.0.0", &f)).unwrap_err();
    assert_eq!(
        (e.code, e.param("reason"), e.param("file")),
        (
            codes::ACCESSORY_PACK_INVALID,
            Some("not-content-typed"),
            Some("accessories/mc/iron_helmet.glb")
        )
    );
    // A model larger than the engine loads (16 MiB).
    let mut f = mc(TOML);
    let mut big = HELMET.to_vec();
    big.resize(16 * 1024 * 1024 + 1, 0);
    f[0].1 = big;
    assert_eq!(refused(INTO, &f), invalid("too-large"));
    // A toml larger than the engine reads (256 KiB).
    let padded = format!("{TOML}#{}\n", "x".repeat(256 * 1024));
    assert_eq!(refused(INTO, &mc(&padded)), invalid("too-large"));
    // No toml, a toml that is not TOML, no schema, an item whose file leaves the pack.
    assert_eq!(
        refused(INTO, &mc(TOML)[..2]),
        invalid("no-accessories-toml")
    );
    assert_eq!(
        refused(INTO, &mc("schema = = 1")),
        invalid("toml-unreadable")
    );
    assert_eq!(
        refused(INTO, &mc(&TOML.replace("schema = 1", ""))),
        invalid("schema")
    );
    assert_eq!(
        refused(
            INTO,
            &mc(&TOML.replace("\"iron_helmet.glb\"", "\"../iron_helmet.glb\""))
        ),
        invalid("item-file")
    );
    // A model the destination renames into one: the release's own entry must be the model.
    let rules = "\n[[files]]\nfrom = \"data/helmet.bin\"\nto = \"${astra_accessories}/mc/iron_helmet.glb\"\n[[files]]\nfrom = \"accessories/mc/accessories.toml\"\nto = \"${astra_accessories}/mc/\"\n";
    let files = vec![
        ("data/helmet.bin", HELMET.to_vec()),
        (
            "accessories/mc/accessories.toml",
            HELMET_ONLY.as_bytes().to_vec(),
        ),
    ];
    assert_eq!(refused(rules, &files), invalid("not-content-typed"));
    // The same files, each from its own entry: a pack in two rules is one pack.
    let rules = "\n[[files]]\nfrom = \"accessories/mc/iron_helmet.glb\"\nto = \"${astra_accessories}/mc/iron_helmet.glb\"\n[[files]]\nfrom = \"accessories/mc/accessories.toml\"\nto = \"${astra_accessories}/mc/\"\n";
    let files = vec![
        ("accessories/mc/iron_helmet.glb", HELMET.to_vec()),
        (
            "accessories/mc/accessories.toml",
            HELMET_ONLY.as_bytes().to_vec(),
        ),
    ];
    let pkg = open(&zip_of(rules, "1.0.0", &files)).unwrap();
    assert_eq!(pkg.summary().accessories[0].files.len(), 2);
}

/// The destination itself, judged when the manifest is parsed: a pack folder with an id the
/// engine reads, below the jail; and the placeholder is a destination only.
#[test]
fn the_destination_names_a_pack_folder_inside_the_jail() {
    let files = mc(TOML);
    let cases: &[(&str, &str, Option<&str>)] = &[
        ("${astra_accessories}/../mc/", codes::PATH_ESCAPES, None),
        (
            "${astra_accessories}/mc/../../x/",
            codes::PATH_ESCAPES,
            None,
        ),
        ("${astra_accessories}mc/", codes::PATH_ESCAPES, None),
        (
            "${astra_accessories}/",
            codes::ACCESSORY_PACK_INVALID,
            Some("no-pack"),
        ),
        (
            "${astra_accessories}/MC/",
            codes::ACCESSORY_PACK_INVALID,
            Some("pack-id"),
        ),
        (
            "${astra_accessories}/.mc/",
            codes::ACCESSORY_PACK_INVALID,
            Some("pack-id"),
        ),
        (
            "${astra_accessories}/mc/.sub/",
            codes::ACCESSORY_PACK_INVALID,
            Some("dot-led"),
        ),
    ];
    for (to, code, reason) in cases {
        let rules = format!("\n[[files]]\nfrom = \"accessories/mc/**\"\nto = \"{to}\"\n");
        let e = open(&zip_of(&rules, "1.0.0", &files)).unwrap_err();
        assert_eq!((e.code, e.param("reason")), (*code, *reason), "{to}: {e}");
    }
    // As a caller's variable it is no one's.
    let m = runner_manifest("").replacen("\"--doorstop-enabled\"", "\"${astra_accessories}\"", 1);
    let e = astra_game_launcher::Manifest::parse(&m).unwrap_err();
    assert_eq!(
        (e.code, e.param("name")),
        (codes::UNKNOWN_PLACEHOLDER, Some("astra_accessories"))
    );
    // A link in the release never gets this far.
    let z = zip(&[
        E::File("astra-gi.toml", runner_manifest(INTO).as_bytes()),
        E::Symlink("accessories/mc/iron_helmet.glb", "/etc/passwd"),
    ]);
    assert_eq!(open(&z).unwrap_err().code, codes::ZIP_UNSAFE_ENTRY);
}

/// Without a user root the plan is refused with the packs named, never a guessed folder; a root
/// that is a file is refused, and so is one overlapping the game.
#[test]
fn without_a_root_the_plan_is_refused() {
    let w = World::new();
    let pkg = armour("1.0.0");
    let e = w.plan_into(&pkg, None).unwrap_err();
    assert_eq!(
        (e.code, e.param("reason"), e.param("packs")),
        (
            codes::ACCESSORIES_UNAVAILABLE,
            Some("no-user-root"),
            Some("mc")
        )
    );
    let e = plan_install(&pkg, &w.target(), &w.profile()).unwrap_err();
    assert_eq!(e.code, codes::ACCESSORIES_UNAVAILABLE);
    let file = w.companion.join("a-file");
    fs::write(&file, b"x").unwrap();
    let e = w.plan_into(&pkg, Some(&file)).unwrap_err();
    assert_eq!(
        (e.code, e.param("reason")),
        (codes::ACCESSORIES_UNAVAILABLE, Some("not-a-directory"))
    );
    let e = w.plan_into(&pkg, Some(&w.game.join("pack"))).unwrap_err();
    assert_eq!(
        (e.code, e.param("reason")),
        (codes::PATH_ESCAPES, Some("accessories-overlap-game"))
    );
}

/// A pack folder that exists and holds no hold of this integration — the person's own, a Studio
/// import, another integration's — is never written into; a link where the folder is, never
/// followed.
#[test]
fn a_folder_that_is_not_ours_is_taken() {
    let w = World::new();
    let pkg = armour("1.0.0");
    write(&w.pack().join("my_hat.glb"), HELMET);
    let e = w.plan(&pkg).unwrap_err();
    assert_eq!(
        (e.code, e.param("pack")),
        (codes::ACCESSORY_PACK_TAKEN, Some("mc"))
    );
    // Even empty.
    fs::remove_file(w.pack().join("my_hat.glb")).unwrap();
    assert_eq!(w.plan(&pkg).unwrap_err().code, codes::ACCESSORY_PACK_TAKEN);
    // Another integration's hold.
    write(
        &w.pack().join(".astra-launcher-0123456789abcdef.holds"),
        br#"{"schema":1,"integration":"someone.else","profile":"/elsewhere"}"#,
    );
    assert_eq!(w.plan(&pkg).unwrap_err().code, codes::ACCESSORY_PACK_TAKEN);
    // A hold of this integration (another profile's, even one gone) makes it ours.
    write(
        &w.pack().join(".astra-launcher-0123456789abcdef.holds"),
        br#"{"schema":1,"integration":"test.unity","profile":"/elsewhere"}"#,
    );
    w.plan(&pkg).unwrap();

    #[cfg(unix)]
    {
        let w = World::new();
        let elsewhere = Tmp::new("elsewhere");
        fs::create_dir_all(w.root().join("accessories")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), w.pack()).unwrap();
        assert_eq!(w.plan(&pkg).unwrap_err().code, codes::PATH_ESCAPES);
        assert!(fs::read_dir(elsewhere.path()).unwrap().next().is_none());
    }
}

/// Two integrations planned for one pack id before either installs: the first install takes the
/// folder, the second is refused and writes nothing there.
#[test]
fn of_two_integrations_planned_for_one_pack_the_first_install_wins() {
    let a = World::new();
    let b = World::beside();
    let ours = armour("1.0.0");
    let theirs = foreign_armour();
    let plan_a = a.plan(&ours).unwrap();
    let plan_b = b.plan_into(&theirs, Some(&a.root())).unwrap();
    install(&ours, &plan_a, &a.target(), ACCEPT, &Ctx::silent()).unwrap();
    let before = a.names();
    let e = install(&theirs, &plan_b, &b.target(), ACCEPT, &Ctx::silent()).unwrap_err();
    assert_eq!(
        (e.code, e.param("pack")),
        (codes::ACCESSORY_PACK_TAKEN, Some("mc"))
    );
    assert_eq!(a.names(), before);
    assert!(!b.profile().join("astra-launcher-ledger.json").exists());
}

/// `<user root>/accessories` itself a link (a folder moved to another drive): never written
/// through, and refused with a reason of its own, so the person is told what to change.
#[cfg(unix)]
#[test]
fn an_accessories_folder_that_is_a_link_is_refused_in_words_of_its_own() {
    let w = World::new();
    let elsewhere = Tmp::new("moved-accessories");
    fs::create_dir_all(w.root()).unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), w.root().join("accessories")).unwrap();
    let e = w.plan(&armour("1.0.0")).unwrap_err();
    assert_eq!(
        (e.code, e.param("reason")),
        (codes::PATH_ESCAPES, Some("accessories-folder-is-a-link"))
    );
    assert!(e.param("detail").is_some());
    assert!(fs::read_dir(elsewhere.path()).unwrap().next().is_none());
}

/// A runner installed into two games places into ONE pack folder: uninstalling it from one game
/// leaves the pack the other still wears (its hold names it); the last uninstall removes it.
#[test]
fn a_pack_another_install_holds_stays() {
    let a = World::new();
    let b = World::beside();
    let pkg = armour("1.0.0");
    a.install(&pkg);
    b.install_into(&pkg, &a.root());
    assert_eq!(a.holds(), 2);

    let r = a.uninstall().accessories.unwrap();
    assert_eq!(r.held, ["mc"]);
    assert!(r.removed.is_empty() && r.packs_removed.is_empty(), "{r:?}");
    assert_eq!(a.holds(), 1);
    assert_eq!(
        a.files(),
        ["accessories.toml", "boots/iron_boot.glb", "iron_helmet.glb"]
    );

    let r = uninstall(&b.profile(), &b.target())
        .unwrap()
        .accessories
        .unwrap();
    assert_eq!(r.removed.len(), 3);
    assert_eq!(r.packs_removed, ["mc"]);
    assert!(!a.pack().exists());

    // A hold of a profile deleted by hand holds nothing, and goes with the folder.
    a.install(&pkg);
    b.install_into(&pkg, &a.root());
    fs::remove_dir_all(b.profile()).unwrap();
    let r = a.uninstall().accessories.unwrap();
    assert_eq!(r.packs_removed, ["mc"], "{r:?}");
    assert!(!a.pack().exists());
}

/// A file the person changed since is left where it is and reported; the rest goes, and the
/// folder stays as long as it holds something — still this integration's, so a reinstall takes it
/// back (and its last uninstall then removes it), while another integration's install cannot.
#[test]
fn an_edited_file_stays_and_the_folder_stays_ours() {
    let w = World::new();
    w.install(&armour("1.0.0"));
    fs::write(w.pack().join("iron_helmet.glb"), b"glTF my own helmet").unwrap();
    let r = w.uninstall().accessories.unwrap();
    assert_eq!(r.kept, ["mc/iron_helmet.glb"]);
    assert_eq!(r.removed.len(), 2, "{r:?}");
    assert!(r.packs_removed.is_empty());
    assert_eq!(w.files(), ["iron_helmet.glb"], "no empty subfolder");
    assert_eq!(w.holds(), 1, "the hold that keeps it ours");

    assert_eq!(
        w.plan(&foreign_armour()).unwrap_err().code,
        codes::ACCESSORY_PACK_TAKEN
    );
    w.install(&armour("1.0.0"));
    assert_eq!(fs::read(w.pack().join("iron_helmet.glb")).unwrap(), HELMET);
    let r = w.uninstall().accessories.unwrap();
    assert_eq!(r.packs_removed, ["mc"], "{r:?}");
    assert!(!w.pack().exists());
}

/// A file the person's system drops into the folder (macOS's `.DS_Store`) keeps it too, ours.
#[test]
fn a_dropped_file_never_strands_the_folder() {
    let w = World::new();
    w.install(&armour("1.0.0"));
    fs::write(w.pack().join(".DS_Store"), b"\0\0\0\x01Bud1").unwrap();
    let r = w.uninstall().accessories.unwrap();
    assert_eq!(r.removed.len(), 3, "{r:?}");
    assert!(r.kept.is_empty() && r.packs_removed.is_empty(), "{r:?}");
    assert!(w.pack().join(".DS_Store").exists());
    assert_eq!(
        w.plan(&foreign_armour()).unwrap_err().code,
        codes::ACCESSORY_PACK_TAKEN
    );
    w.install(&armour("1.0.0"));
    assert_eq!(
        w.holds(),
        1,
        "the left hold goes when the folder is ours again"
    );
}

/// An update replaces the integration's own files: a model it no longer ships goes (and its
/// emptied folder), the ones it ships again are rewritten, one hold stays; an update that ships no
/// pack takes the folder away.
#[test]
fn an_update_replaces_its_own_pack() {
    let w = World::new();
    w.install(&armour("1.0.0"));
    let helmet2: &[u8] = b"glTF\x02\x00\x00\x00 a steel helmet";
    let v2 = vec![
        ("accessories/mc/iron_helmet.glb", helmet2.to_vec()),
        (
            "accessories/mc/accessories.toml",
            HELMET_ONLY.as_bytes().to_vec(),
        ),
    ];
    // At every step of the update, and after it, the toml on disk names only models there.
    let pkg = open(&zip_of(INTO, "1.1.0", &v2)).unwrap();
    let plan = w.plan(&pkg).unwrap();
    let steps = Cell::new(0);
    let progress = |p: Progress| {
        if p.stage == "accessories" {
            steps.set(steps.get() + 1);
            w.toml_names_only_what_is_there();
        }
    };
    let never = || false;
    let ctx = Ctx {
        cancel: &never,
        progress: &progress,
    };
    let l = install(&pkg, &plan, &w.target(), ACCEPT, &ctx).unwrap();
    assert_eq!(steps.get(), 2);
    w.toml_names_only_what_is_there();
    assert_eq!(l.integration.version, "1.1.0");
    assert_eq!(w.files(), ["accessories.toml", "iron_helmet.glb"]);
    assert_eq!(fs::read(w.pack().join("iron_helmet.glb")).unwrap(), helmet2);
    assert_eq!(
        fs::read_to_string(w.pack().join("accessories.toml")).unwrap(),
        HELMET_ONLY
    );
    assert_eq!(w.holds(), 1);

    let l = w.install(&open(&with_files("", "1.2.0", &[])).unwrap());
    assert!(l.accessories.is_none());
    assert!(!w.pack().exists());
}

/// An update cut off while it writes the pack rolls back to nothing: neither its files nor the
/// replaced install's are left, and no hold.
#[test]
fn an_update_cut_off_leaves_no_pack_behind() {
    let w = World::new();
    w.install(&armour("1.0.0"));
    let pkg = open(&zip_of(
        INTO,
        "1.1.0",
        &mc(&format!("{TOML}# the next version\n")),
    ))
    .unwrap();
    let plan = w.plan(&pkg).unwrap();
    let written = Cell::new(0);
    let progress = |p: Progress| {
        if p.stage == "accessories" {
            written.set(p.done);
        }
    };
    let cancel = || written.get() >= 1;
    let ctx = Ctx {
        cancel: &cancel,
        progress: &progress,
    };
    let e = install(&pkg, &plan, &w.target(), ACCEPT, &ctx).unwrap_err();
    assert_eq!(e.code, codes::CANCELLED);
    assert!(!w.pack().exists(), "{:?}", w.names());
    assert!(!w.profile().join("astra-launcher-ledger.json").exists());
}

/// A package with no `${astra_accessories}` plans, installs and uninstalls exactly as before:
/// with a root or without, no `accessories` key anywhere, and the ledger stays the lowest schema.
#[test]
fn a_package_without_a_pack_is_planned_as_before() {
    let w = World::new();
    let pkg = runner();
    let with_root = serde_json::to_string(&w.plan(&pkg).unwrap()).unwrap();
    let without = serde_json::to_string(&w.plan_into(&pkg, None).unwrap()).unwrap();
    assert_eq!(with_root, without);
    assert!(!with_root.contains("accessories"), "{with_root}");
    assert!(
        !serde_json::to_string(&pkg.summary())
            .unwrap()
            .contains("accessories")
    );
    w.install(&pkg);
    let v = ledger_json(&w.profile());
    assert_eq!(v["schema"], 1);
    assert!(v.get("accessories").is_none());
    let r = serde_json::to_value(w.uninstall()).unwrap();
    assert!(r.get("accessories").is_none(), "{r}");
}

/// Launcher 0.3.1 (Astra 0.2.7) and 0.4.1 refuse the placeholder as they parse the manifest, and
/// the ledger of an install that placed a pack is schema 6, which both refuse as too new — never
/// an uninstall that would leave the pack on her, its folder held by nobody.
#[test]
fn launchers_before_it_refuse_the_manifest_and_the_ledger() {
    let z = zip_of(INTO, "1.0.0", &mc(TOML));
    let e = launcher_031::GiPackage::open(&z, &sha(&z)).unwrap_err();
    assert_eq!(
        (e.code, e.param("name")),
        (
            launcher_031::codes::UNKNOWN_PLACEHOLDER,
            Some("astra_accessories")
        )
    );
    let e = launcher_legacy::GiPackage::open(&z, &sha(&z)).unwrap_err();
    assert_eq!(e.code, launcher_legacy::codes::UNKNOWN_PLACEHOLDER);

    let w = World::new();
    w.install(&armour("1.0.0"));
    const { assert!(astra_game_launcher::LEDGER_SCHEMA >= 6) };
    let e = launcher_031::installed(&w.profile()).unwrap_err();
    assert_eq!(
        (e.code, e.param("schema")),
        (launcher_031::codes::SCHEMA_TOO_NEW, Some("6"))
    );
    let e = launcher_legacy::installed(&w.profile()).unwrap_err();
    assert_eq!(
        (e.code, e.param("schema")),
        (launcher_legacy::codes::SCHEMA_TOO_NEW, Some("6"))
    );
}

/// The command line: `plan --user-pack-root <dir>` names the root; without it the plan is refused
/// with the accessories' own code.
#[test]
fn the_cli_takes_the_root_as_a_flag() {
    let w = World::new();
    let z = zip_of(INTO, "1.0.0", &mc(TOML));
    let zip_path = w.companion.join("astra-gi.zip");
    fs::write(&zip_path, &z).unwrap();
    let run = |extra: &[&std::ffi::OsStr]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_astra-game-launcher"))
            .arg("plan")
            .arg(&zip_path)
            .arg("--sha256")
            .arg(sha(&z))
            .arg("--exe")
            .arg(format!("{GAME}.exe"))
            .args(["--platform", "windows", "--json"])
            .arg("--game")
            .arg(w.game.path())
            .arg("--profile")
            .arg(w.profile())
            .args(extra)
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        (out.status.success(), v)
    };
    let (ok, v) = run(&["--user-pack-root".as_ref(), w.root().as_os_str()]);
    assert!(ok, "{v}");
    assert_eq!(
        v["accessories"]["packs"][0]["dir"],
        w.pack().to_str().unwrap()
    );
    assert_eq!(
        v["accessories"]["packs"][0]["files"][2]["rel"],
        "accessories.toml"
    );
    let (ok, v) = run(&[]);
    assert!(!ok);
    assert_eq!(v["code"], codes::ACCESSORIES_UNAVAILABLE, "{v}");
}
