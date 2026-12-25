// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which program Steam launches for an app and which store categories Steam lists for it, read
//! from Steam's own `appcache/appinfo.vdf`, and where Steam lives on this machine.
//!
//! **The one Steam category table (K16)** is here: [`VAC_CATEGORY`] and [`ONLINE_CATEGORIES`].
//! Nothing else in the launcher (nor, on the daemon's side, in Astra) spells a category: the
//! daemon's online-game offer rule asks [`online_game`].
//!
//! Steam's own anti-cheat disclosure (the store's "kernel-level anti-cheat" section, 2024) is NOT
//! in `appinfo.vdf`: it is the store web API's (`IStoreBrowseService/GetItems`,
//! `extra_details.anticheat`), and a real file lacks it for a game that discloses one, so the
//! launcher cannot read it offline (docs/ENGINE-DESCRIPTORS-DEBT.md row 25).
//!
//! The file is binary, large (100+ MB on a big account) and written by someone else, so it is
//! read as untrusted: buffered, skipping every other app by its size field, every length and
//! the nesting depth bounded, and any corruption answered with `None`, never a panic.
//!
//! The format, little-endian, for v28 (`0x07564428`) and v29 (`0x07564429`):
//!
//! ```text
//! header   u32 magic, u32 universe, [v29: i64 offset of the string table]
//! apps     until an appid of 0:
//!          u32 appid, u32 size (of everything after this field),
//!          u32 info_state, u32 last_updated, u64 pics_token, [20] sha1,
//!          u32 change_number, [20] sha1 of the binary data,
//!          binary KeyValues (size - 60 bytes)
//! strings  v29 only: u32 count, then count NUL-terminated strings
//! ```
//!
//! Binary KeyValues: a type byte, a key, a value. The key is a NUL-terminated string in v28 and
//! a u32 index into the string table in v29. Types: `0x00` nested (closed by `0x08`), `0x01`
//! string, `0x02` int32, `0x03` float32, `0x04` pointer, `0x05` UTF-16 string, `0x06` colour,
//! `0x07` uint64, `0x0A` int64; `0x08` (and `0x0B`) end the current object.
//!
//! **v42 (`0x0756442A`, the Steam client of November 2026) is 256 files**, `appcache/appinfo/
//! appinfo_00.vdf` … `appinfo_ff.vdf`: Steam reads an `appinfo.vdf` it still finds, writes the
//! shards and deletes it. Every function here takes the path of `appinfo.vdf` and reads the shards
//! beside it; the single file answers only where there are none ([`appinfo_in`] says whether a
//! Steam install has either). An app is in the shard its id hashes to ([`shard_of`]). Steam writes
//! them while it runs, so every checksum is compared: a damaged or half-written shard, or an app
//! whose digest does not match, is NOT KNOWN, never an answer. The layout is
//! SteamDatabase/SteamAppInfo's, checked against a real client's 256 files (2026-12-22):
//!
//! ```text
//! header   u32 magic, u32 universe, u32 shard, u32 shard count, u32 apps, u32 index bytes,
//!          u32 strings, u32 string table bytes, u32 data bytes, u32 crc32 of the index and the
//!          strings, u32 crc32 of the header before it
//! index    per app: u32 appid, u32 offset in the data, u32 size there, u32 bytes that follow,
//!          then those bytes (change number, dates, a digest of Steam's own fields: not read)
//! strings  NUL-terminated, no count before them
//! data     per app: [20] sha1 of the binary data, binary KeyValues as v29's (size - 20 bytes)
//! ```

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use sha2::Digest;

const MAGIC_V28: u32 = 0x0756_4428;
const MAGIC_V29: u32 = 0x0756_4429;
const MAGIC_V42: u32 = 0x0756_442A;
/// v42's files, and the bytes of a shard's header.
const SHARDS: u32 = 256;
const SHARD_HEADER: usize = 11 * 4;
/// One shard's index. A real one is under 10 KB.
const MAX_INDEX_BYTES: u32 = 16 << 20;

/// Bytes between an app's size field and its KeyValues.
const APP_HEADER: u32 = 4 + 4 + 8 + 20 + 4 + 20;
/// The digest before an app's KeyValues in a v42 shard, counted in the app's size there.
const SHA1_BYTES: u32 = 20;
/// One app's KeyValues. The largest real ones are a few hundred KB.
const MAX_APP_BYTES: u32 = 16 << 20;
/// The v29 string table, all of it. A real one holds a few thousand keys.
const MAX_TABLE_BYTES: u64 = 64 << 20;
const MAX_TABLE_STRINGS: u32 = 1 << 20;
/// The only part of an app that is kept; the rest is walked over without being stored, so a
/// large or hostile app costs no memory beyond its bytes.
const LAUNCH_PATH: &[&str] = &["appinfo", "config", "launch"];
/// Where Steam lists an app's store categories: one key `category_<id>` per category, valued
/// non-zero (`category_8` is "Valve Anti-Cheat enabled").
const CATEGORY_PATH: &[&str] = &["appinfo", "common", "category"];
/// A category's key below [`CATEGORY_PATH`], before its id.
const CATEGORY_KEY: &str = "category_";
/// What Steam calls an app: `Game`, `Demo`, `Application`, `Tool`, `Config`, `Music`, …
const TYPE_PATH: &[&str] = &["appinfo", "common", "type"];
/// An app's store genres: numbered keys, each valued with a genre's id.
const GENRE_PATH: &[&str] = &["appinfo", "common", "genres"];
/// The subtrees of an app that are kept; everything else is walked over.
const KEPT: &[&[&str]] = &[LAUNCH_PATH, CATEGORY_PATH, TYPE_PATH, GENRE_PATH];
/// The types ([`TYPE_PATH`]) a person plays.
const PLAYED_TYPES: &[&str] = &["game", "demo", "beta"];
/// The store genres of SOFTWARE: Animation & Modeling, Audio Production, Design & Illustration,
/// Photo Editing, Utilities, Video Production, Web Publishing, Game Development. Not Education
/// (54) nor Software Training (56): a teaching game carries them.
const SOFTWARE_GENRES: &[u32] = &[51, 52, 53, 55, 57, 58, 59, 60];
/// Genres that say how an app is sold, not what it is: Free To Play, Early Access.
const SALE_GENRES: &[u32] = &[37, 70];
/// Steam's store category "Valve Anti-Cheat enabled": the launcher's VAC refusal
/// ([`valve_anti_cheat`]). Its store name, from Steam's store API
/// (`store.steampowered.com/api/appdetails?appids=320`, Half-Life 2: Deathmatch, 2026-10-31):
/// `{"id":8,"description":"Valve Anti-Cheat enabled"}`.
pub const VAC_CATEGORY: u32 = 8;
/// The store categories that make an app an ONLINE game (marketplace plan A§4.5 "Online games
/// (H6)", merged plan §2.4), each with the code [`online_game`] answers. Never a refusal of the
/// launcher's: the daemon's offer rule (no engine-wide foundation for an online game without a
/// moderator's `games[]` row). Each id as Steam's store API names it
/// (`store.steampowered.com/api/appdetails`, 2026-10-31), and as a real `appinfo.vdf` (this
/// desk's, 683 apps) carries it under `common/category`:
/// - 36 `{"id":36,"description":"Online PvP"}` — PUBG: BATTLEGROUNDS (578080), Rust (252490);
/// - 49 `{"id":49,"description":"PvP"}` — the same two;
/// - 20 `{"id":20,"description":"MMO"}` — The Elder Scrolls Online (306130) and Rust (252490)
///   in the store API; Rust, DayZ (221100) and World of Tanks (1407200) in the real file.
pub const ONLINE_CATEGORIES: &[(u32, &str)] = &[(36, "online-pvp"), (49, "pvp"), (20, "mmo")];
/// Nesting of KeyValues objects. Real apps nest about 8 deep.
const MAX_DEPTH: usize = 64;

const T_OBJECT: u8 = 0x00;
const T_STRING: u8 = 0x01;
const T_INT32: u8 = 0x02;
const T_FLOAT32: u8 = 0x03;
const T_POINTER: u8 = 0x04;
const T_WSTRING: u8 = 0x05;
const T_COLOR: u8 = 0x06;
const T_UINT64: u8 = 0x07;
const T_END: u8 = 0x08;
const T_INT64: u8 = 0x0A;
const T_END_ALT: u8 = 0x0B;

/// The program Steam launches for `appid` on `os` (`"windows"` or `"linux"`; on Linux a game run
/// under Proton is `"windows"`), relative to the game's folder, with `/` separators.
///
/// Of the launch entries whose `config/oslist` names `os` (or is empty), in Steam's order, the
/// first whose `type` is `default` (or absent). Real apps need two fallbacks, taken only when no
/// such entry exists: a launch option of type `option<N>` or `none` (PEAK offers only
/// `option1`–`option3` on Windows; Red Dead Redemption 2's one entry is `none`), and then an
/// entry tied to a beta branch (`config/BetaKey`), which the default branch does not run. An
/// entry whose executable is a URL (`steam://…`) is not a program and never counts.
///
/// `None` when the file is missing, unreadable or corrupt, the app is absent, or no entry fits.
/// The answer is a hint, never trusted: [`crate::detect_with`] checks it against the folder.
pub fn launch_executable(appinfo_path: &Path, appid: u32, os: &str) -> Option<String> {
    launch_executables(appinfo_path, &[appid], os).remove(&appid)
}

/// [`launch_executable`] for many apps in ONE pass over the file, which is 100+ MB on a machine
/// with a large library: a frontend listing a whole library asks once, not once per game. An app
/// with no fitting entry is simply absent from the map; a missing or corrupt file gives an empty
/// map.
pub fn launch_executables(
    appinfo_path: &Path,
    appids: &[u32],
    os: &str,
) -> std::collections::BTreeMap<u32, String> {
    let wanted: std::collections::BTreeSet<u32> = appids.iter().copied().collect();
    read_apps(appinfo_path, &wanted)
        .into_iter()
        .filter_map(|(id, app)| pick(&app, os).map(|exe| (id, exe)))
        .collect()
}

/// EVERY program Steam may start for `appid` on `os` when a person on `branches` plays it: the
/// executable of each launch entry of a game's kind (`type` `default`, absent, `none` or
/// `option<N>`) whose `config/oslist` names `os` or is empty, relative to the game's folder with
/// `/` separators, in the file's order, each once. A URL (`steam://…`) is no program. Steam
/// rewrites these from its servers when the app changes, before an update's files are
/// downloaded, so they can name a program the folder does not hold yet: what the anti-cheat gate
/// planning and Play share reads them for.
///
/// An entry tied to beta branches (`config/BetaKey`, a list separated by commas or spaces: this
/// desk's real file has `"dev_test, test_pts"` and Apex Legends' `"r5dev non_rebase_build
/// r5-260 …"`) counts only for a person on one of them ([`on_branch`]):
/// `branches` are the ones the app is on ([`crate::steam_app_branches`]), so a public test
/// branch that moved to an anti-cheat's bootstrapper refuses no one on the default branch.
/// `None` for `branches` is not known (no manifest was found): every beta entry counts then.
///
/// `None` when the file is missing, unreadable or corrupt, or the app is absent or has no
/// `config/launch`: NOT KNOWN. `Some` of an empty list is an app none of whose entries fits.
pub fn launch_programs(
    appinfo_path: &Path,
    appid: u32,
    os: &str,
    branches: Option<&[String]>,
) -> Option<Vec<String>> {
    let wanted = std::collections::BTreeSet::from([appid]);
    let app = read_apps(appinfo_path, &wanted).remove(&appid)?;
    let launch = LAUNCH_PATH
        .iter()
        .try_fold(&app, |kv, key| kv.get(key))?
        .object()?;
    let mut out: Vec<String> = Vec::new();
    for (_, e) in launch {
        let Some(entry) = game_entry(e, os) else {
            continue;
        };
        if let Some(on) = branches
            && !on_branch(&entry.betas, on)
        {
            continue;
        }
        if !out.iter().any(|o| o.eq_ignore_ascii_case(&entry.exe)) {
            out.push(entry.exe);
        }
    }
    Some(out)
}

/// A launch entry that starts the game on `os`.
struct GameEntry {
    /// `0` for `type` `default` (or absent), `1` for `none` or `option<N>`.
    kind_tier: u8,
    /// The beta branches it is tied to (`config/BetaKey`, split at its commas and white space,
    /// the empty ones dropped); none for an entry every branch runs.
    betas: Vec<String>,
    exe: String,
}

/// Whether a launch entry tied to `betas` (its `config/BetaKey`) is one a person on `branches`
/// ([`crate::steam_app_branches`]) may start: an entry tied to none always is; otherwise one of
/// `betas` names one of `branches`, ignoring ASCII case, the default branch being spelled
/// `public` or `default` alike (this desk's real file ties Schedule I's own program to
/// `default`). A key spelled `-<branch>` (The Backrooms Deluxe 2's `-staging`) may mean "every
/// branch but that one", so such an entry counts for every branch: the anti-cheat gate errs
/// towards refusing.
pub(crate) fn on_branch(betas: &[String], branches: &[String]) -> bool {
    let default = |b: &str| {
        b.eq_ignore_ascii_case(crate::game::STEAM_DEFAULT_BRANCH)
            || b.eq_ignore_ascii_case("default")
    };
    betas.is_empty()
        || betas.iter().any(|b| {
            b.starts_with('-')
                || branches
                    .iter()
                    .any(|on| b.eq_ignore_ascii_case(on) || (default(b) && default(on)))
        })
}

/// One launch entry when it starts the game on `os`: a game's kind (never `server`, `editor`,
/// `manual`, `vr`, `tool`, `config`, …), its `config/oslist` naming `os` or empty, and an
/// executable that is not a URL. [`launch_executable`] picks among these, [`launch_programs`]
/// lists them all.
fn game_entry(e: &Kv, os: &str) -> Option<GameEntry> {
    let kind = e
        .get("type")
        .and_then(Kv::string)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let kind_tier: u8 = if kind.is_empty() || kind == "default" {
        0
    } else if kind == "none" || kind.starts_with("option") {
        1
    } else {
        return None;
    };
    let config = e.get("config");
    let field = |name: &str| {
        config
            .and_then(|c| c.get(name))
            .and_then(Kv::string)
            .unwrap_or("")
            .trim()
    };
    let oslist = field("oslist");
    if !(oslist.is_empty() || oslist.split(',').any(|o| o.trim().eq_ignore_ascii_case(os))) {
        return None;
    }
    let exe = e
        .get("executable")
        .and_then(Kv::string)
        .filter(|x| !x.contains("://"))
        .and_then(normalise)?;
    Some(GameEntry {
        kind_tier,
        betas: field("BetaKey")
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|b| !b.is_empty())
            .map(str::to_owned)
            .collect(),
        exe,
    })
}

/// Whether Steam marks `appid` as protected by Valve Anti-Cheat: its `appinfo/common/category`
/// lists [`VAC_CATEGORY`] ("Valve Anti-Cheat enabled") with a value other than `0`.
///
/// `None` means NOT KNOWN, never "no": the file is missing, unreadable or corrupt, the app is not
/// in it, or its entry has no `common/category` object (Steam keeps sparse entries for apps it
/// has not fetched). `Some(false)` is an app whose categories Steam has, none of them VAC.
pub fn valve_anti_cheat(appinfo_path: &Path, appid: u32) -> Option<bool> {
    valve_anti_cheat_of(appinfo_path, &[appid]).remove(&appid)
}

/// [`valve_anti_cheat`] for many apps in ONE pass over the file, for a frontend listing a whole
/// library. An app whose flag is not known is absent from the map; a missing or corrupt file
/// gives an empty map.
pub fn valve_anti_cheat_of(
    appinfo_path: &Path,
    appids: &[u32],
) -> std::collections::BTreeMap<u32, bool> {
    let wanted: std::collections::BTreeSet<u32> = appids.iter().copied().collect();
    let flags = |apps: std::collections::BTreeMap<u32, Kv>| {
        apps.into_iter()
            .filter_map(|(id, app)| vac_of(&app).map(|v| (id, v)))
    };
    let mut out: std::collections::BTreeMap<u32, bool> =
        flags(read_apps(appinfo_path, &wanted)).collect();
    // Both catalogues there: a client from before the shards ran again and its file may be the
    // newer one. It may refuse, never clear.
    if has_shards(appinfo_path) {
        out.extend(flags(read_single(appinfo_path, &wanted)).filter(|(_, vac)| *vac));
    }
    out
}

/// The store categories Steam lists for `appid` (`appinfo/common/category`'s `category_<id>`
/// keys valued other than `0`), ascending, each once. Read under the same bounds as
/// [`valve_anti_cheat`], and `None` exactly when it is: NOT KNOWN (no file, no app, a sparse entry
/// with no `common/category` object). `Some` of an empty list is an app Steam lists no category
/// for. A key spelled otherwise than `category_<id>` (`category_08`, `category_x`) is no
/// category, and of two keys for one id the first counts, as for VAC.
pub fn store_categories(appinfo_path: &Path, appid: u32) -> Option<Vec<u32>> {
    store_categories_of(appinfo_path, &[appid]).remove(&appid)
}

/// [`store_categories`] for many apps in ONE pass over the file. An app whose categories are not
/// known is absent from the map; a missing or corrupt file gives an empty map.
pub fn store_categories_of(
    appinfo_path: &Path,
    appids: &[u32],
) -> std::collections::BTreeMap<u32, Vec<u32>> {
    let wanted: std::collections::BTreeSet<u32> = appids.iter().copied().collect();
    read_apps(appinfo_path, &wanted)
        .into_iter()
        .filter_map(|(id, app)| categories_of(&app).map(|c| (id, c)))
        .collect()
}

/// Which of [`ONLINE_CATEGORIES`] `appid` is listed in: their codes (`online-pvp`, `pvp`,
/// `mmo`), in that table's order. `Some` of an empty list is KNOWN and none applies; `None` is not
/// known ([`store_categories`]), never "not online".
pub fn online_game(appinfo_path: &Path, appid: u32) -> Option<Vec<&'static str>> {
    store_categories(appinfo_path, appid).map(|c| online_codes(&c))
}

/// The codes of the [`ONLINE_CATEGORIES`] among `categories` (as [`store_categories`] gives
/// them), in that table's order: what [`online_game`] answers, for categories already read.
pub fn online_codes(categories: &[u32]) -> Vec<&'static str> {
    ONLINE_CATEGORIES
        .iter()
        .filter(|(id, _)| categories.contains(id))
        .map(|(_, code)| *code)
        .collect()
}

/// Which of `appids` Steam says are games (`true`) or something else (`false`), in one pass. An
/// app is no game when its type is not a played one (Blender and Wallpaper Engine are
/// `Application`, a soundtrack is `Music`), or when it is sold as a game while every genre it has
/// is software's (Desktop Mate: Animation & Modeling, Utilities). An app Steam has no type for is
/// absent: NOT KNOWN, never "no game".
pub fn games_of(appinfo_path: &Path, appids: &[u32]) -> std::collections::BTreeMap<u32, bool> {
    let wanted: std::collections::BTreeSet<u32> = appids.iter().copied().collect();
    read_apps(appinfo_path, &wanted)
        .into_iter()
        .filter_map(|(id, app)| is_game(&app).map(|game| (id, game)))
        .collect()
}

/// [`games_of`] for one app's parsed KeyValues.
fn is_game(app: &Kv) -> Option<bool> {
    let common = ["appinfo", "common"]
        .iter()
        .try_fold(app, |kv, key| kv.get(key))?;
    let kind = common.get("type")?.string()?.trim().to_ascii_lowercase();
    if kind.is_empty() {
        return None;
    }
    if !PLAYED_TYPES.contains(&kind.as_str()) {
        return Some(false);
    }
    let mut genres = common
        .get("genres")
        .and_then(Kv::object)
        .unwrap_or_default()
        .iter()
        .filter_map(|(_, v)| match v {
            Kv::Int(n) => u32::try_from(*n).ok(),
            Kv::String(s) => s.trim().parse().ok(),
            Kv::Object(_) => None,
        })
        .filter(|g| !SALE_GENRES.contains(g))
        .peekable();
    let software = genres.peek().is_some() && genres.all(|g| SOFTWARE_GENRES.contains(&g));
    Some(!software)
}

/// One app's VAC flag from its parsed KeyValues; `None` when its categories are not there.
fn vac_of(app: &Kv) -> Option<bool> {
    categories_of(app).map(|c| c.contains(&VAC_CATEGORY))
}

/// One app's store categories from its parsed KeyValues ([`store_categories`]); `None` when its
/// `common/category` object is not there.
fn categories_of(app: &Kv) -> Option<Vec<u32>> {
    let common = ["appinfo", "common"]
        .iter()
        .try_fold(app, |kv, key| kv.get(key))?;
    // No `category` object at all is NOT KNOWN: every real game lists some category, so its
    // absence says the entry is incomplete, not that VAC is off.
    let category = common.get("category")?;
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for (key, value) in category.object()? {
        let Some(id) = category_id(key) else {
            continue;
        };
        // The first key for an id is the one that counts (`Kv::get`'s, which VAC always read).
        if !seen.insert(id) {
            continue;
        }
        let listed = match value {
            Kv::String(s) => s.trim() != "0",
            Kv::Int(n) => *n != 0,
            Kv::Object(_) => true,
        };
        if listed {
            out.push(id);
        }
    }
    out.sort_unstable();
    Some(out)
}

/// The id of a key spelled `category_<id>` (ignoring ASCII case), the id in its plain decimal
/// spelling only: `category_8` is 8, `category_08` is no category.
fn category_id(key: &str) -> Option<u32> {
    let head = key.get(..CATEGORY_KEY.len())?;
    if !head.eq_ignore_ascii_case(CATEGORY_KEY) {
        return None;
    }
    let digits = &key[CATEGORY_KEY.len()..];
    let id: u32 = digits.parse().ok()?;
    (id.to_string() == digits).then_some(id)
}

/// The launch entry [`launch_executable`] picks, from one app's parsed KeyValues.
fn pick(app: &Kv, os: &str) -> Option<String> {
    let launch = LAUNCH_PATH
        .iter()
        .try_fold(app, |kv, key| kv.get(key))?
        .object()?;
    // Ranked by (tier, Steam's order). Steam's order is the numeric key; any other key keeps its
    // place in the file, after.
    let ranked = launch.iter().enumerate().filter_map(|(i, (key, e))| {
        let GameEntry {
            kind_tier,
            betas,
            exe,
        } = game_entry(e, os)?;
        let beta_tier: u8 = if betas.is_empty() { 0 } else { 2 };
        let n = key.parse::<u32>().ok();
        Some(((beta_tier + kind_tier, n.is_none(), n, i), exe))
    });
    ranked.min_by_key(|(rank, _)| *rank).map(|(_, exe)| exe)
}

/// The app catalogue of the Steam install at `steam_root`, as every function here takes it: the
/// path of its `appcache/appinfo.vdf`, when that file or the shards that replaced it are there.
pub fn appinfo_in(steam_root: &Path) -> Option<PathBuf> {
    let path = steam_root.join("appcache").join("appinfo.vdf");
    (path.is_file() || has_shards(&path)).then_some(path)
}

/// Why Steam's app catalogue answers for no app at all ([`catalogue_trouble`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogueTrouble {
    /// Neither `appinfo.vdf` nor a shard is there.
    Missing,
    /// It begins with a number no reader here knows: a Steam client newer than this launcher.
    UnknownFormat(u32),
    /// The format is known, and the file (every shard) is cut or not what its checksums say.
    Damaged,
}

impl std::fmt::Display for CatalogueTrouble {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(f, "there is none"),
            Self::UnknownFormat(magic) => write!(f, "its format {magic:#010x} is unknown"),
            Self::Damaged => write!(f, "it is damaged"),
        }
    }
}

/// What is wrong with the catalogue at `appinfo_path` as a whole, for a caller that asked it about
/// a library and heard nothing: every reader here answers "not known" for one app and for a
/// catalogue it cannot read alike. `None`: it reads (one good shard is enough), and simply
/// has nothing on those apps. Reads headers, indexes and strings, no app.
pub fn catalogue_trouble(appinfo_path: &Path) -> Option<CatalogueTrouble> {
    let nothing_wanted = std::collections::BTreeSet::new();
    let magic = |path: &Path| read_u32(&mut File::open(path).ok()?);
    let trouble = |magic: Option<u32>, known: &[u32]| match magic {
        Some(magic) if !known.contains(&magic) => CatalogueTrouble::UnknownFormat(magic),
        _ => CatalogueTrouble::Damaged,
    };
    if !has_shards(appinfo_path) {
        if !appinfo_path.is_file() {
            return Some(CatalogueTrouble::Missing);
        }
        return read_blobs(appinfo_path, &nothing_wanted)
            .is_none()
            .then(|| trouble(magic(appinfo_path), &[MAGIC_V28, MAGIC_V29]));
    }
    let mut found = CatalogueTrouble::Missing;
    for n in 0..SHARDS {
        let path = shard_path(appinfo_path, n)?;
        if read_shard(&path, n, &nothing_wanted).is_some() {
            return None;
        }
        // The first shard that is there speaks for all of them.
        if found == CatalogueTrouble::Missing && path.is_file() {
            found = trouble(magic(&path), &[MAGIC_V42]);
        }
    }
    Some(found)
}

/// Whether the shards' folder is beside `appinfo_path`: the catalogue is then the shards, and one
/// that is not there is not known.
fn has_shards(appinfo_path: &Path) -> bool {
    shard_dir(appinfo_path).is_some_and(|dir| dir.is_dir())
}

/// The folder of the shards that replaced the single file `appinfo_path`.
fn shard_dir(appinfo_path: &Path) -> Option<PathBuf> {
    Some(appinfo_path.parent()?.join(appinfo_path.file_stem()?))
}

/// Shard `n` of the catalogue whose single file was `appinfo_path`.
fn shard_path(appinfo_path: &Path, n: u32) -> Option<PathBuf> {
    Some(shard_dir(appinfo_path)?.join(format!("appinfo_{n:02x}.vdf")))
}

/// The shard an app is in: the low byte of its id put through MurmurHash3's finalizer.
fn shard_of(appid: u32) -> u32 {
    let mut h = appid;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85EB_CA6B);
    h ^= h >> 13;
    h = h.wrapping_mul(0xC2B2_AE35);
    h ^= h >> 16;
    h % SHARDS
}

/// Every place Steam may live on this machine that exists, the most likely first, each folder
/// once (`~/.steam/steam` is usually a link to `~/.local/share/Steam`). Its `appcache/appinfo.vdf`
/// is the file [`launch_executable`] reads.
///
/// Linux: `~/.steam/steam`, `~/.local/share/Steam`, and the Flatpak's
/// `~/.var/app/com.valvesoftware.Steam/.local/share/Steam`. Windows: the registry's
/// `HKCU\Software\Valve\Steam\SteamPath`, else `Program Files (x86)\Steam`.
pub fn steam_roots() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    #[cfg(windows)]
    {
        if let Some(p) = registry_steam_path() {
            candidates.push(p);
        } else if let Some(base) = std::env::var_os("ProgramFiles(x86)") {
            candidates.push(PathBuf::from(base).join("Steam"));
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            candidates.push(home.join(".steam").join("steam"));
            candidates.push(home.join(".local").join("share").join("Steam"));
            candidates.push(
                home.join(".var")
                    .join("app")
                    .join("com.valvesoftware.Steam")
                    .join(".local")
                    .join("share")
                    .join("Steam"),
            );
        }
    }
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut out = Vec::new();
    for p in candidates {
        let Ok(real) = std::fs::canonicalize(&p) else {
            continue;
        };
        if real.is_dir() && !seen.contains(&real) {
            seen.push(real);
            out.push(p);
        }
    }
    out
}

#[cfg(windows)]
fn registry_steam_path() -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_SZ, RegGetValueW};

    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let key = wide(r"Software\Valve\Steam");
    let value = wide("SteamPath");
    let mut buf = vec![0u16; 2048];
    let mut bytes = u32::try_from(buf.len() * 2).ok()?;
    // SAFETY: both names are NUL-terminated and live across the call; `buf` is writable for
    // `bytes` bytes, and RegGetValueW writes at most that many (ERROR_MORE_DATA otherwise).
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let len = (bytes as usize / 2).min(buf.len());
    let s = buf[..len].split(|&c| c == 0).next()?;
    if s.is_empty() {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(s)))
}

/// `bin\x64\Game.exe` → `bin/x64/Game.exe`; a leading `./` or `/` goes, since Steam resolves the
/// executable against the install folder whatever it is written as.
fn normalise(exe: &str) -> Option<String> {
    let mut s = exe.trim().replace('\\', "/");
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest.to_owned();
        } else if let Some(rest) = s.strip_prefix('/') {
            s = rest.to_owned();
        } else {
            break;
        }
    }
    (!s.is_empty()).then_some(s)
}

/// A KeyValues value that was kept. Inside a kept subtree an integer is kept too (a category
/// flag may be stored as one); floats, pointers, colours and UTF-16 strings are walked over.
#[derive(Debug)]
enum Kv {
    Object(Vec<(String, Kv)>),
    String(String),
    Int(i64),
}

impl Kv {
    /// The first child named `key`; KeyValues keys are case-insensitive.
    fn get(&self, key: &str) -> Option<&Kv> {
        self.object()?
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    }

    fn object(&self) -> Option<&[(String, Kv)]> {
        match self {
            Kv::Object(o) => Some(o),
            _ => None,
        }
    }

    fn string(&self) -> Option<&str> {
        match self {
            Kv::String(s) => Some(s),
            _ => None,
        }
    }
}

fn read_u32(r: &mut impl Read) -> Option<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b).ok()?;
    Some(u32::from_le_bytes(b))
}

fn read_i64(r: &mut impl Read) -> Option<i64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).ok()?;
    Some(i64::from_le_bytes(b))
}

/// Streams to `appid` and parses its KeyValues. The root object, holding `appinfo`.
/// The parsed KeyValues of every app in `wanted`, read in one pass. Corruption anywhere ends the
/// pass with what was found before it; a corrupt app body is skipped.
fn read_apps(
    path: &Path,
    wanted: &std::collections::BTreeSet<u32>,
) -> std::collections::BTreeMap<u32, Kv> {
    if !has_shards(path) {
        return read_single(path, wanted);
    }
    let mut out = std::collections::BTreeMap::new();
    // The shards: only those the wanted apps are in, and a corrupt one costs its own apps alone. A
    // single file beside them is not asked, not even for those (but see [`valve_anti_cheat_of`]).
    let mut by_shard = std::collections::BTreeMap::<u32, std::collections::BTreeSet<u32>>::new();
    for id in wanted {
        by_shard.entry(shard_of(*id)).or_default().insert(*id);
    }
    for (n, wanted) in by_shard {
        if let Some(blobs) = shard_path(path, n).and_then(|p| read_shard(&p, n, &wanted)) {
            parse_blobs(blobs, &mut out);
        }
    }
    out
}

/// [`read_apps`] from the single file (v28, v29) alone.
fn read_single(
    path: &Path,
    wanted: &std::collections::BTreeSet<u32>,
) -> std::collections::BTreeMap<u32, Kv> {
    let mut out = std::collections::BTreeMap::new();
    if let Some(blobs) = read_blobs(path, wanted) {
        parse_blobs(blobs, &mut out);
    }
    out
}

type Blobs = (Vec<(u32, Vec<u8>)>, Option<Table>);

fn parse_blobs((blobs, table): Blobs, out: &mut std::collections::BTreeMap<u32, Kv>) {
    let keys = match &table {
        Some(t) => Keys::Table(t),
        None => Keys::Inline,
    };
    for (id, blob) in blobs {
        let mut c = Cursor { b: &blob, at: 0 };
        if let Some(obj) = object(&mut c, &keys, 0, KEPT) {
            out.insert(id, Kv::Object(obj));
        }
    }
}

/// The raw bodies of the `wanted` apps in v42 shard `n`, and its string table. `None` when its
/// header, index or strings are not what their checksums say; an app whose body is not is left out.
fn read_shard(path: &Path, n: u32, wanted: &std::collections::BTreeSet<u32>) -> Option<Blobs> {
    let file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let mut r = BufReader::with_capacity(1 << 16, file);
    let mut header = [0u8; SHARD_HEADER];
    r.read_exact(&mut header).ok()?;
    let mut fields = header
        .as_chunks::<4>()
        .0
        .iter()
        .map(|field| u32::from_le_bytes(*field));
    let head: [u32; SHARD_HEADER / 4] = std::array::from_fn(|_| fields.next().unwrap_or(0));
    let [
        magic,
        _universe,
        shard,
        shards,
        apps,
        index_bytes,
        strings,
        table_bytes,
        data_bytes,
        index_crc,
        header_crc,
    ] = head;
    if magic != MAGIC_V42
        || header_crc != crc32fast::hash(&header[..SHARD_HEADER - 4])
        || (shard, shards) != (n, SHARDS)
        || index_bytes > MAX_INDEX_BYTES
        || u64::from(table_bytes) > MAX_TABLE_BYTES
    {
        return None;
    }
    let data_at = SHARD_HEADER as u64 + u64::from(index_bytes) + u64::from(table_bytes);
    if data_at + u64::from(data_bytes) > len {
        return None;
    }
    let mut index = vec![0u8; index_bytes as usize + table_bytes as usize];
    r.read_exact(&mut index).ok()?;
    if index_crc != crc32fast::hash(&index) {
        return None;
    }
    let table = strings_of(index.split_off(index_bytes as usize), strings)?;
    // Where each wanted app is. Steam names an app once: a shard that names one twice is not
    // Steam's, and which of the two to believe is not known.
    let mut c = Cursor { b: &index, at: 0 };
    let mut places = std::collections::BTreeMap::new();
    for _ in 0..apps {
        let (id, offset, size, rest) = (c.u32()?, c.u32()?, c.u32()?, c.u32()?);
        c.take(rest as usize)?;
        if wanted.contains(&id) && places.insert(id, (offset, size)).is_some() {
            return None;
        }
    }
    let mut blobs = Vec::new();
    for (id, (offset, size)) in places {
        let Some(body) = size.checked_sub(SHA1_BYTES).filter(|b| {
            *b <= MAX_APP_BYTES && u64::from(offset) + u64::from(size) <= u64::from(data_bytes)
        }) else {
            continue;
        };
        let mut sha1 = [0u8; SHA1_BYTES as usize];
        let mut blob = vec![0u8; body as usize];
        r.seek(SeekFrom::Start(data_at + u64::from(offset))).ok()?;
        r.read_exact(&mut sha1).ok()?;
        r.read_exact(&mut blob).ok()?;
        if sha1[..] == sha1::Sha1::digest(&blob)[..] {
            blobs.push((id, blob));
        }
    }
    Some((blobs, Some(table)))
}

/// The raw bodies of the `wanted` apps, and the v29 string table, in one pass.
fn read_blobs(path: &Path, wanted: &std::collections::BTreeSet<u32>) -> Option<Blobs> {
    let file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let mut r = BufReader::with_capacity(1 << 16, file);
    let magic = read_u32(&mut r)?;
    let _universe = read_u32(&mut r)?;
    let (table_at, mut pos) = match magic {
        MAGIC_V28 => (None, 8u64),
        MAGIC_V29 => {
            let at = u64::try_from(read_i64(&mut r)?).ok()?;
            if at < 16 || at > len {
                return None;
            }
            (Some(at), 16u64)
        }
        _ => return None,
    };
    // The apps end where the string table starts (v29) or at the end of the file (v28).
    let apps_end = table_at.unwrap_or(len);
    let mut blobs = Vec::new();
    while blobs.len() < wanted.len() {
        if pos + 8 > apps_end {
            break;
        }
        let Some(id) = read_u32(&mut r) else { break };
        if id == 0 {
            break;
        }
        let Some(size) = read_u32(&mut r) else { break };
        pos += 8;
        if size < APP_HEADER || pos + u64::from(size) > apps_end {
            break;
        }
        if !wanted.contains(&id) || size - APP_HEADER > MAX_APP_BYTES {
            if r.seek_relative(i64::from(size)).is_err() {
                break;
            }
            pos += u64::from(size);
            continue;
        }
        let body = size - APP_HEADER;
        if r.seek_relative(i64::from(APP_HEADER)).is_err() {
            break;
        }
        let mut blob = vec![0u8; body as usize];
        if r.read_exact(&mut blob).is_err() {
            break;
        }
        pos += u64::from(size);
        blobs.push((id, blob));
    }
    if blobs.is_empty() {
        return Some((blobs, None));
    }
    let table = match table_at {
        Some(at) => Some(read_table(&mut r, at, len)?),
        None => None,
    };
    Some((blobs, table))
}

/// A string table (v29's, a v42 shard's): its bytes, and where each string starts in them.
struct Table {
    raw: Vec<u8>,
    starts: Vec<u32>,
}

impl Table {
    fn get(&self, i: u32) -> Option<&[u8]> {
        let rest = self.raw.get(*self.starts.get(i as usize)? as usize..)?;
        Some(&rest[..rest.iter().position(|&b| b == 0)?])
    }
}

/// The v29 string table at `at`: u32 count, then count NUL-terminated strings.
fn read_table(r: &mut BufReader<File>, at: u64, len: u64) -> Option<Table> {
    let bytes = len.checked_sub(at)?;
    if !(4..=MAX_TABLE_BYTES).contains(&bytes) {
        return None;
    }
    r.seek(SeekFrom::Start(at)).ok()?;
    let count = read_u32(r)?;
    // Each string takes at least its NUL: a count past the bytes is a lie, refused before any
    // allocation is sized by it.
    if count > MAX_TABLE_STRINGS || u64::from(count) > bytes - 4 {
        return None;
    }
    let mut raw = vec![0u8; (bytes - 4) as usize];
    r.read_exact(&mut raw).ok()?;
    strings_of(raw, count)
}

/// The first `count` NUL-terminated strings of `raw`.
fn strings_of(raw: Vec<u8>, count: u32) -> Option<Table> {
    if count > MAX_TABLE_STRINGS || count as usize > raw.len() {
        return None;
    }
    let mut starts = Vec::with_capacity(count as usize);
    let mut next = 0usize;
    for _ in 0..count {
        let n = raw.get(next..)?.iter().position(|&b| b == 0)?;
        starts.push(u32::try_from(next).ok()?);
        next += n + 1;
    }
    Some(Table { raw, starts })
}

enum Keys<'d> {
    /// v28: each key is a NUL-terminated string.
    Inline,
    /// v29 and v42: each key is a u32 index into the string table.
    Table(&'d Table),
}

struct Cursor<'d> {
    b: &'d [u8],
    at: usize,
}

impl<'d> Cursor<'d> {
    fn take(&mut self, n: usize) -> Option<&'d [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.b.get(self.at..end)?;
        self.at = end;
        Some(s)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    /// A NUL-terminated string, without its NUL.
    fn cstr(&mut self) -> Option<&'d [u8]> {
        let rest = self.b.get(self.at..)?;
        let n = rest.iter().position(|&b| b == 0)?;
        self.at += n + 1;
        Some(&rest[..n])
    }

    /// A UTF-16 string closed by a 0x0000 unit, skipped.
    fn skip_wstr(&mut self) -> Option<()> {
        loop {
            if self.take(2)? == [0, 0] {
                return Some(());
            }
        }
    }

    fn key(&mut self, keys: &Keys<'d>) -> Option<&'d [u8]> {
        match keys {
            Keys::Inline => self.cstr(),
            Keys::Table(t) => t.get(self.u32()?),
        }
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// One object's children, up to and including its end byte. Only what lies on `path` is kept:
/// the child object named `path[0]` (with the rest of the path below it) and, once the path is
/// spent, everything. Off the path (`None`) the bytes are checked and walked over, not stored.
/// Parses one object. `paths` are the subtrees still wanted below it: an empty path keeps
/// everything, a path `[k, rest..]` keeps the child `k` and looks for `rest` below it, and an
/// object no path names is parsed (it must be walked) but not kept.
fn object<'d>(
    c: &mut Cursor<'d>,
    keys: &Keys<'d>,
    depth: usize,
    paths: &[&[&str]],
) -> Option<Vec<(String, Kv)>> {
    let mut out = Vec::new();
    let keep_all = paths.iter().any(|p| p.is_empty());
    loop {
        let ty = c.u8()?;
        if ty == T_END || ty == T_END_ALT {
            return Some(out);
        }
        let key = c.key(keys)?;
        // A path may end at a string of this object itself ([`TYPE_PATH`]).
        let named = |key: &[u8]| {
            paths
                .iter()
                .any(|p| matches!(p, [last] if key.eq_ignore_ascii_case(last.as_bytes())))
        };
        match ty {
            T_OBJECT => {
                if depth + 1 >= MAX_DEPTH {
                    return None;
                }
                let below: Vec<&[&str]> = paths
                    .iter()
                    .filter_map(|p| match p {
                        [] => Some(&[][..]),
                        [first, rest @ ..] if key.eq_ignore_ascii_case(first.as_bytes()) => {
                            Some(rest)
                        }
                        _ => None,
                    })
                    .collect();
                let children = object(c, keys, depth + 1, &below)?;
                if !below.is_empty() {
                    out.push((text(key), Kv::Object(children)));
                }
            }
            T_STRING => {
                let s = c.cstr()?;
                if keep_all || named(key) {
                    out.push((text(key), Kv::String(text(s))));
                }
            }
            T_INT32 => {
                let b = c.take(4)?;
                if keep_all {
                    let n = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    out.push((text(key), Kv::Int(i64::from(n))));
                }
            }
            T_FLOAT32 | T_POINTER | T_COLOR => {
                c.take(4)?;
            }
            T_UINT64 | T_INT64 => {
                let b = c.take(8)?;
                if keep_all {
                    let mut a = [0u8; 8];
                    a.copy_from_slice(b);
                    out.push((text(key), Kv::Int(i64::from_le_bytes(a))));
                }
            }
            T_WSTRING => c.skip_wstr()?,
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalise_makes_steam_paths_relative_with_slashes() {
        assert_eq!(
            normalise(r"bin\x64\Game.exe").as_deref(),
            Some("bin/x64/Game.exe")
        );
        assert_eq!(normalise("./Game.exe").as_deref(), Some("Game.exe"));
        assert_eq!(normalise(r"\Game.exe").as_deref(), Some("Game.exe"));
        assert_eq!(normalise("  "), None);
    }

    #[test]
    fn nesting_past_the_bound_is_refused_not_a_stack_overflow() {
        // 100k nested objects with one-byte inline keys: a hostile file's cheapest attack.
        let mut b = Vec::new();
        for _ in 0..100_000 {
            b.extend_from_slice(&[T_OBJECT, b'k', 0]);
        }
        b.extend(std::iter::repeat_n(T_END, 100_001));
        let keep_all: &[&[&str]] = &[&[]];
        for paths in [&[][..], keep_all, KEPT] {
            let mut c = Cursor { b: &b, at: 0 };
            assert!(object(&mut c, &Keys::Inline, 0, paths).is_none());
        }
    }

    /// Steam writes its checksums as this file takes them: every app a REAL sharded catalogue
    /// names is read. Runs only when `AGL_REAL_APPINFO` names one (its `appinfo.vdf`, there or
    /// not); it is read only, and may be a running Steam's.
    #[test]
    fn every_app_of_a_real_sharded_catalogue_is_read() {
        let Some(path) = std::env::var_os("AGL_REAL_APPINFO").map(PathBuf::from) else {
            return;
        };
        if !has_shards(&path) {
            return;
        }
        let mut named = std::collections::BTreeSet::new();
        for n in 0..SHARDS {
            let shard = std::fs::read(shard_path(&path, n).unwrap()).unwrap();
            let mut c = Cursor { b: &shard, at: 16 };
            let apps = c.u32().unwrap();
            c.at = SHARD_HEADER;
            for _ in 0..apps {
                let id = c.u32().unwrap();
                assert_eq!(shard_of(id), n, "{id}");
                named.insert(id);
                c.at += 8;
                let rest = c.u32().unwrap();
                c.take(rest as usize).unwrap();
            }
        }
        let read = read_apps(&path, &named);
        let lost: Vec<_> = named.iter().filter(|id| !read.contains_key(id)).collect();
        assert!(
            !named.is_empty() && lost.is_empty(),
            "not read: {} of {}",
            lost.len(),
            named.len()
        );
        println!("{} apps read", named.len());
    }
}
