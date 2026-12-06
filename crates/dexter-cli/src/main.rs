//! dexter: extract an apk's certificates and the private keys its code keeps
//! encrypted, from a description in a config rather than in code
//!
//!     dexter CONFIG [--apk APP.APK|URL] [--out DIR] [--dump CERTS|ARRAYS]
//!                  [--sha256 HEX] [--share] [--qr PATH|-] [--page URL]
//!
//! a config may be given by its bare name, looked for under configs/. an apk may
//! be given as a path, a glob, or a url, and a url may be checked against the
//! sha-256 the config or --sha256 names. a private key the app encrypts in its
//! own code is found by replaying that app's derivation for every candidate key
//! material in its code. for an apk no config describes yet, --dump lists the
//! certificates and the byte arrays a config could point at.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::exit;

use dexter_core::config::Config;
use dexter_core::engine::{self, Apk, Dump, Options, Written};

/// where a config is looked for besides the path it was given as: the checkout
/// it was built in, the directory it was installed to, and the config home
const CONFIG_DIRS: [&str; 3] = ["configs", "share/dexter/configs", ".config/dexter"];

fn main() {
    if let Err(why) = run() {
        eprintln!("{why}");
        exit(1);
    }
}

#[derive(Default)]
struct Args {
    config: String,
    apk: Option<String>,
    out: Option<PathBuf>,
    dump: Option<Dump>,
    sha256: Option<String>,
    share: bool,
    qr: Option<PathBuf>,
    page: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let mut args = Args::default();
    let mut at = 0;
    while at < words.len() {
        let word = words[at].as_str();
        let mut take = |name: &str| -> Result<String, String> {
            at += 1;
            words
                .get(at)
                .cloned()
                .ok_or_else(|| format!("--{name} needs a value"))
        };
        match word {
            "--help" | "-h" => {
                println!("{}", help());
                exit(0)
            }
            "--version" | "-V" => {
                println!("dexter {}", env!("CARGO_PKG_VERSION"));
                exit(0)
            }
            "--apk" => args.apk = Some(take("apk")?),
            "--out" => args.out = Some(PathBuf::from(take("out")?)),
            "--sha256" => args.sha256 = Some(take("sha256")?),
            "--share" => args.share = true,
            "--qr" => args.qr = Some(PathBuf::from(take("qr")?)),
            "--page" => args.page = Some(take("page")?),
            "--dump" => {
                let what = take("dump")?;
                args.dump = Some(match what.as_str() {
                    "certs" => Dump::Certs,
                    "arrays" => Dump::Arrays,
                    other => return Err(format!("--dump wants certs or arrays, not {other:?}")),
                });
            }
            other if other.starts_with("--") => return Err(format!("no such option {other}")),
            _ if args.config.is_empty() => args.config = word.to_string(),
            other => return Err(format!("expected one config, and got {other:?} as well")),
        }
        at += 1;
    }
    if args.config.is_empty() {
        return Err(format!("{}\nrun with --help for what it takes", help()));
    }
    let sharing = args.share || args.qr.is_some();
    if args.page.is_some() && !sharing {
        return Err("--page is only used with --share or --qr".to_string());
    }
    if sharing && args.dump.is_some() {
        return Err("--share and --qr cannot be combined with --dump".to_string());
    }
    Ok(args)
}

fn help() -> &'static str {
    "dexter CONFIG [--apk APP.APK|URL] [--out DIR] [--dump CERTS|ARRAYS] [--sha256 HEX]\n\
     dexter CONFIG [--share] [--qr PATH|-] [--page URL] [--apk URL] [--sha256 HEX]\n\n\
     extract the certificates an apk carries, and the private keys its code keeps\n\
     encrypted, from a description in a config rather than in code.\n\n\
     a config may be named by its bare name, found under configs/ next to the\n\
     tool or under ~/.config/dexter. --apk reads an apk other than the one the\n\
     config names, as a path, a glob, or a url; --sha256 checks what a url\n\
     downloaded against a digest you already have. --out writes somewhere other\n\
     than the config's [output] dir. --dump describes an apk no config describes\n\
     yet: its certificates, or the byte arrays a config could point at.\n\
     --share prints a shareable page link carrying the config, and --qr writes\n\
     its svg qr code (defaulting to https://khimaros.github.io/dexter/, or --page URL)."
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let path = config_path(&args.config)?;
    let text = read(&path)?;
    if args.share || args.qr.is_some() {
        return write_share(&text, &args);
    }
    let mut config = Config::load(&text)?;
    let name = path
        .file_stem()
        .map(|each| each.to_string_lossy().into_owned())
        .unwrap_or_default();
    if let Some(digest) = &args.sha256 {
        config.apk.sha256 = digest.clone();
    }
    let log = &mut |line: &str| println!("{line}");
    let (source, bytes) = source_of(&config, args.apk.as_deref(), log)?;
    let apk = Apk::read(&config, &bytes)?;
    let out = args.out.unwrap_or_else(|| output_dir(&config, &name));
    let taken = existing(&out);
    let label = format!("{}/", out.display());
    let options = Options {
        dump: args.dump,
        source: source.clone(),
        label,
        taken,
    };
    if let Some(what) = options.dump {
        engine::dump(&apk, &config, &options, what, log);
        return Ok(());
    }
    out.mkdir_all()?;
    for file in engine::run(&config, &apk, &options, log)? {
        write(&out, &file)?;
    }
    Ok(())
}

/// build a shareable link for a config and optionally write its qr code as svg
fn write_share(config_text: &str, args: &Args) -> Result<(), String> {
    let carried =
        dexter_core::share::with_apk(config_text, args.apk.as_deref(), args.sha256.as_deref())?;
    let page = args
        .page
        .as_deref()
        .unwrap_or(dexter_core::share::DEFAULT_PAGE);
    let url = dexter_core::share::link(page, &carried)?;
    let Some(target) = &args.qr else {
        println!("{url}");
        return Ok(());
    };
    let svg = dexter_core::qr::svg(url.as_bytes())?;
    if target == Path::new("-") {
        eprintln!("{url}");
        print!("{svg}");
        return Ok(());
    }
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        parent.to_path_buf().mkdir_all()?;
    }
    std::fs::write(target, svg).map_err(|why| format!("{}: {why}", target.display()))?;
    println!("{url}");
    Ok(())
}

trait MakeDir {
    fn mkdir_all(&self) -> Result<(), String>;
}

impl MakeDir for PathBuf {
    fn mkdir_all(&self) -> Result<(), String> {
        std::fs::create_dir_all(self).map_err(|why| format!("{}: {why}", self.display()))
    }
}

/// a config by its path, or by its name under configs/. a package name is full
/// of dots, so the extension is added rather than trusted
fn config_path(name: &str) -> Result<PathBuf, String> {
    let given = expand(name);
    let mut homes = vec![
        given.clone(),
        given.parent().map_or(PathBuf::new(), Path::to_path_buf),
    ];
    if let Ok(current) = std::env::current_dir() {
        homes.push(current.clone());
        homes.push(current.join("configs"));
    }
    if let Some(variable) = std::env::var_os("DEXTER_CONFIGS") {
        homes.push(PathBuf::from(variable));
    }
    for directory in CONFIG_DIRS {
        homes.push(here().join(directory));
        for home in homes_homes() {
            homes.push(home.join(directory));
        }
    }
    for directory in homes {
        for suffix in ["", ".toml"] {
            let found = directory.join(format!("{}{suffix}", file_name(&given)));
            if found.is_file() {
                return Ok(found);
            }
        }
    }
    Err(format!("no config {name}"))
}

/// the places a user keeps their own configs
fn homes_homes() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(config) = std::env::var_os("XDG_CONFIG_HOME") {
        out.push(PathBuf::from(config));
    }
    if let Some(home) = std::env::var_os("HOME") {
        out.push(PathBuf::from(home));
    }
    out
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|each| each.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// where the tool itself lives, so a checkout and an installed binary each find
/// the configs that came with them
fn here() -> PathBuf {
    std::env::current_exe()
        .map(|path| path.parent().map(Path::to_path_buf).unwrap_or_default())
        .unwrap_or_default()
}

fn expand(text: &str) -> PathBuf {
    let path = PathBuf::from(text);
    match text.strip_prefix("~") {
        Some(rest) => std::env::var_os("HOME").map_or(path.clone(), |home| {
            Path::new(&home).join(rest.trim_start_matches('/'))
        }),
        None => path,
    }
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|why| format!("{}: {why}", path.display()))
}

/// where to write, which the config names and --out answers
fn output_dir(config: &Config, name: &str) -> PathBuf {
    if config.output.dir.is_empty() {
        let cache = std::env::var_os("HOME").map_or_else(
            || PathBuf::from(".cache"),
            |home| Path::new(&home).join(".cache"),
        );
        return cache.join("dexter").join(name);
    }
    expand(&config.output.dir)
}

/// the names already in the output directory, so nothing there is overwritten
fn existing(out: &Path) -> Vec<String> {
    std::fs::read_dir(out)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|each| each.file_name().into_string().ok())
                .filter(|each| each.ends_with(".crt"))
                .collect()
        })
        .unwrap_or_default()
}

/// where the apk comes from: --apk wins, then signed metadata when the config
/// points at some, then the config's own path, which is a glob or a url. a url
/// is checked against the digest the config names, or the one --sha256 gave
fn source_of(
    config: &Config,
    apk: Option<&str>,
    log: &mut dyn FnMut(&str),
) -> Result<(String, Vec<u8>), String> {
    if apk.is_none() && !config.fetch.metadata.is_empty() {
        return from_metadata(config, log);
    }
    let named = apk
        .map(str::to_string)
        .unwrap_or_else(|| config.apk.path.clone());
    if named.is_empty() {
        return Err("the config names no apk path and no --apk was given".to_string());
    }
    if dexter_core::net::is_url(&named) {
        let bytes = dexter_core::net::fetch(&named)?;
        engine::accepted(config, &bytes, &named, None)?;
        return Ok((named, bytes));
    }
    // the config's own path may name a home directory or a cache of them
    let path = newest(&expand(&named).display().to_string(), config.apk.newest)?;
    let name = path.display().to_string();
    let bytes = std::fs::read(&path).map_err(|why| format!("{name}: {why}"))?;
    engine::accepted(config, &bytes, &name, None)?;
    Ok((name, bytes))
}

/// the apk a repository's signed metadata names, downloaded and checked against
/// both its digest and its signer before a byte of it is read as an apk
fn from_metadata(config: &Config, log: &mut dyn FnMut(&str)) -> Result<(String, Vec<u8>), String> {
    let document = dexter_core::net::fetch(&config.fetch.metadata)?;
    let wanted = dexter_core::metadata::wanted(&document, &config.fetch)?;
    log(&format!("{} from {}", wanted.label, wanted.url));
    let bytes = dexter_core::net::fetch(&wanted.url)?;
    engine::accepted(config, &bytes, &wanted.url, Some(&wanted))?;
    log(&format!("{} is {}", wanted.sha256, wanted.label));
    Ok((wanted.url, bytes))
}

/// the newest, or the oldest, of what a glob matches, with version code
/// directories sorting by their value and not their characters
fn newest(pattern: &str, newest: bool) -> Result<PathBuf, String> {
    let mut found = dexter_core::glob::expand(pattern);
    found.sort_by_key(|path| dexter_core::natural::key(&path.display().to_string()));
    let chosen = if newest {
        found.pop()
    } else {
        found.first().cloned()
    };
    chosen.ok_or_else(|| format!("no apk matches {pattern}"))
}

/// write one file of a run inside the output directory, keeping a key
/// unreadable to anyone but the owner
fn write(out: &Path, file: &Written) -> Result<(), String> {
    let mut parts = Path::new(&file.name).components();
    let single = matches!(parts.next(), Some(std::path::Component::Normal(_)))
        && parts.next().is_none()
        && !file.name.contains(['/', '\\']);
    if !single {
        return Err(format!(
            "{} would be written outside the output directory",
            file.name
        ));
    }
    let path = out.join(&file.name);
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if file.secret {
        use std::os::unix::fs::OpenOptionsExt as _;
        open.mode(0o600);
    }
    let mut made = open
        .open(&path)
        .map_err(|why| format!("{}: {why}", path.display()))?;
    #[cfg(unix)]
    if file.secret {
        use std::os::unix::fs::PermissionsExt as _;
        made.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|why| format!("{}: {why}", path.display()))?;
    }
    made.write_all(&file.bytes)
        .map_err(|why| format!("{}: {why}", path.display()))?;
    Ok(())
}
