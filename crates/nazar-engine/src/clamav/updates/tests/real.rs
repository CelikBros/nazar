//! The real updater and scanner against a server on this machine that hands out official files.
//! They run only when `NAZAR_CLAMAV_ENGINE_DIR` (pinned program files, the updater's included)
//! and `NAZAR_CLAMAV_DB_DIR` (official signatures) are set; otherwise each prints a note. The
//! official server is never asked.
//! Gerçek güncelleyici ve tarayıcı, resmî dosyaları veren yerel bir sunucuyla; yalnız iki ayar
//! verilmişse çalışır, resmî sunucuya hiç gidilmez.

use super::super::super::{ENGINE_DIR_SETTING, SIGNATURE_DIR_SETTING};
use super::super::updater::{Source, with_server_wait};
use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::AtomicBool;

const BYTECODE: &[&str] = &["bytecode"];
const CHILD_MIRROR: &str = "NAZAR_TEST_CHILD_MIRROR";

struct Settings {
    engine: PathBuf,
    official: PathBuf,
}

fn settings() -> Option<Settings> {
    let engine = std::env::var_os(ENGINE_DIR_SETTING).map(PathBuf::from);
    let official = std::env::var_os(SIGNATURE_DIR_SETTING).map(PathBuf::from);
    let updater = EngineManifest::pinned_updater();
    let (Some(engine), Some(official), Some(updater)) = (engine, official, updater) else {
        eprintln!("NOT RUN / ÇALIŞTIRILMADI: {ENGINE_DIR_SETTING}, {SIGNATURE_DIR_SETTING}");
        return None;
    };
    if !engine.join(updater.program).exists() {
        eprintln!("NOT RUN / ÇALIŞTIRILMADI: no updater in {ENGINE_DIR_SETTING}");
        return None;
    }
    Some(Settings { engine, official })
}

#[derive(Clone)]
enum Reply {
    /// The official file, or 404 when there is none.
    File,
    Bytes(Vec<u8>),
    /// With the seconds of `Retry-After`.
    Refuse(u16, u64),
    /// Promises the whole file, sends this much and closes the connection.
    Cut(usize),
    /// As `Cut`, but waits until the other side closes it.
    Stall(usize),
}

type Rule = Box<dyn Fn(&str, bool) -> Reply + Send + Sync>;

struct Server {
    url: String,
    requests: Arc<AtomicUsize>,
    /// A stalled connection was closed by the other side.
    closed: Arc<AtomicBool>,
}

impl Server {
    /// `rule` gets the file name and whether only the header is asked for.
    fn start(official: PathBuf, rule: Rule) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let shared = Arc::new((official, rule, requests.clone(), closed.clone()));
        // Ends with the test program.
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let shared = shared.clone();
                thread::spawn(move || {
                    let (official, rule, requests, closed) = &*shared;
                    requests.fetch_add(1, Ordering::SeqCst);
                    let _ = answer(stream, official, rule, closed);
                });
            }
        });
        Self {
            url,
            requests,
            closed,
        }
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

fn answer(
    mut stream: TcpStream,
    official: &Path,
    rule: &Rule,
    closed: &AtomicBool,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let name = line.split(' ').nth(1).unwrap_or("/")[1..].to_owned();
    let mut header_only = false;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" {
            break;
        }
        header_only |= line.to_ascii_lowercase().starts_with("range: bytes=0-511");
    }
    let file = || fs::read(official.join(&name)).ok();
    let (body, sent) = match rule(&name, header_only) {
        Reply::File => (file(), usize::MAX),
        Reply::Bytes(bytes) => (Some(bytes), usize::MAX),
        Reply::Cut(count) | Reply::Stall(count) => (file(), count),
        Reply::Refuse(code, seconds) => {
            write!(
                stream,
                "HTTP/1.1 {code} x\r\nRetry-After: {seconds}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )?;
            return stream.shutdown(Shutdown::Both);
        }
    };
    let Some(mut body) = body else {
        write!(
            stream,
            "HTTP/1.1 404 x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )?;
        return stream.shutdown(Shutdown::Both);
    };
    if header_only {
        let whole = body.len();
        body.truncate(512);
        write!(
            stream,
            "HTTP/1.1 206 x\r\nContent-Range: bytes 0-511/{whole}\r\n"
        )?;
    } else {
        write!(stream, "HTTP/1.1 200 x\r\n")?;
    }
    write!(
        stream,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(&body[..body.len().min(sent)])?;
    if matches!(rule(&name, header_only), Reply::Stall(_)) {
        let _ = reader.read(&mut [0]);
        closed.store(true, Ordering::SeqCst);
    }
    stream.shutdown(Shutdown::Both)
}

fn everything() -> Rule {
    Box::new(|_, _| Reply::File)
}

/// Another reply for the full `bytecode.cvd`.
fn full_file(reply: Reply) -> Rule {
    Box::new(move |name, header_only| {
        if name == "bytecode.cvd" && !header_only {
            reply.clone()
        } else {
            Reply::File
        }
    })
}

/// The clock is the real one, because the updater looks at that, too.
fn open_real(
    root: &Path,
    settings: &Settings,
    mirror: String,
    databases: &[&'static str],
) -> SignatureStore {
    let temp_dir = root.join("temp");
    fs::create_dir_all(&temp_dir).unwrap();
    let mut store = SignatureStore::open(
        StoreConfig {
            store_dir: root.join("store"),
            engine_dir: settings.engine.clone(),
            temp_dir,
            scanner: EngineManifest::pinned().unwrap(),
            updater: EngineManifest::pinned_updater().unwrap(),
            scanner_limits: ClamAvLimits::default(),
        },
        Arc::new(SystemClock),
    )
    .unwrap();
    store.source = Source::local(mirror, databases);
    store
}

#[test]
fn official_bytecode_is_downloaded_verified_and_then_current() {
    let Some(settings) = settings() else { return };
    let root = new_root();
    let server = Server::start(settings.official.clone(), everything());
    let store = open_real(root.path(), &settings, server.url.clone(), BYTECODE);
    let mut watcher = Watcher::default();
    let report = check_with(&store, &mut watcher);
    assert_eq!(report.outcome, NEWEST);
    assert!(watcher.phases.contains(&UpdatePhase::Downloading));
    assert_eq!(report.databases.len(), 1);
    eprintln!("{:?}", report.databases);
    assert!(root.path().join("store/freshclam.dat").exists());

    let state = fs::read(root.path().join("store/freshclam.dat")).unwrap();
    assert_eq!(check(&store).outcome, UpdateOutcome::AlreadyCurrent);
    // The identifier stays the same.
    assert_eq!(
        fs::read(root.path().join("store/freshclam.dat")).unwrap(),
        state
    );
    assert_eq!(store.status().clock_problem(store.now()), None);
    let first = id(&store);

    // The server announces the next version, but has no patch for it.
    let mut newer = fs::read(settings.official.join("bytecode.cvd")).unwrap();
    let version = report.databases[0].version;
    let text = String::from_utf8_lossy(&newer[..512])
        .replacen(&format!(":{version}:"), &format!(":{}:", version + 1), 1)
        .into_bytes();
    newer.splice(..512, text);
    let server = Server::start(
        settings.official.clone(),
        Box::new(move |name, _| {
            if name == "bytecode.cvd" {
                Reply::Bytes(newer.clone())
            } else {
                Reply::File
            }
        }),
    );
    let store = open_real(root.path(), &settings, server.url.clone(), BYTECODE);
    let report = check(&store);
    assert_eq!(report.outcome, failed(UpdateFailure::PatchUnavailable));
    assert!(report.wait_until.is_some());
    assert_eq!(id(&store), first);
    let asked = server.requests();
    assert!(matches!(
        check(&store).outcome,
        UpdateOutcome::Waiting { .. }
    ));
    assert_eq!(server.requests(), asked);

    // One byte of the active file changes: the scanner itself refuses it, and so does the store.
    alter(
        &root
            .path()
            .join("store/generations/00000001/db/bytecode.cvd"),
    );
    let directory = store.status().current.unwrap().signature_dir;
    assert!(
        store
            .prove(&directory, &CancellationToken::default())
            .is_err()
    );
    let store = open_real(root.path(), &settings, server.url.clone(), BYTECODE);
    assert_eq!(store.status().current, None);
}

#[test]
fn broken_downloads_activate_nothing_and_the_next_one_succeeds() {
    let Some(settings) = settings() else { return };
    let root = new_root();
    let mut altered = fs::read(settings.official.join("bytecode.cvd")).unwrap();
    let middle = altered.len() / 2;
    altered[middle] ^= 1;
    let short = altered[..middle].to_vec();
    let cases = [
        (
            full_file(Reply::Cut(middle)),
            UpdateFailure::ConnectionFailed,
        ),
        (full_file(Reply::Bytes(altered)), UpdateFailure::DamagedData),
        (full_file(Reply::Bytes(short)), UpdateFailure::DamagedData),
        (
            Box::new(|name: &str, _| {
                if name.ends_with(".sign") {
                    Reply::Refuse(404, 0)
                } else {
                    Reply::File
                }
            }),
            UpdateFailure::DamagedData,
        ),
        (
            Box::new(|_: &str, _| Reply::Refuse(500, 0)),
            UpdateFailure::ServerError,
        ),
    ];
    for (rule, failure) in cases {
        let server = Server::start(settings.official.clone(), rule);
        let store = open_real(root.path(), &settings, server.url.clone(), BYTECODE);
        assert_eq!(check(&store).outcome, failed(failure));
        assert!(server.requests() > 0);
        assert!(store.acquire().is_none());
    }
    for (mirror, failure) in [
        ("http://127.0.0.1:1", UpdateFailure::ConnectionFailed),
        ("http://nazar-test.invalid", UpdateFailure::Offline),
    ] {
        let store = open_real(root.path(), &settings, mirror.to_owned(), BYTECODE);
        assert_eq!(check(&store).outcome, failed(failure));
    }
    let server = Server::start(settings.official.clone(), everything());
    let store = open_real(root.path(), &settings, server.url.clone(), BYTECODE);
    assert_eq!(check(&store).outcome, NEWEST);
}

#[test]
fn the_wait_time_of_a_real_refusal_is_respected() {
    let Some(settings) = settings() else { return };
    for refused_header in [true, false] {
        let root = new_root();
        let server = Server::start(
            settings.official.clone(),
            Box::new(move |name, header_only| {
                if name == "bytecode.cvd" && header_only == refused_header {
                    Reply::Refuse(429, 7_200)
                } else {
                    Reply::File
                }
            }),
        );
        let store = open_real(root.path(), &settings, server.url.clone(), BYTECODE);
        let report = check(&store);
        assert_eq!(report.outcome, failed(UpdateFailure::ServerRefused));
        let wait = report
            .wait_until
            .unwrap()
            .duration_since(SystemTime::now())
            .unwrap();
        assert!((7_000..=7_200).contains(&wait.as_secs()), "{wait:?}");
        let asked = server.requests();
        assert!(matches!(
            check(&store).outcome,
            UpdateOutcome::Waiting { .. }
        ));
        assert_eq!(server.requests(), asked);

        // The updater goes on with a state in which we have ended the wait, and keeps it.
        let content = fs::read(root.path().join("store/freshclam.dat")).unwrap();
        let ended = with_server_wait(&content, None).unwrap();
        let root = new_root();
        let server = Server::start(settings.official.clone(), everything());
        let store = open_real(root.path(), &settings, server.url.clone(), BYTECODE);
        fs::write(root.path().join("store/freshclam.dat"), &ended).unwrap();
        assert_eq!(check(&store).outcome, NEWEST);
        let kept = fs::read(root.path().join("store/freshclam.dat")).unwrap();
        assert_eq!(kept, ended);
    }
}

/// See `child_process_of_the_crash_tests`.
#[test]
fn child_process_with_the_real_updater() {
    let Some(mirror) = std::env::var_os(CHILD_MIRROR) else {
        return;
    };
    let root = PathBuf::from(std::env::var_os(CHILD_ROOT).unwrap());
    let store = open_real(
        &root,
        &settings().unwrap(),
        mirror.into_string().unwrap(),
        BYTECODE,
    );
    store.check_now(&CancellationToken::default(), &mut Watcher::default());
}

#[test]
fn killed_in_the_middle_of_a_download() {
    let Some(settings) = settings() else { return };
    let root = new_root();
    let stalled = Server::start(settings.official.clone(), full_file(Reply::Stall(100_000)));

    // The updater alone, by the time limit.
    let mut store = open_real(root.path(), &settings, stalled.url.clone(), BYTECODE);
    store.limits.time = Duration::from_secs(5);
    assert_eq!(check(&store).outcome, failed(UpdateFailure::TimedOut));
    assert!(store.acquire().is_none());
    drop(store);

    // The whole Agent; the server sees that the updater went with it.
    let stalled = Server::start(settings.official.clone(), full_file(Reply::Stall(100_000)));
    let mut agent = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture"])
        .arg("clamav::updates::tests::real::child_process_with_the_real_updater")
        .env(CHILD_ROOT, root.path())
        .env(CHILD_MIRROR, &stalled.url)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let staging = root.path().join("store/staging-00000001");
    let started = Instant::now();
    while stalled.requests() < 2 && started.elapsed() < Duration::from_secs(60) {
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(300));
    assert!(staging.exists());
    assert!(!stalled.closed.load(Ordering::SeqCst));
    agent.kill().unwrap();
    agent.wait().unwrap();
    thread::sleep(Duration::from_secs(1));
    assert!(stalled.closed.load(Ordering::SeqCst));

    let server = Server::start(settings.official.clone(), everything());
    let store = open_real(root.path(), &settings, server.url.clone(), BYTECODE);
    assert!(!staging.exists());
    assert_eq!(store.status().current, None);
    assert_eq!(check(&store).outcome, NEWEST);
}

/// With what a shipped store expects: all three databases. Loads the official signatures.
#[test]
fn the_full_official_set() {
    let Some(settings) = settings() else { return };
    let root = new_root();
    let server = Server::start(settings.official.clone(), everything());
    let databases = Source::official().databases;
    let store = open_real(root.path(), &settings, server.url.clone(), &databases);
    let started = Instant::now();
    let report = check(&store);
    eprintln!("{report:?} in {:?}", started.elapsed());
    assert_eq!(report.outcome, NEWEST);
    assert_eq!(report.databases.len(), 3);
    let started = Instant::now();
    assert_eq!(check(&store).outcome, UpdateOutcome::AlreadyCurrent);
    eprintln!("second check in {:?}", started.elapsed());
    let started = Instant::now();
    drop(open_real(
        root.path(),
        &settings,
        server.url.clone(),
        &databases,
    ));
    eprintln!("opened in {:?}", started.elapsed());
}
