//! The places of a test, and what a command line or a shortcut leads to. Everything lies in a
//! folder of the test; the real registry and the real folders have no part in it.

use super::command::{Finder, Found, There};
use super::shortcut::{self, Shortcut};
use super::{Folder, Programs, StartupEntries, StartupEntry, Surroundings};
use nazar_protocol::CoverageIssueCode::{
    self, NetworkPlace, StartupEntryUnclear, StartupEntryWithoutFile,
};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::{TempDir, tempdir};

/// A small computer in a folder, with all five places empty.
#[derive(Debug, Clone)]
pub(crate) struct Computer {
    pub(crate) root: PathBuf,
    pub(crate) folders: HashMap<&'static str, PathBuf>,
    pub(crate) own_folder: Option<PathBuf>,
    pub(crate) variables: HashMap<&'static str, String>,
    pub(crate) elsewhere: Vec<PathBuf>,
    pub(crate) entries: StartupEntries,
    pub(crate) programs: Option<Programs>,
}

/// Good enough for one letter of the Turkish code page.
fn turkish_letter(byte: &u8) -> char {
    if *byte == 0xDD {
        'İ'
    } else {
        char::from(*byte)
    }
}

fn name(folder: Folder) -> &'static str {
    match folder {
        Folder::Downloads => "Downloads",
        Folder::Desktop => "Desktop",
        Folder::Temporary => "Temp",
        Folder::Startup => "Startup",
        Folder::CommonStartup => "CommonStartup",
    }
}

impl Computer {
    pub(crate) fn new(folder: &Path) -> Self {
        let root = super::real_path(folder).unwrap();
        let mut folders = HashMap::new();
        for folder in ["Downloads", "Desktop", "Temp", "Startup", "CommonStartup"] {
            fs::create_dir(root.join(folder)).unwrap();
            folders.insert(folder, root.join(folder));
        }
        fs::create_dir_all(root.join("Windows").join("System32")).unwrap();
        fs::create_dir_all(root.join("Windows").join("SysWOW64")).unwrap();
        Self {
            root,
            folders,
            own_folder: None,
            variables: HashMap::new(),
            elsewhere: Vec::new(),
            entries: StartupEntries::default(),
            programs: Some(Programs::default()),
        }
    }

    pub(crate) fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.root.join(name.replace('/', "\\"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    pub(crate) fn starts(&mut self, name: &str, command: impl Into<String>) {
        self.entries.entries.push(StartupEntry {
            place: format!(r"HKCU\Run\{name}"),
            command: Some(command.into()),
            for_32_bit: false,
        });
    }
}

impl Surroundings for Computer {
    fn folder(&self, folder: Folder) -> Option<PathBuf> {
        self.folders.get(name(folder)).cloned()
    }

    fn own_folder(&self) -> Option<PathBuf> {
        self.own_folder.clone()
    }

    fn windows_folder(&self) -> Option<PathBuf> {
        Some(self.root.join("Windows"))
    }

    fn search_folders(&self) -> Vec<PathBuf> {
        let windows = self.root.join("Windows");
        vec![windows.join("System32"), windows, self.root.join("Tools")]
    }

    fn variable(&self, name: &str) -> Option<String> {
        self.variables.get(name.to_uppercase().as_str()).cloned()
    }

    fn is_elsewhere(&self, path: &Path) -> bool {
        nazar_core::may_download(path)
            || self.elsewhere.iter().any(|folder| path.starts_with(folder))
    }

    fn text(&self, bytes: &[u8]) -> Option<String> {
        Some(bytes.iter().map(turkish_letter).collect())
    }

    fn startup_entries(&self) -> StartupEntries {
        self.entries.clone()
    }

    fn programs(&self) -> Option<Programs> {
        self.programs.clone()
    }
}

const FILES: &[&str] = &[
    "Windows/System32/rundll32.exe",
    "Windows/System32/regsvr32.exe",
    "Windows/System32/wscript.exe",
    "Windows/System32/mshta.exe",
    "Windows/System32/cmd.exe",
    "Windows/System32/powershell.exe",
    "Windows/System32/shell.dll",
    "Windows/SysWOW64/shell.dll",
    "Windows/SysWOW64/rundll32.exe",
    "Windows/tray.exe",
    "Tools/helper.exe",
    "Tools/pwsh.exe",
    "Program Files/App One/app.exe",
    "Program Files/App One/part.dll",
    "Scripts/my script.vbs",
    "Scripts/run.ps1",
    "Scripts/run.bat",
    "Scripts/page.hta",
];

fn computer() -> (TempDir, Computer) {
    let folder = tempdir().unwrap();
    let mut computer = Computer::new(folder.path());
    for file in FILES {
        computer.file(file, b"x");
    }
    let root = computer.root.to_str().unwrap().to_owned();
    computer.variables.insert("ROOT", root);
    (folder, computer)
}

fn look(path: &Path) -> There {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => There::File,
        Ok(_) => There::Folder,
        Err(error) if super::is_no_such_name(&error) => There::Nothing,
        Err(_) => There::Unknown,
    }
}

fn follow(computer: &Computer, line: &str, for_32_bit: bool) -> Found {
    let mut found = Found::default();
    let finder = Finder {
        system: computer,
        look: &look,
    };
    let root = computer.root.to_str().unwrap();
    finder.follow(&line.replace('~', root), for_32_bit, &mut found);
    found
}

#[test]
fn only_an_empty_entry_or_a_whole_path_without_any_file_starts_nothing() {
    let (_folder, mut computer) = computer();
    computer.file("Folder/tool.lnk", b"x");
    computer.file("Old/kept.exe", b"x");
    fs::create_dir_all(computer.root.join("Old (x86)")).unwrap();
    computer.file("Old (x86)/other.exe", b"x");
    let root = computer.root.to_str().unwrap().to_owned();
    computer
        .variables
        .insert("PROGRAMFILES", format!(r"{root}\Old"));
    let other = format!(r"{root}\Old (x86)");
    computer.variables.insert("PROGRAMFILES(X86)", other);
    let network = computer.root.join("Network");
    fs::create_dir(&network).unwrap();
    computer.elsewhere.push(network);
    let letters = b'D'..=b'Z';
    let is_free =
        |letter: &u8| look(Path::new(&format!(r"{}:\", char::from(*letter)))) != There::Folder;
    let no_drive = char::from(letters.rev().find(is_free).unwrap());
    let no_drive = format!(r"{no_drive}:\gone.exe");
    let many = format!(r"~\gone.exe{}", " x".repeat(200));

    let rows = [
        // Nothing at all.
        ("", false, true),
        (" \t ", false, true),
        (r#""""#, false, true),
        (r#" " " "#, false, true),
        // A whole path, in quotes, without them, with variables and with arguments.
        (r#""~\Gone\a.exe""#, false, true),
        (r#""~\Gone\a.exe" /s "x y""#, false, true),
        (r"~\Gone\a.exe", false, true),
        (r"~/Gone/a.exe -x", false, true),
        (r"~\Gone\a.exe /s /url:https://example.org/ a.", false, true),
        (r#"~\Gone\a.exe "x y" z"#, false, true),
        (r"~\Program Files\App One\gone.exe /x", false, true),
        (r"%ROOT%\Gone\a.exe", false, true),
        // `Program Files\App One` is a folder, and only the beginning of this path.
        (r"~\Program Files\App One two\a.exe", false, true),
        (r"~\Windows\System32\gone.exe", true, true),
        // Something is there, under one of the names that Windows tries.
        (r"~\Program Files\App One\app.exe", false, false),
        (r"~\Program Files\App One\app /x", false, false),
        (r"~\Folder\tool", false, false),
        (r"~\Tools\helper.exe gone.dll", false, false),
        (r#""~\Program Files\App One""#, false, false),
        (r#""~\Program Files\App One" /a\b"#, false, false),
        (r"~\Program Files\App One", false, false),
        // A 32-bit program finds it in the other folder.
        (r"~\Windows\System32\rundll32.exe", true, false),
        (r"%ProgramFiles%\other.exe", false, true),
        (r"%ProgramFiles%\other.exe", true, false),
        // Whoever starts it, or something else, decides where these are.
        ("gone.exe", false, false),
        (r"..\gone.exe", false, false),
        (r"\gone.exe", false, false),
        ("C:gone.exe", false, false),
        (r"%UNKNOWN%\gone.exe", false, false),
        (r"\\server\share\gone.exe", false, false),
        (r"\\?\C:\nazar-test-gone.exe", false, false),
        (r"~\Network\gone.exe", false, false),
        ("https://example.org/a", false, false),
        // A drive that is not plugged in can come back.
        (&no_drive, false, false),
        // The program starts, whatever becomes of its argument.
        (r"~\Windows\System32\wscript.exe ~\gone.vbs", false, false),
        // Not every reading was tried.
        (&many, false, false),
    ];
    for (line, for_32_bit, expected) in rows {
        let finder = Finder {
            system: &computer,
            look: &look,
        };
        let line = line.replace('~', &root);
        assert_eq!(finder.starts_nothing(&line, for_32_bit), expected, "{line}");
    }
    // What cannot be looked at is no proof.
    for unsure in [There::Unknown, There::File] {
        let finder = Finder {
            system: &computer,
            look: &|path| match look(path) {
                There::Nothing => unsure,
                there => there,
            },
        };
        assert!(!finder.starts_nothing(&format!(r"{root}\Gone\a.exe"), false));
    }
}

/// Paths below the folder of the test, with `/` and as the disk writes them.
fn short(computer: &Computer, files: &[PathBuf]) -> Vec<String> {
    let below = |file: &PathBuf| {
        let file = super::real_path(file).unwrap();
        file.strip_prefix(&computer.root).unwrap().to_owned()
    };
    files
        .iter()
        .map(|file| below(file).to_str().unwrap().replace('\\', "/"))
        .collect()
}

#[test]
fn a_command_line_leads_to_its_program_and_a_known_host_to_its_script() {
    let (_folder, computer) = computer();
    let app = "Program Files/App One/app.exe";
    let system = |name: &str| format!("Windows/System32/{name}");
    let (script, page) = ("Scripts/my script.vbs", "Scripts/page.hta");
    let rows: Vec<(&str, Vec<String>)> = vec![
        // The program itself: quotes, spaces without quotes, arguments, no ending, variables.
        (
            r#""~\Program Files\App One\app.exe" /min"#,
            vec![app.into()],
        ),
        (r"~\Program Files\App One\app.exe", vec![app.into()]),
        (
            r"~\Program Files\App One\app.exe /min C:\x y",
            vec![app.into()],
        ),
        (r"~\Program Files\App One\app -x", vec![app.into()]),
        (r"%ROOT%\Program Files\App One\APP.EXE", vec![app.into()]),
        (
            r#""%Root%/Program Files/App One/app.exe""#,
            vec![app.into()],
        ),
        // Only a name.
        ("tray.exe -s", vec!["Windows/tray.exe".into()]),
        ("helper", vec!["Tools/helper.exe".into()]),
        // Hosts.
        (
            r"rundll32.exe ~\Program Files\App One\part.dll,Start 1",
            vec![
                system("rundll32.exe"),
                "Program Files/App One/part.dll".into(),
            ],
        ),
        (
            r#"rundll32 "~\Program Files\App One\part.dll",Start"#,
            vec![
                system("rundll32.exe"),
                "Program Files/App One/part.dll".into(),
            ],
        ),
        (
            "rundll32 shell,Run",
            vec![system("rundll32.exe"), system("shell.dll")],
        ),
        (
            r"regsvr32 /s shell.dll",
            vec![system("regsvr32.exe"), system("shell.dll")],
        ),
        (
            r#"wscript //B //E:vbscript "~\Scripts\my script.vbs" 1"#,
            vec![system("wscript.exe"), script.into()],
        ),
        (
            r"mshta ~\Scripts\page.hta",
            vec![system("mshta.exe"), page.into()],
        ),
        (
            r#"powershell -NoP -ep Bypass -w hidden -File "~\Scripts\run.ps1" -File x"#,
            vec![system("powershell.exe"), "Scripts/run.ps1".into()],
        ),
        (
            r"powershell ~\Scripts\run.ps1",
            vec![system("powershell.exe"), "Scripts/run.ps1".into()],
        ),
        (
            r"pwsh ~\Scripts\run.ps1",
            vec!["Tools/pwsh.exe".into(), "Scripts/run.ps1".into()],
        ),
        (
            "cmd /c ~\\Scripts\\run",
            vec![system("cmd.exe"), "Scripts/run.bat".into()],
        ),
        (
            r#"cmd /q /c start "title" /min /d "C:\a b" "~\Program Files\App One\app.exe" 1"#,
            vec![system("cmd.exe"), app.into()],
        ),
        (
            r#"cmd.exe /s /c ""~\Scripts\my script.vbs"""#,
            vec![system("cmd.exe"), script.into()],
        ),
        (
            r#"cmd /c wscript "~\Scripts\my script.vbs""#,
            vec![system("cmd.exe"), system("wscript.exe"), script.into()],
        ),
    ];
    for (line, files) in rows {
        let found = follow(&computer, line, false);
        assert_eq!(short(&computer, &found.files), files, "{line}");
        assert_eq!(found.gaps, [], "{line}");
    }
}

#[test]
fn what_leads_to_no_file_or_cannot_be_told_is_a_gap_with_its_reason() {
    let (_folder, mut computer) = computer();
    let network = computer.root.join("Network");
    computer.file("Network/tool.exe", b"x");
    computer.elsewhere.push(network);
    let system = |name: &str| vec![format!("Windows/System32/{name}")];
    let rows: Vec<(&str, Vec<String>, CoverageIssueCode)> = vec![
        ("", vec![], StartupEntryUnclear),
        ("   ", vec![], StartupEntryUnclear),
        (r"%UNKNOWN%\app.exe", vec![], StartupEntryUnclear),
        ("https://example.org/a", vec![], StartupEntryUnclear),
        (
            r"~\Program Files\App One\gone.exe /x",
            vec![],
            StartupEntryWithoutFile,
        ),
        (
            r#""~\Program Files\App One""#,
            vec![],
            StartupEntryWithoutFile,
        ),
        ("missing.exe", vec![], StartupEntryWithoutFile),
        (r"..\Tools\helper.exe", vec![], StartupEntryWithoutFile),
        (r"~\Scripts\*.bat", vec![], StartupEntryWithoutFile),
        (r"\\server\share\app.exe", vec![], NetworkPlace),
        (r#""//server/share/app.exe""#, vec![], NetworkPlace),
        (r"\\?\UNC\server\share\app.exe", vec![], NetworkPlace),
        (r"~\Network\tool.exe", vec![], NetworkPlace),
        // The host is found, what it is given is not.
        (
            r"wscript \\server\share\a.vbs",
            system("wscript.exe"),
            NetworkPlace,
        ),
        (
            r"wscript ~\Scripts\gone.vbs",
            system("wscript.exe"),
            StartupEntryWithoutFile,
        ),
        ("rundll32", system("rundll32.exe"), StartupEntryUnclear),
        (
            r#"rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";alert(1)"#,
            system("rundll32.exe"),
            StartupEntryUnclear,
        ),
        (
            r#"mshta "javascript:close()""#,
            system("mshta.exe"),
            StartupEntryUnclear,
        ),
        (
            "powershell -enc SQBFAFgA",
            system("powershell.exe"),
            StartupEntryUnclear,
        ),
        (
            r"powershell -c ~\Scripts\run.ps1",
            system("powershell.exe"),
            StartupEntryUnclear,
        ),
        (
            "powershell Get-Date",
            system("powershell.exe"),
            StartupEntryUnclear,
        ),
        (
            r"cmd /c ~\Scripts\run.bat & other",
            system("cmd.exe"),
            StartupEntryUnclear,
        ),
        (
            "cmd /c start \"only a title\"",
            system("cmd.exe"),
            StartupEntryUnclear,
        ),
        ("cmd something", system("cmd.exe"), StartupEntryUnclear),
        (
            "cmd /c cmd /c cmd /c cmd /c cmd /c helper",
            system("cmd.exe"),
            StartupEntryUnclear,
        ),
    ];
    for (line, files, gap) in rows {
        let found = follow(&computer, line, false);
        assert_eq!(short(&computer, &found.files), files, "{line}");
        assert_eq!(found.gaps, [gap], "{line}");
    }
    // What stands behind `/i:` can be loaded from anywhere, even when the library is found.
    let found = follow(&computer, "regsvr32 /i:http://example.org shell.dll", false);
    assert_eq!(found.files.len(), 2);
    assert_eq!(found.gaps, [StartupEntryUnclear]);
}

/// Windows starts the first beginning of a path with spaces that is a program.
#[test]
fn a_program_that_hides_behind_a_space_is_the_one_that_is_found() {
    let (_folder, computer) = computer();
    computer.file("Program.exe", b"x");
    let found = follow(&computer, r"~\Program Files\App One\app.exe", false);
    assert_eq!(short(&computer, &found.files), ["Program.exe"]);
}

#[test]
fn a_path_for_32_bit_programs_leads_to_both_system_folders() {
    let (_folder, computer) = computer();
    let both = ["Windows/System32/shell.dll", "Windows/SysWOW64/shell.dll"];
    let found = follow(&computer, r"~\Windows\system32\shell.dll", true);
    assert_eq!(short(&computer, &found.files), both);
    let found = follow(&computer, r"~\Windows\system32\shell.dll", false);
    assert_eq!(short(&computer, &found.files), both[..1]);
    // The host itself is a 32-bit program.
    let line = r"~\Windows\SysWOW64\rundll32.exe ~\Windows\System32\shell.dll,Run";
    let found = follow(&computer, line, false);
    assert_eq!(short(&computer, &found.files)[1..], both);
    let found = follow(&computer, r"~\Windows\Sysnative\shell.dll", true);
    assert_eq!(short(&computer, &found.files), both[..1]);
}

/// The parts of a shortcut that are read, as [MS-SHLLINK] lays them out.
#[derive(Default)]
pub(crate) struct ShortcutParts<'a> {
    pub(crate) local: Option<&'a [u8]>,
    pub(crate) wide_local: Option<&'a str>,
    pub(crate) is_remote: bool,
    pub(crate) arguments: Option<&'a str>,
    pub(crate) with_variables: Option<&'a str>,
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

pub(crate) fn shortcut_bytes(parts: &ShortcutParts) -> Vec<u8> {
    let has_place = parts.local.is_some() || parts.wide_local.is_some() || parts.is_remote;
    let flags = 0x1
        | 0x80
        | 0x4
        | if has_place { 0x2 } else { 0 }
        | if parts.arguments.is_some() { 0x20 } else { 0 }
        | if parts.with_variables.is_some() {
            0x200
        } else {
            0
        };
    let mut bytes = 76_u32.to_le_bytes().to_vec();
    bytes.extend(b"\x01\x14\x02\0\0\0\0\0\xC0\0\0\0\0\0\0\x46");
    bytes.extend(u32::to_le_bytes(flags));
    bytes.resize(76, 0);
    // A list of numbers for the shell, which is skipped.
    bytes.extend([4, 0, 9, 9, 0, 0]);
    if has_place {
        let header: u32 = if parts.wide_local.is_some() {
            0x24
        } else {
            0x1C
        };
        let kind = if parts.is_remote { 2 } else { 1 };
        let narrow = [parts.local.unwrap_or_default(), &[0, 0]].concat();
        let wide_part = wide(&format!("{}\0\0", parts.wide_local.unwrap_or_default()));
        let narrow_at = header;
        let wide_at = header + narrow.len() as u32;
        let size = wide_at + wide_part.len() as u32;
        let mut fields = vec![
            size,
            header,
            kind,
            0,
            narrow_at,
            0,
            narrow_at + narrow.len() as u32 - 1,
        ];
        if header == 0x24 {
            fields.extend([wide_at, size - 2]);
        }
        bytes.extend(fields.into_iter().flat_map(u32::to_le_bytes));
        bytes.extend(narrow);
        bytes.extend(wide_part);
    }
    for text in ["a name"].into_iter().chain(parts.arguments) {
        bytes.extend((text.encode_utf16().count() as u16).to_le_bytes());
        bytes.extend(wide(text));
    }
    if let Some(target) = parts.with_variables {
        let mut block = 788_u32.to_le_bytes().to_vec();
        block.extend(0xA000_0001_u32.to_le_bytes());
        block.resize(268, 0);
        block.extend(wide(target));
        block.resize(788, 0);
        bytes.extend(block);
    }
    bytes.extend([0; 4]);
    bytes
}

fn read_shortcut(bytes: &[u8]) -> Option<Shortcut> {
    shortcut::read(bytes, &|text| {
        Some(text.iter().map(turkish_letter).collect())
    })
}

#[test]
fn a_shortcut_tells_its_target_in_any_of_its_forms() {
    let targets = |parts: ShortcutParts| read_shortcut(&shortcut_bytes(&parts)).unwrap();
    let narrow = targets(ShortcutParts {
        local: Some(b"C:\\\xDDndirilenler\\a.exe"),
        arguments: Some("/s \"x y\""),
        ..ShortcutParts::default()
    });
    assert_eq!(narrow.targets, ["C:\\İndirilenler\\a.exe"]);
    assert_eq!(narrow.arguments, "/s \"x y\"");
    assert!(!narrow.is_remote);

    let several = targets(ShortcutParts {
        local: Some(b"C:\\?.exe"),
        wide_local: Some("C:\\漢.exe"),
        with_variables: Some("%windir%\\b.exe"),
        ..ShortcutParts::default()
    });
    assert_eq!(several.targets, ["C:\\漢.exe", "%windir%\\b.exe"]);

    let remote = targets(ShortcutParts {
        is_remote: true,
        ..ShortcutParts::default()
    });
    assert!(remote.is_remote && remote.targets.is_empty());
    assert!(targets(ShortcutParts::default()).targets.is_empty());
}

#[test]
fn a_damaged_shortcut_is_refused_and_never_read_beyond_its_end() {
    let whole = shortcut_bytes(&ShortcutParts {
        local: Some(b"C:\\a.exe"),
        wide_local: Some("C:\\a.exe"),
        arguments: Some("-x"),
        with_variables: Some("C:\\a.exe"),
        ..ShortcutParts::default()
    });
    for end in 0..whole.len() {
        let _ = read_shortcut(&whole[..end]);
    }
    for position in 0..whole.len() {
        for value in [0, 0x7F, 0xFF] {
            let mut altered = whole.clone();
            altered[position] = value;
            let _ = read_shortcut(&altered);
        }
    }
    assert_eq!(read_shortcut(b"MZ"), None);
    assert_eq!(read_shortcut(&whole[..100]), None);
}

/// Made by Windows itself, in the folder of the test.
#[test]
fn a_shortcut_made_by_windows_is_understood() {
    let folder = tempdir().unwrap();
    let computer = Computer::new(folder.path());
    let target = computer.file("İş Klasörü/ğüş app.exe", b"x");
    let link = computer.root.join("made.lnk");
    let script = "$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:NAZAR_LINK); \
                  $s.TargetPath = $env:NAZAR_TARGET; $s.Arguments = '/quiet \"a b\"'; $s.Save()";
    let done = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("NAZAR_LINK", &link)
        .env("NAZAR_TARGET", &target)
        .status()
        .unwrap();
    assert!(done.success());
    let bytes = fs::read(&link).unwrap();
    let system = super::WindowsSurroundings;
    let read = shortcut::read(&bytes, &|text| system.text(text)).unwrap();
    assert_eq!(read.targets, [target.to_str().unwrap()]);
    assert_eq!(read.arguments, "/quiet \"a b\"");
}
